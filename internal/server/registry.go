package server

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
	"github.com/hashicorp/yamux"
)

const (
	// MaxTunnels is the maximum number of concurrent agent tunnels allowed.
	// Protects against resource exhaustion without impacting normal usage.
	MaxTunnels = 100

	// MaxStreamsPerTunnel caps concurrent proxied streams opened on a single agent tunnel.
	MaxStreamsPerTunnel = 256

	// DefaultResponseTimeout is the default upstream response header timeout per tunnel.
	DefaultResponseTimeout = 30 * time.Second

	// DefaultMaxResponseTimeout is the default server-side upper cap for per-tunnel response timeouts.
	DefaultMaxResponseTimeout = 10 * time.Minute
)

var (
	ErrTunnelCapacityReached = errors.New("server tunnel capacity reached, try again later")
	ErrSubdomainOccupied     = errors.New("subdomain is already occupied")
	ErrTunnelNotFound        = errors.New("tunnel for subdomain not found or offline")
	ErrStreamLimitReached    = errors.New("concurrent stream limit reached for tunnel")
)

type tunnelEntry struct {
	session     *yamux.Session
	policy      core.TunnelPolicy
	sem         chan struct{}
	rateLimiter *ratelimit.IPRateLimiter
	concLimiter *ratelimit.ConcurrencyLimiter
	transport   *http.Transport
}

func (e *tunnelEntry) openStream() (net.Conn, error) {
	select {
	case e.sem <- struct{}{}:
	default:
		return nil, ErrStreamLimitReached
	}

	stream, err := e.session.Open()
	if err != nil {
		<-e.sem
		return nil, err
	}

	return &streamSlotConn{
		Conn: stream,
		sem:  e.sem,
	}, nil
}

func (e *tunnelEntry) closeResources() {
	if e.rateLimiter != nil {
		e.rateLimiter.Close()
	}
	if e.transport != nil {
		e.transport.CloseIdleConnections()
	}
}

func newTunnelTransport(entry *tunnelEntry, responseTimeout time.Duration) *http.Transport {
	if responseTimeout <= 0 {
		responseTimeout = DefaultResponseTimeout
	}
	return &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			stream, err := entry.openStream()
			if err != nil {
				metrics.AddNetError()
				return nil, err
			}
			return &metrics.TrackedConn{Conn: stream}, nil
		},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: responseTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// Registry implements core.TunnelRegistry in-memory.
type Registry struct {
	mu                  sync.RWMutex
	tunnels             map[string]*tunnelEntry
	maxTunnels          int
	maxStreamsPerTunnel int
}

// NewRegistry creates a Registry with default tunnel and stream limits.
func NewRegistry() *Registry {
	return NewRegistryWithLimits(MaxTunnels, MaxStreamsPerTunnel)
}

// NewRegistryWithLimits creates a Registry with custom limits (useful for tests).
func NewRegistryWithLimits(maxTunnels, maxStreamsPerTunnel int) *Registry {
	if maxTunnels <= 0 {
		maxTunnels = MaxTunnels
	}
	if maxStreamsPerTunnel <= 0 {
		maxStreamsPerTunnel = MaxStreamsPerTunnel
	}
	return &Registry{
		tunnels:             make(map[string]*tunnelEntry),
		maxTunnels:          maxTunnels,
		maxStreamsPerTunnel: maxStreamsPerTunnel,
	}
}

func (r *Registry) Register(subdomain string, session *yamux.Session, policy core.TunnelPolicy) error {
	key := strings.ToLower(subdomain)

	if policy.ResponseTimeout <= 0 {
		policy.ResponseTimeout = DefaultResponseTimeout
	}
	if policy.WAGProfile != "" {
		policy.WAGRegistrationID = rand.Text()
	}

	semCap := r.maxStreamsPerTunnel
	if policy.MaxConcurrency > 0 && policy.MaxConcurrency < semCap {
		semCap = policy.MaxConcurrency
	}

	entry := &tunnelEntry{
		session: session,
		policy:  policy,
		sem:     make(chan struct{}, semCap),
	}
	entry.transport = newTunnelTransport(entry, policy.ResponseTimeout)

	if policy.MaxConcurrency > 0 || policy.MaxConcurrencyPerIP > 0 {
		entry.concLimiter = ratelimit.NewConcurrencyLimiter(policy.MaxConcurrency, policy.MaxConcurrencyPerIP)
	}

	r.mu.Lock()
	if len(r.tunnels) >= r.maxTunnels {
		r.mu.Unlock()
		return ErrTunnelCapacityReached
	}
	if _, exists := r.tunnels[key]; exists {
		r.mu.Unlock()
		return ErrSubdomainOccupied
	}

	if policy.MaxRPS > 0 {
		burst := math.Ceil(policy.MaxRPS)
		if burst < 1 {
			burst = 1
		}
		entry.rateLimiter = ratelimit.NewIPRateLimiter(policy.MaxRPS, burst, ratelimit.MaxTrackedIPs)
	}

	r.tunnels[key] = entry
	r.mu.Unlock()
	return nil
}

// Unregister removes the active tunnel only if the stored session matches session.
func (r *Registry) Unregister(subdomain string, session *yamux.Session) bool {
	key := strings.ToLower(subdomain)
	r.mu.Lock()
	entry, exists := r.tunnels[key]
	if !exists || entry.session != session {
		r.mu.Unlock()
		return false
	}
	delete(r.tunnels, key)
	r.mu.Unlock()

	entry.closeResources()
	return true
}

func (r *Registry) getEntry(subdomain string) (*tunnelEntry, bool) {
	key := strings.ToLower(subdomain)
	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, exists := r.tunnels[key]
	if !exists {
		return nil, false
	}
	return entry, true
}

func (r *Registry) GetPolicy(subdomain string) (core.TunnelPolicy, bool) {
	entry, exists := r.getEntry(subdomain)
	if !exists {
		return core.TunnelPolicy{}, false
	}
	return entry.policy, true
}

func (r *Registry) HasTunnel(subdomain string) bool {
	key := strings.ToLower(subdomain)
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, exists := r.tunnels[key]
	return exists
}

func (r *Registry) OpenStream(subdomain string) (net.Conn, error) {
	entry, exists := r.getEntry(subdomain)
	if !exists {
		return nil, ErrTunnelNotFound
	}
	return entry.openStream()
}

// TunnelCount returns the number of active Yamux sessions (active agents).
func (r *Registry) TunnelCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.tunnels)
}

// CloseAll closes all active Yamux sessions, releases per-tunnel limiters/transports, and clears the registry.
func (r *Registry) CloseAll() {
	r.mu.Lock()
	entries := make([]*tunnelEntry, 0, len(r.tunnels))
	for _, entry := range r.tunnels {
		entries = append(entries, entry)
	}
	clear(r.tunnels)
	r.mu.Unlock()

	for _, entry := range entries {
		entry.closeResources()
		if entry.session != nil {
			_ = entry.session.Close()
		}
	}
}

type streamSlotConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *streamSlotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		<-c.sem
	})
	return err
}
