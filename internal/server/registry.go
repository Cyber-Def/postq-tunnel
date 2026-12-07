package server

import (
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/hashicorp/yamux"
)

const (
	// MaxTunnels is the maximum number of concurrent agent tunnels allowed.
	// Protects against resource exhaustion without impacting normal usage.
	MaxTunnels = 100

	// MaxStreamsPerTunnel caps concurrent proxied streams opened on a single agent tunnel.
	MaxStreamsPerTunnel = 256
)

var (
	ErrTunnelCapacityReached = errors.New("server tunnel capacity reached, try again later")
	ErrSubdomainOccupied     = errors.New("subdomain is already occupied")
	ErrTunnelNotFound        = errors.New("tunnel for subdomain not found or offline")
	ErrStreamLimitReached    = errors.New("concurrent stream limit reached for tunnel")
)

type tunnelEntry struct {
	session *yamux.Session
	policy  core.TunnelPolicy
	sem     chan struct{}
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
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.tunnels) >= r.maxTunnels {
		return ErrTunnelCapacityReached
	}
	if _, exists := r.tunnels[key]; exists {
		return ErrSubdomainOccupied
	}

	r.tunnels[key] = &tunnelEntry{
		session: session,
		policy:  policy,
		sem:     make(chan struct{}, r.maxStreamsPerTunnel),
	}
	return nil
}

// Unregister removes the active tunnel only if the stored session matches session.
func (r *Registry) Unregister(subdomain string, session *yamux.Session) bool {
	key := strings.ToLower(subdomain)
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, exists := r.tunnels[key]
	if !exists || entry.session != session {
		return false
	}
	delete(r.tunnels, key)
	return true
}

func (r *Registry) GetPolicy(subdomain string) (core.TunnelPolicy, bool) {
	key := strings.ToLower(subdomain)
	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, exists := r.tunnels[key]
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
	key := strings.ToLower(subdomain)
	r.mu.RLock()
	entry, exists := r.tunnels[key]
	r.mu.RUnlock()

	if !exists {
		return nil, ErrTunnelNotFound
	}

	select {
	case entry.sem <- struct{}{}:
	default:
		return nil, ErrStreamLimitReached
	}

	stream, err := entry.session.Open()
	if err != nil {
		<-entry.sem
		return nil, err
	}

	return &streamSlotConn{
		Conn: stream,
		sem:  entry.sem,
	}, nil
}

// TunnelCount returns the number of active Yamux sessions (active agents).
func (r *Registry) TunnelCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.tunnels)
}

// CloseAll closes all active Yamux sessions and clears the registry.
func (r *Registry) CloseAll() {
	r.mu.Lock()
	sessions := make([]*yamux.Session, 0, len(r.tunnels))
	for _, entry := range r.tunnels {
		if entry.session != nil {
			sessions = append(sessions, entry.session)
		}
	}
	clear(r.tunnels)
	r.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close()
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
