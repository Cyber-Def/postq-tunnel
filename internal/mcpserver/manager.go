package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/client"
)

const (
	DefaultMCPDefaultTTL          = 30 * time.Minute
	DefaultMCPMaxTTL              = 1 * time.Hour
	DefaultMCPMaxTunnels          = 3
	DefaultMCPResponseTimeout     = 120 * time.Second
	DefaultMCPMaxResponseTimeout  = 5 * time.Minute
	DefaultMCPConnectTimeout      = 20 * time.Second
	DefaultMCPMaxRPS              = 20
	DefaultMCPMaxConcurrency      = 16
	DefaultMCPMaxConcurrencyPerIP = 8
	DefaultMCPMaxBodyBytes        = 50 * 1024 * 1024 // 50MB
	minUnprivilegedPort           = 1024
	maxTCPPort                    = 65535
)

// PortRange represents an inclusive TCP port range [Min, Max].
type PortRange struct {
	Min int
	Max int
}

// ParsePortRanges parses comma-separated ports or ranges such as "3000-3999,5173,8000".
func ParsePortRanges(raw string) ([]PortRange, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var ranges []PortRange
	for _, entry := range strings.Split(raw, ",") {
		part := strings.TrimSpace(entry)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > maxTCPPort || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			ranges = append(ranges, PortRange{Min: lo, Max: hi})
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > maxTCPPort {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		ranges = append(ranges, PortRange{Min: p, Max: p})
	}
	return ranges, nil
}

// ManagerConfig defines human-enforced policy boundaries for agent-managed tunnels.
// None of these caps can be relaxed by MCP tool calls.
type ManagerConfig struct {
	ServerAddr          string
	Token               string
	CACertFile          string
	Insecure            bool
	LoopbackAddr        string
	AllowPorts          []PortRange
	AllowWAGProfiles    []string
	AllowCIDRs          string
	DefaultTTL          time.Duration
	MaxTTL              time.Duration
	MaxTunnels          int
	MaxRPS              float64
	MaxConcurrency      int
	MaxConcurrencyPerIP int
	MaxBodyBytes        int64
	MaxResponseTimeout  time.Duration
	ConnectTimeout      time.Duration
}

// OpenRequest holds validated parameters from an MCP open_tunnel tool call.
type OpenRequest struct {
	Port              int
	AuthMode          string // "basic", "bearer", or "wag" (never empty/none)
	WAGProfile        string
	WAGScopes         []string
	TTL               time.Duration
	HostHeaderRewrite bool
	ResponseTimeout   time.Duration
	AllowPaths        []string
}

// OpenResult is returned once the PQC tunnel is established and registered on the Edge server.
type OpenResult struct {
	ID          string    `json:"id"`
	URL         string    `json:"url"`
	LocalTarget string    `json:"local_target"`
	AuthMode    string    `json:"auth_mode"`
	Username    string    `json:"username,omitempty"`
	Secret      string    `json:"secret,omitempty"`
	WAGProfile  string    `json:"wag_profile,omitempty"`
	WAGScopes   []string  `json:"wag_scopes,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	TTLSeconds  int       `json:"ttl_seconds"`
}

// TunnelSummary describes an active MCP-managed tunnel without exposing credentials.
type TunnelSummary struct {
	ID               string    `json:"id"`
	URL              string    `json:"url"`
	LocalTarget      string    `json:"local_target"`
	AuthMode         string    `json:"auth_mode"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

type managedTunnel struct {
	id          string
	url         string
	localTarget string
	authMode    string
	createdAt   time.Time
	expiresAt   time.Time
	cancel      context.CancelFunc
	done        chan struct{}
}

// TunnelManager supervises ephemeral, auth-enforced, localhost-only tunnels for an MCP session.
type TunnelManager struct {
	parentCtx context.Context
	cfg       ManagerConfig

	mu      sync.Mutex
	tunnels map[string]*managedTunnel
	pending int
}

// NewTunnelManager validates cfg and constructs a TunnelManager bound to parentCtx.
func NewTunnelManager(parentCtx context.Context, cfg ManagerConfig) (*TunnelManager, error) {
	if strings.TrimSpace(cfg.ServerAddr) == "" {
		return nil, errors.New("server address is required (-server or QTUN_SERVER)")
	}
	if cfg.LoopbackAddr == "" {
		cfg.LoopbackAddr = "127.0.0.1"
	}
	ip := net.ParseIP(cfg.LoopbackAddr)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("loopback address %q must be a valid loopback IP (127.0.0.1 or ::1)", cfg.LoopbackAddr)
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = DefaultMCPMaxTTL
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = min(DefaultMCPDefaultTTL, cfg.MaxTTL)
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		return nil, fmt.Errorf("default TTL (%v) exceeds max TTL (%v)", cfg.DefaultTTL, cfg.MaxTTL)
	}
	if cfg.MaxTunnels <= 0 {
		cfg.MaxTunnels = DefaultMCPMaxTunnels
	}
	if cfg.MaxResponseTimeout <= 0 {
		cfg.MaxResponseTimeout = DefaultMCPMaxResponseTimeout
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = DefaultMCPConnectTimeout
	}
	if cfg.MaxRPS < 0 {
		return nil, errors.New("max_rps must be non-negative")
	}
	if cfg.MaxConcurrency < 0 || cfg.MaxConcurrencyPerIP < 0 {
		return nil, errors.New("concurrency limits must be non-negative")
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, errors.New("max_body_bytes must be non-negative")
	}

	return &TunnelManager{
		parentCtx: parentCtx,
		cfg:       cfg,
		tunnels:   make(map[string]*managedTunnel),
	}, nil
}

func (m *TunnelManager) isPortAllowed(port int) error {
	if port < 1 || port > maxTCPPort {
		return fmt.Errorf("port %d is out of valid TCP range (1-%d)", port, maxTCPPort)
	}
	if len(m.cfg.AllowPorts) == 0 {
		if port < minUnprivilegedPort {
			return fmt.Errorf("port %d is privileged (<%d); configure -allow-ports to expose privileged ports", port, minUnprivilegedPort)
		}
		return nil
	}
	for _, r := range m.cfg.AllowPorts {
		if port >= r.Min && port <= r.Max {
			return nil
		}
	}
	return fmt.Errorf("port %d is not within the configured allowed port list", port)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomBase64URL(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Open validates security invariants, establishes a PQC tunnel to localhost:<port>,
// and registers it with automatic TTL expiry.
func (m *TunnelManager) Open(ctx context.Context, req OpenRequest) (OpenResult, error) {
	if err := m.isPortAllowed(req.Port); err != nil {
		return OpenResult{}, err
	}

	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = "basic"
	}
	if authMode != "basic" && authMode != "bearer" && authMode != "wag" {
		return OpenResult{}, fmt.Errorf("invalid auth_mode %q: must be 'basic', 'bearer', or 'wag' (unauthenticated tunnels are disabled)", req.AuthMode)
	}

	var wagProfile string
	var wagScopes []string
	if authMode == "wag" {
		if len(m.cfg.AllowWAGProfiles) == 0 {
			return OpenResult{}, errors.New("auth_mode 'wag' is disabled by operator policy (configure -wag-profiles to allow WAG profiles)")
		}
		var err error
		wagProfile, err = core.ValidateWAGProfile(req.WAGProfile)
		if err != nil {
			return OpenResult{}, fmt.Errorf("invalid wag_profile: %w", err)
		}
		if wagProfile == "" {
			if len(m.cfg.AllowWAGProfiles) == 1 {
				wagProfile = m.cfg.AllowWAGProfiles[0]
			} else {
				return OpenResult{}, fmt.Errorf("wag_profile is required when multiple profiles are allowed (%s)", strings.Join(m.cfg.AllowWAGProfiles, ", "))
			}
		}
		if !slices.Contains(m.cfg.AllowWAGProfiles, wagProfile) {
			return OpenResult{}, fmt.Errorf("wag_profile %q is not in the operator-approved list", wagProfile)
		}
		wagScopes, err = core.ParseWAGScopes(req.WAGScopes)
		if err != nil {
			return OpenResult{}, fmt.Errorf("invalid wag_scopes: %w", err)
		}
	} else if req.WAGProfile != "" || len(req.WAGScopes) > 0 {
		return OpenResult{}, errors.New("wag_profile and wag_scopes are only valid when auth_mode is 'wag'")
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = m.cfg.DefaultTTL
	}
	if ttl <= 0 {
		return OpenResult{}, errors.New("ttl must be positive")
	}
	if ttl > m.cfg.MaxTTL {
		return OpenResult{}, fmt.Errorf("requested TTL (%v) exceeds maximum allowed TTL (%v)", ttl, m.cfg.MaxTTL)
	}

	respTimeout := req.ResponseTimeout
	if respTimeout == 0 {
		respTimeout = min(DefaultMCPResponseTimeout, m.cfg.MaxResponseTimeout)
	}
	if respTimeout < 0 || respTimeout > m.cfg.MaxResponseTimeout {
		return OpenResult{}, fmt.Errorf("response_timeout (%v) must be between 1s and %v", respTimeout, m.cfg.MaxResponseTimeout)
	}

	allowPaths, err := core.ParseAllowPaths(req.AllowPaths)
	if err != nil {
		return OpenResult{}, fmt.Errorf("invalid allow_paths: %w", err)
	}

	// Atomically reserve a capacity slot before starting network I/O.
	m.mu.Lock()
	if len(m.tunnels)+m.pending >= m.cfg.MaxTunnels {
		m.mu.Unlock()
		return OpenResult{}, fmt.Errorf("maximum active MCP tunnels reached (%d); close an existing tunnel first", m.cfg.MaxTunnels)
	}
	m.pending++
	m.mu.Unlock()

	releasedPending := false
	releasePending := func() {
		if !releasedPending {
			releasedPending = true
			m.mu.Lock()
			m.pending--
			m.mu.Unlock()
		}
	}
	defer releasePending()

	randSub, err := randomHex(6)
	if err != nil {
		return OpenResult{}, fmt.Errorf("generate random subdomain: %w", err)
	}
	tunnelID := "mcp-" + randSub

	var username, secret string
	localTarget := net.JoinHostPort(m.cfg.LoopbackAddr, strconv.Itoa(req.Port))

	tunnelCfg := &client.Config{
		ServerAddr:          m.cfg.ServerAddr,
		Token:               m.cfg.Token,
		Subdomain:           tunnelID,
		LocalTarget:         localTarget,
		AllowCIDRs:          m.cfg.AllowCIDRs,
		AllowPaths:          allowPaths,
		ResponseTimeout:     respTimeout,
		MaxRPS:              m.cfg.MaxRPS,
		MaxConcurrency:      m.cfg.MaxConcurrency,
		MaxConcurrencyPerIP: m.cfg.MaxConcurrencyPerIP,
		MaxBodyBytes:        m.cfg.MaxBodyBytes,
		CACertFile:          m.cfg.CACertFile,
		Insecure:            m.cfg.Insecure,
	}

	if req.HostHeaderRewrite {
		tunnelCfg.HostHeader = fmt.Sprintf("localhost:%d", req.Port)
	}

	switch authMode {
	case "basic":
		pwd, err := randomBase64URL(18)
		if err != nil {
			return OpenResult{}, fmt.Errorf("generate basic auth password: %w", err)
		}
		username = "qtun"
		secret = pwd
		tunnelCfg.BasicAuthUsr = username
		tunnelCfg.BasicAuthPwd = secret
	case "bearer":
		tok, err := randomBase64URL(24)
		if err != nil {
			return OpenResult{}, fmt.Errorf("generate api key: %w", err)
		}
		secret = "qtun_" + tok
		tunnelCfg.APIKeys = []string{secret}
	case "wag":
		tunnelCfg.WAGProfile = wagProfile
		tunnelCfg.WAGScopes = wagScopes
	}

	createdAt := time.Now()
	expiresAt := createdAt.Add(ttl)
	tunnelCtx, cancel := context.WithTimeout(m.parentCtx, ttl)

	connectedCh := make(chan string, 1)
	tunnelCfg.OnConnected = func(assignedURL string) {
		select {
		case connectedCh <- assignedURL:
		default:
		}
	}

	doneCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer close(doneCh)
		defer cancel()
		err := client.RunTunnel(tunnelCtx, tunnelCfg)
		errCh <- err

		// Remove from active map once tunnel exits (due to TTL expiry, Close, or network drop).
		m.mu.Lock()
		if existing, ok := m.tunnels[tunnelID]; ok && existing.done == doneCh {
			delete(m.tunnels, tunnelID)
		}
		m.mu.Unlock()
		slog.Info("MCP managed tunnel stopped", "id", tunnelID, "local_target", localTarget)
	}()

	connectTimer := time.NewTimer(m.cfg.ConnectTimeout)
	defer connectTimer.Stop()

	var assignedURL string
	select {
	case assignedURL = <-connectedCh:
	case runErr := <-errCh:
		cancel()
		<-doneCh
		if runErr == nil {
			return OpenResult{}, errors.New("tunnel closed before completing handshake")
		}
		return OpenResult{}, runErr
	case <-connectTimer.C:
		cancel()
		<-doneCh
		return OpenResult{}, fmt.Errorf("timed out after %v connecting to edge server", m.cfg.ConnectTimeout)
	case <-ctx.Done():
		cancel()
		<-doneCh
		return OpenResult{}, ctx.Err()
	}

	entry := &managedTunnel{
		id:          tunnelID,
		url:         assignedURL,
		localTarget: localTarget,
		authMode:    authMode,
		createdAt:   createdAt,
		expiresAt:   expiresAt,
		cancel:      cancel,
		done:        doneCh,
	}

	m.mu.Lock()
	m.pending--
	releasedPending = true
	select {
	case <-doneCh:
		m.mu.Unlock()
		return OpenResult{}, errors.New("tunnel disconnected immediately after handshake")
	default:
		m.tunnels[tunnelID] = entry
		m.mu.Unlock()
	}

	slog.Info("MCP managed tunnel opened",
		"id", tunnelID,
		"url", assignedURL,
		"local_target", localTarget,
		"auth_mode", authMode,
		"ttl_seconds", int(ttl.Seconds()),
	)

	return OpenResult{
		ID:          tunnelID,
		URL:         assignedURL,
		LocalTarget: localTarget,
		AuthMode:    authMode,
		Username:    username,
		Secret:      secret,
		WAGProfile:  wagProfile,
		WAGScopes:   wagScopes,
		ExpiresAt:   expiresAt.UTC(),
		TTLSeconds:  int(ttl.Seconds()),
	}, nil
}

// List returns active MCP-managed tunnels sorted by creation time.
func (m *TunnelManager) List() []TunnelSummary {
	now := time.Now()
	m.mu.Lock()
	items := make([]TunnelSummary, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		rem := int(t.expiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		items = append(items, TunnelSummary{
			ID:               t.id,
			URL:              t.url,
			LocalTarget:      t.localTarget,
			AuthMode:         t.authMode,
			CreatedAt:        t.createdAt.UTC(),
			ExpiresAt:        t.expiresAt.UTC(),
			RemainingSeconds: rem,
		})
	}
	m.mu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.Before(items[j].CreatedAt)
	})
	return items
}

// Close terminates a specific MCP-managed tunnel by ID and waits for clean shutdown.
func (m *TunnelManager) Close(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return errors.New("tunnel id is required")
	}

	m.mu.Lock()
	entry, ok := m.tunnels[trimmed]
	if ok {
		delete(m.tunnels, trimmed)
	}
	m.mu.Unlock()

	if !ok {
		return fmt.Errorf("tunnel %q not found", trimmed)
	}

	entry.cancel()
	<-entry.done
	return nil
}

// CloseAll terminates all active MCP-managed tunnels and waits for their goroutines to finish.
func (m *TunnelManager) CloseAll() {
	m.mu.Lock()
	entries := make([]*managedTunnel, 0, len(m.tunnels))
	for _, entry := range m.tunnels {
		entries = append(entries, entry)
	}
	clear(m.tunnels)
	m.mu.Unlock()

	for _, entry := range entries {
		entry.cancel()
	}
	for _, entry := range entries {
		<-entry.done
	}
}
