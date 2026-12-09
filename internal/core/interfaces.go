package core

import (
	"net"
	"net/http"
	"time"

	"github.com/hashicorp/yamux"
)

// TunnelPolicy holds per-tunnel edge security and traffic constraints enforced by the proxy.
type TunnelPolicy struct {
	AllowCIDRs          []*net.IPNet
	BasicAuthUsr        string
	BasicAuthPwd        string
	APIKeys             [][]byte
	WAGProfile          string
	WAGScopes           []string
	WAGRegistrationID   string // Assigned by the registry for each WAG tunnel registration.
	AllowPaths          []string
	HostHeader          string
	ResponseTimeout     time.Duration
	MaxRPS              float64
	MaxConcurrency      int
	MaxConcurrencyPerIP int
	MaxBodyBytes        int64
}

// TunnelRegistry manages active tunnels via subdomains.
type TunnelRegistry interface {
	// Register adds a new multiplexed session and its security policy for a given subdomain.
	Register(subdomain string, session *yamux.Session, policy TunnelPolicy) error

	// Unregister removes the active tunnel session only if it matches the given session.
	// Returns true if the session was removed.
	Unregister(subdomain string, session *yamux.Session) bool

	// GetPolicy returns the security policy for a registered subdomain.
	GetPolicy(subdomain string) (TunnelPolicy, bool)

	// HasTunnel reports whether an active tunnel exists for the given subdomain.
	HasTunnel(subdomain string) bool

	// OpenStream opens a new logical connection in the session to route HTTP requests.
	OpenStream(subdomain string) (net.Conn, error)

	// TunnelCount returns the number of active tunneled agents.
	TunnelCount() int

	// CloseAll gracefully closes all active agent sessions.
	CloseAll()
}

// Authenticator validates tunnel creation requests based on predefined team/user tokens.
type Authenticator interface {
	Authenticate(token string) (bool, error)
}

// ProxyMiddleware represents a chainable HTTP middleware handler (e.g., Auth, Rate-Limit).
type ProxyMiddleware interface {
	Handle(next http.Handler) http.Handler
}

// ProxyMiddlewareFunc adapts an ordinary function to the ProxyMiddleware interface.
type ProxyMiddlewareFunc func(next http.Handler) http.Handler

// Handle calls f(next).
func (f ProxyMiddlewareFunc) Handle(next http.Handler) http.Handler {
	return f(next)
}
