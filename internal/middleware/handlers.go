package middleware

import (
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/Cyber-Def/postq-tunnel/pkg/ratelimit"
)

// ParseCIDRs parses a slice of CIDR blocks (or bare IP addresses, normalized to /32 or /128).
// Returns an error if any non-empty entry is invalid.
func ParseCIDRs(raw []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			_, ipNet, err := net.ParseCIDR(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(trimmed)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP/CIDR %q", trimmed)
		}
		bits := 128
		if v4 := ip.To4(); v4 != nil {
			ip = v4
			bits = 32
		}
		nets = append(nets, &net.IPNet{
			IP:   ip,
			Mask: net.CIDRMask(bits, bits),
		})
	}
	return nets, nil
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP determines the real client IP address.
// X-Forwarded-For is only inspected when r.RemoteAddr belongs to trustedProxies;
// in that case the header is walked right-to-left to find the first untrusted hop.
func ClientIP(r *http.Request, trustedProxies []*net.IPNet) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remoteIP := net.ParseIP(strings.TrimSpace(host))
	if remoteIP == nil {
		return nil
	}

	if len(trustedProxies) == 0 || !ipInNets(remoteIP, trustedProxies) {
		return remoteIP
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteIP
	}

	parts := strings.Split(xff, ",")
	var lastValid net.IP
	for i := len(parts) - 1; i >= 0; i-- {
		hop := net.ParseIP(strings.TrimSpace(parts[i]))
		if hop == nil {
			return remoteIP
		}
		lastValid = hop
		if !ipInNets(hop, trustedProxies) {
			return hop
		}
	}
	if lastValid != nil {
		return lastValid
	}
	return remoteIP
}

// Chain wraps handler with the given ProxyMiddleware slice in order (first middleware runs outermost).
func Chain(h http.Handler, mws ...core.ProxyMiddleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		if mws[i] != nil {
			h = mws[i].Handle(h)
		}
	}
	return h
}

// IPWhitelistMiddleware enforces connections only from allowed CIDR blocks/IPs.
// X-Forwarded-For is ignored unless r.RemoteAddr is within trustedProxies.
func IPWhitelistMiddleware(allowedCIDRs []*net.IPNet, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allowedCIDRs) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		userIP := ClientIP(r, trustedProxies)
		if !ipInNets(userIP, allowedCIDRs) {
			http.Error(w, "Forbidden: IP is not within the allowed VPN/Corporate whitelist", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// BasicAuthMiddleware enforces HTTP Basic Auth with brute-force lockout.
// Missing Authorization headers trigger a normal 401 challenge without recording a failure;
// only invalid credentials count toward lockout, and valid credentials clear prior failures.
func BasicAuthMiddleware(expectedUser, expectedPass string, limiter *ratelimit.AuthFailLimiter, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedUser == "" && expectedPass == "" {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := ""
		if ip := ClientIP(r, trustedProxies); ip != nil {
			clientIP = ip.String()
		} else {
			clientIP = r.RemoteAddr
		}

		if limiter != nil && limiter.IsBlocked(clientIP) {
			slog.Warn("Basic Auth: IP blocked due to too many failures", "ip", clientIP)
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too Many Requests: temporarily locked out", http.StatusTooManyRequests)
			return
		}

		user, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="QTUN Protected Tunnel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// Always evaluate both constant-time comparisons to avoid leaking username validity.
		userMatch := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
		passMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(expectedPass)) == 1

		if !userMatch || !passMatch {
			if limiter != nil {
				limiter.RecordFailure(clientIP)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="QTUN Protected Tunnel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		if limiter != nil {
			limiter.RecordSuccess(clientIP)
		}

		next.ServeHTTP(w, r)
	})
}

// SSOMiddleware is a placeholder for future Identity-Aware Proxy (OIDC / OAuth2) verification.
// When enabled without a configured verifier, it fails closed with 501 Not Implemented
// rather than accepting unverified cookies.
func SSOMiddleware(ssoEnabled bool, _ string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ssoEnabled {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "Not Implemented: SSO identity verification is not configured", http.StatusNotImplemented)
	})
}
