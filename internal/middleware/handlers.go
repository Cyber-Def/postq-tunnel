package middleware

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
)

type subdomainCtxKey struct{}

// WithSubdomain attaches the resolved tunnel subdomain to ctx for structured security logging.
func WithSubdomain(ctx context.Context, subdomain string) context.Context {
	return context.WithValue(ctx, subdomainCtxKey{}, subdomain)
}

// SubdomainFromContext returns the tunnel subdomain attached to ctx, or "".
func SubdomainFromContext(ctx context.Context) string {
	sub, _ := ctx.Value(subdomainCtxKey{}).(string)
	return sub
}

func clientIPString(r *http.Request, trustedProxies []*net.IPNet) string {
	if ip := ClientIP(r, trustedProxies); ip != nil {
		return ip.String()
	}
	return r.RemoteAddr
}

// sanitizeLogPath caps length and strips control characters before writing untrusted paths to logs.
func sanitizeLogPath(raw string) string {
	const maxLen = 128
	var b strings.Builder
	b.Grow(min(len(raw), maxLen))
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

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
			metrics.AddForbidden()
			slog.Warn("IP blocked by whitelist",
				"event", "ip_blocked",
				"subdomain", SubdomainFromContext(r.Context()),
				"ip", clientIPString(r, trustedProxies),
			)
			http.Error(w, "Forbidden: IP is not within the allowed VPN/Corporate whitelist", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// PathAllowlistMiddleware restricts access to explicitly allowed URL path prefixes
// (e.g., "/v1/", "/mcp", "/webhook/") and blocks path traversal attempts.
func PathAllowlistMiddleware(allowedPaths []string, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allowedPaths) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		if !IsPathAllowed(r.URL, allowedPaths) {
			metrics.AddForbidden()
			slog.Warn("Path blocked by allowlist",
				"event", "path_blocked",
				"subdomain", SubdomainFromContext(r.Context()),
				"ip", clientIPString(r, trustedProxies),
				"path", sanitizeLogPath(r.URL.Path),
			)
			http.Error(w, "Forbidden: path is not in tunnel allowlist", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// IsPathAllowed checks path safety and matches the configured URL path prefixes.
func IsPathAllowed(u *url.URL, allowedPaths []string) bool {
	// Reject raw or percent-encoded path traversal and backslashes.
	urlPath := u.Path
	lowerEscaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(urlPath, "\\") ||
		strings.Contains(u.RawPath, "\\") ||
		strings.Contains(lowerEscaped, "%5c") ||
		strings.Contains(lowerEscaped, "%2e%2e") ||
		strings.Contains(lowerEscaped, "..") {
		return false
	}
	for _, seg := range strings.Split(urlPath, "/") {
		if seg == ".." {
			return false
		}
	}
	if len(allowedPaths) == 0 {
		return true
	}

	if urlPath == "" {
		urlPath = "/"
	}
	hasTrailingSlash := len(urlPath) > 1 && strings.HasSuffix(urlPath, "/")
	cleaned := path.Clean(urlPath)
	if hasTrailingSlash && cleaned != "/" {
		cleaned += "/"
	}

	for _, allowed := range allowedPaths {
		if allowed == "/" {
			return true
		}
		if strings.HasSuffix(allowed, "/") {
			if strings.HasPrefix(cleaned, allowed) {
				return true
			}
			continue
		}
		if cleaned == allowed || strings.HasPrefix(cleaned, allowed+"/") {
			return true
		}
	}
	return false
}

// cloneWithoutHeaders returns a shallow copy of r with the specified headers removed,
// preventing edge credentials from leaking to tunneled upstream services.
func cloneWithoutHeaders(r *http.Request, names ...string) *http.Request {
	r2 := r.Clone(r.Context())
	for _, name := range names {
		r2.Header.Del(name)
	}
	return r2
}

// BasicAuthMiddleware enforces HTTP Basic Auth with brute-force lockout.
// Missing Authorization headers trigger a normal 401 challenge without recording a failure;
// only invalid credentials count toward lockout, and valid credentials clear prior failures.
// Edge credentials are stripped from the request before forwarding upstream.
func BasicAuthMiddleware(expectedUser, expectedPass string, limiter *ratelimit.AuthFailLimiter, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedUser == "" && expectedPass == "" {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := clientIPString(r, trustedProxies)
		sub := SubdomainFromContext(r.Context())

		if limiter != nil && limiter.IsBlocked(clientIP) {
			metrics.AddAuthLockout()
			slog.Warn("Basic Auth: IP blocked due to too many failures",
				"event", "auth_locked_out",
				"subdomain", sub,
				"ip", clientIP,
				"auth_mode", "basic",
			)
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
			metrics.AddAuthFailure()
			if limiter != nil {
				limiter.RecordFailure(clientIP)
			}
			slog.Warn("Basic Auth failed",
				"event", "auth_failed",
				"subdomain", sub,
				"ip", clientIP,
				"auth_mode", "basic",
			)
			w.Header().Set("WWW-Authenticate", `Basic realm="QTUN Protected Tunnel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		if limiter != nil {
			limiter.RecordSuccess(clientIP)
		}

		next.ServeHTTP(w, cloneWithoutHeaders(r, "Authorization"))
	})
}

// extractAPIKey extracts a credential from "Authorization: Bearer <key>" or "X-API-Key: <key>".
// provided reports whether any auth header was sent; validFormat reports whether it had a valid form.
func extractAPIKey(r *http.Request) (key string, provided bool, validFormat bool) {
	if authz := r.Header.Get("Authorization"); authz != "" {
		const bearerPrefix = "bearer "
		if len(authz) > len(bearerPrefix) && strings.EqualFold(authz[:len(bearerPrefix)], bearerPrefix) {
			tok := strings.TrimSpace(authz[len(bearerPrefix):])
			if tok != "" {
				return tok, true, true
			}
		}
		return "", true, false
	}
	if xKey := r.Header.Get("X-API-Key"); xKey != "" {
		tok := strings.TrimSpace(xKey)
		if tok != "" {
			return tok, true, true
		}
		return "", true, false
	}
	return "", false, false
}

// APIKeyMiddleware enforces Bearer token (Authorization: Bearer ...) or X-API-Key authentication
// using constant-time comparison across all configured keys and shared brute-force lockout.
// Valid edge credentials are stripped before forwarding upstream.
func APIKeyMiddleware(keys [][]byte, limiter *ratelimit.AuthFailLimiter, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(keys) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := clientIPString(r, trustedProxies)
		sub := SubdomainFromContext(r.Context())

		if limiter != nil && limiter.IsBlocked(clientIP) {
			metrics.AddAuthLockout()
			slog.Warn("API Key Auth: IP blocked due to too many failures",
				"event", "auth_locked_out",
				"subdomain", sub,
				"ip", clientIP,
				"auth_mode", "api_key",
			)
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too Many Requests: temporarily locked out", http.StatusTooManyRequests)
			return
		}

		candidate, provided, validFormat := extractAPIKey(r)
		if !provided {
			w.Header().Set("WWW-Authenticate", `Bearer realm="QTUN Protected Tunnel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		matched := 0
		if validFormat {
			candBytes := []byte(candidate)
			for _, valid := range keys {
				matched |= subtle.ConstantTimeCompare(candBytes, valid)
			}
		}

		if matched != 1 {
			metrics.AddAuthFailure()
			if limiter != nil {
				limiter.RecordFailure(clientIP)
			}
			slog.Warn("API Key Auth failed",
				"event", "auth_failed",
				"subdomain", sub,
				"ip", clientIP,
				"auth_mode", "api_key",
			)
			w.Header().Set("WWW-Authenticate", `Bearer realm="QTUN Protected Tunnel"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		if limiter != nil {
			limiter.RecordSuccess(clientIP)
		}

		next.ServeHTTP(w, cloneWithoutHeaders(r, "Authorization", "X-API-Key"))
	})
}

// RateLimitMiddleware enforces per-IP requests-per-second rate limiting for a tunnel.
func RateLimitMiddleware(limiter *ratelimit.IPRateLimiter, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter == nil {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := clientIPString(r, trustedProxies)
		if !limiter.Allow(clientIP) {
			metrics.AddRateLimited()
			slog.Warn("Request rate-limited",
				"event", "rate_limited",
				"subdomain", SubdomainFromContext(r.Context()),
				"ip", clientIP,
				"limit_type", "rps",
			)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too Many Requests: rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// ConcurrencyMiddleware caps active in-flight requests per tunnel and per client IP.
func ConcurrencyMiddleware(limiter *ratelimit.ConcurrencyLimiter, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter == nil {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := clientIPString(r, trustedProxies)
		release, ok, reason := limiter.Acquire(clientIP)
		if !ok {
			metrics.AddRateLimited()
			slog.Warn("Request rejected by concurrency limit",
				"event", "rate_limited",
				"subdomain", SubdomainFromContext(r.Context()),
				"ip", clientIP,
				"limit_type", reason,
			)
			w.Header().Set("Retry-After", "5")
			http.Error(w, "Too Many Requests: concurrent request limit exceeded", http.StatusTooManyRequests)
			return
		}
		defer release()

		next.ServeHTTP(w, r)
	})
}

// BodySizeMiddleware enforces an upper bound on HTTP request body size.
func BodySizeMiddleware(maxBytes int64, trustedProxies []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if maxBytes <= 0 {
			next.ServeHTTP(w, r)
			return
		}

		if r.ContentLength > maxBytes {
			slog.Warn("Request body exceeds tunnel limit",
				"event", "body_too_large",
				"subdomain", SubdomainFromContext(r.Context()),
				"ip", clientIPString(r, trustedProxies),
				"max_bytes", maxBytes,
			)
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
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
