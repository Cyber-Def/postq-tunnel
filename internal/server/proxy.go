package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/Cyber-Def/postq-tunnel/internal/middleware"
	"github.com/Cyber-Def/postq-tunnel/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/pkg/ratelimit"
)

// SubdomainRegex validates DNS-safe subdomain labels: lowercase letters, digits, hyphens; 1-63 chars.
var SubdomainRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]$|^[a-z0-9]$`)

// ProxyConfig configures edge reverse proxy routing and middleware enforcement.
type ProxyConfig struct {
	BaseDomain     string
	TrustedProxies []*net.IPNet
	AuthLimiter    *ratelimit.AuthFailLimiter
}

type subdomainContextKey struct{}

// ExtractSubdomain parses an HTTP Host header and extracts a validated lowercase tunnel subdomain.
// When baseDomain is non-empty, host must be a direct subdomain of baseDomain (<sub>.<baseDomain>).
// When baseDomain is empty (local development), host must have at least two DNS labels (e.g. demo.localhost).
func ExtractSubdomain(hostHeader, baseDomain string) (string, error) {
	host := strings.TrimSpace(hostHeader)
	if host == "" {
		return "", errors.New("empty host header")
	}

	// Safely strip port for IPv4, hostname, and bracketed IPv6 ([::1]:8080).
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		// Handle bare bracketed IPv6 without port (e.g. [::1]).
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}

	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return "", fmt.Errorf("host %q is not a valid tunnel hostname", hostHeader)
	}

	var sub string
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(baseDomain), "."))
	if base != "" {
		suffix := "." + base
		if !strings.HasSuffix(host, suffix) {
			return "", fmt.Errorf("host %q does not belong to base domain %q", host, base)
		}
		sub = strings.TrimSuffix(host, suffix)
	} else {
		dotIdx := strings.IndexByte(host, '.')
		if dotIdx <= 0 {
			return "", fmt.Errorf("host %q has no subdomain label", host)
		}
		sub = host[:dotIdx]
	}

	if !SubdomainRegex.MatchString(sub) {
		return "", fmt.Errorf("invalid subdomain %q", sub)
	}
	return sub, nil
}

// BuildHandler creates the full Edge HTTP handler with host validation, per-tunnel security
// middleware (IP whitelist, Basic Auth + lockout), and Yamux-backed reverse proxying.
func BuildHandler(registry core.TunnelRegistry, cfg ProxyConfig) http.Handler {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			subdomain, _ := ctx.Value(subdomainContextKey{}).(string)
			if subdomain == "" {
				metrics.AddNetError()
				return nil, errors.New("missing subdomain in request context")
			}

			stream, err := registry.OpenStream(subdomain)
			if err != nil {
				metrics.AddNetError()
				slog.Error("Proxy dial error", "subdomain", subdomain, "error", err)
				return nil, err
			}
			return &metrics.TrackedConn{Conn: stream}, nil
		},
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			subdomain, _ := pr.In.Context().Value(subdomainContextKey{}).(string)
			pr.SetURL(&url.URL{
				Scheme: "http",
				Host:   subdomain + ".tunnel.internal",
			})
			// Preserve original Host header for the local backend service.
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: transport,
		ErrorLog:  slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			metrics.AddNetError()
			slog.Error("Reverse proxy error", "host", r.Host, "path", r.URL.Path, "error", err)
			http.Error(w, "Bad Gateway: unable to reach tunneled service", http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subdomain, err := ExtractSubdomain(r.Host, cfg.BaseDomain)
		if err != nil {
			http.Error(w, "Not Found: invalid tunnel host", http.StatusNotFound)
			return
		}

		policy, ok := registry.GetPolicy(subdomain)
		if !ok {
			http.Error(w, "Not Found: tunnel is offline or does not exist", http.StatusNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), subdomainContextKey{}, subdomain)
		reqWithSub := r.WithContext(ctx)

		handler := middleware.Chain(
			reverseProxy,
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.IPWhitelistMiddleware(policy.AllowCIDRs, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.BasicAuthMiddleware(policy.BasicAuthUsr, policy.BasicAuthPwd, cfg.AuthLimiter, cfg.TrustedProxies, next)
			}),
		)

		handler.ServeHTTP(w, reqWithSub)
	})
}

// BuildProxy returns an edge HTTP handler with default ProxyConfig (local development defaults).
func BuildProxy(registry core.TunnelRegistry) http.Handler {
	return BuildHandler(registry, ProxyConfig{})
}
