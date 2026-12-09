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

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/middleware"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
)

// SubdomainRegex validates DNS-safe subdomain labels: lowercase letters, digits, hyphens; 1-63 chars.
var SubdomainRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]$|^[a-z0-9]$`)

// ProxyConfig configures edge reverse proxy routing and middleware enforcement.
type ProxyConfig struct {
	BaseDomain     string
	TrustedProxies []*net.IPNet
	AuthLimiter    *ratelimit.AuthFailLimiter
	WAGManager     *WAGManager
}

type requestStateContextKey struct{}

type requestProxyState struct {
	subdomain string
	policy    core.TunnelPolicy
	transport http.RoundTripper
}

type contextRoundTripper struct {
	fallback http.RoundTripper
}

func (rt contextRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if state, ok := req.Context().Value(requestStateContextKey{}).(*requestProxyState); ok && state.transport != nil {
		return state.transport.RoundTrip(req)
	}
	return rt.fallback.RoundTrip(req)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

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
// middleware (IP whitelist, RPS/concurrency limits, Basic Auth / API Key + lockout,
// path allowlist, body size cap), Host header rewriting, and Yamux-backed reverse proxying.
func BuildHandler(registry core.TunnelRegistry, cfg ProxyConfig) http.Handler {
	fallbackTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			state, _ := ctx.Value(requestStateContextKey{}).(*requestProxyState)
			if state == nil || state.subdomain == "" {
				metrics.AddNetError()
				return nil, errors.New("missing subdomain in request context")
			}

			stream, err := registry.OpenStream(state.subdomain)
			if err != nil {
				metrics.AddNetError()
				slog.Error("Proxy dial error", "event", "upstream_error", "subdomain", state.subdomain, "error", err)
				return nil, err
			}
			return &metrics.TrackedConn{Conn: stream}, nil
		},
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: DefaultResponseTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			state, _ := pr.In.Context().Value(requestStateContextKey{}).(*requestProxyState)
			subdomain := ""
			hostOverride := ""
			if state != nil {
				subdomain = state.subdomain
				hostOverride = state.policy.HostHeader
			}
			pr.SetURL(&url.URL{
				Scheme: "http",
				Host:   subdomain + ".tunnel.internal",
			})
			if hostOverride != "" {
				pr.Out.Host = hostOverride
			} else {
				// Preserve original Host header for the local backend service by default.
				pr.Out.Host = pr.In.Host
			}
			pr.SetXForwarded()
		},
		// Flush immediately for SSE (vLLM/OpenAI streaming, MCP Streamable HTTP) and NDJSON streams.
		FlushInterval: -1,
		Transport:     contextRoundTripper{fallback: fallbackTransport},
		ErrorLog:      slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			state, _ := r.Context().Value(requestStateContextKey{}).(*requestProxyState)
			sub := middleware.SubdomainFromContext(r.Context())
			clientIP := r.RemoteAddr
			if ip := middleware.ClientIP(r, cfg.TrustedProxies); ip != nil {
				clientIP = ip.String()
			}

			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				slog.Warn("Request body exceeded limit during streaming read",
					"event", "body_too_large",
					"subdomain", sub,
					"ip", clientIP,
					"max_bytes", maxBytesErr.Limit,
				)
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}

			if isTimeoutError(err) {
				metrics.AddUpstreamTimeout()
				timeoutSec := int(DefaultResponseTimeout.Seconds())
				if state != nil && state.policy.ResponseTimeout > 0 {
					timeoutSec = int(state.policy.ResponseTimeout.Seconds())
				}
				slog.Error("Upstream response header timeout",
					"event", "upstream_timeout",
					"subdomain", sub,
					"ip", clientIP,
					"timeout_sec", timeoutSec,
				)
				http.Error(w, "Gateway Timeout: tunneled service did not respond in time", http.StatusGatewayTimeout)
				return
			}

			metrics.AddNetError()
			slog.Error("Reverse proxy error",
				"event", "upstream_error",
				"subdomain", sub,
				"host", r.Host,
				"error", err,
			)
			http.Error(w, "Bad Gateway: unable to reach tunneled service", http.StatusBadGateway)
		},
	}

	concreteReg, _ := registry.(*Registry)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subdomain, err := ExtractSubdomain(r.Host, cfg.BaseDomain)
		if err != nil {
			http.Error(w, "Not Found: invalid tunnel host", http.StatusNotFound)
			return
		}

		var (
			policy      core.TunnelPolicy
			rateLimiter *ratelimit.IPRateLimiter
			concLimiter *ratelimit.ConcurrencyLimiter
			transport   http.RoundTripper
		)

		if concreteReg != nil {
			entry, ok := concreteReg.getEntry(subdomain)
			if !ok {
				http.Error(w, "Not Found: tunnel is offline or does not exist", http.StatusNotFound)
				return
			}
			policy = entry.policy
			rateLimiter = entry.rateLimiter
			concLimiter = entry.concLimiter
			transport = entry.transport
		} else {
			var ok bool
			policy, ok = registry.GetPolicy(subdomain)
			if !ok {
				http.Error(w, "Not Found: tunnel is offline or does not exist", http.StatusNotFound)
				return
			}
		}

		metrics.AddRequest()

		ctx := middleware.WithSubdomain(r.Context(), subdomain)
		ctx = context.WithValue(ctx, requestStateContextKey{}, &requestProxyState{
			subdomain: subdomain,
			policy:    policy,
			transport: transport,
		})
		reqWithCtx := r.WithContext(ctx)

		handler := middleware.Chain(
			reverseProxy,
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, StripUntrustedAgentHeaders(r))
				})
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.IPWhitelistMiddleware(policy.AllowCIDRs, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.RateLimitMiddleware(rateLimiter, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if policy.WAGProfile == "" {
						next.ServeHTTP(w, r)
						return
					}
					r2, handled := cfg.WAGManager.HandleTunnelRequest(w, r, subdomain, policy, cfg.BaseDomain, cfg.AuthLimiter, concLimiter, cfg.TrustedProxies)
					if handled {
						return
					}
					next.ServeHTTP(w, r2)
				})
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.BasicAuthMiddleware(policy.BasicAuthUsr, policy.BasicAuthPwd, cfg.AuthLimiter, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.APIKeyMiddleware(policy.APIKeys, cfg.AuthLimiter, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.PathAllowlistMiddleware(policy.AllowPaths, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.ConcurrencyMiddleware(concLimiter, cfg.TrustedProxies, next)
			}),
			core.ProxyMiddlewareFunc(func(next http.Handler) http.Handler {
				return middleware.BodySizeMiddleware(policy.MaxBodyBytes, cfg.TrustedProxies, next)
			}),
		)

		handler.ServeHTTP(w, reqWithCtx)
	})
}

// BuildProxy returns an edge HTTP handler with default ProxyConfig (local development defaults).
func BuildProxy(registry core.TunnelRegistry) http.Handler {
	return BuildHandler(registry, ProxyConfig{})
}
