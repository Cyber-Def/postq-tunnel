package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/insight"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/middleware"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/server"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/version"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/logger"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/tunnel"
	"github.com/caddyserver/certmagic"
)

const (
	// maxConcurrentHandshakes bounds parallel TLS/protocol handshakes to protect CPU/RAM under flood.
	maxConcurrentHandshakes = 64
	shutdownTimeout         = 10 * time.Second
)

type serverConfig struct {
	ShowVersion          bool
	Healthcheck          bool
	HTTPAddr             string
	PQCAddr              string
	MetricsAddr          string
	Domain               string
	Email                string
	Token                string
	TLSCertFile          string
	TLSKeyFile           string
	TrustedProxies       string
	WAGConfigFile        string
	MaxResponseTimeout   time.Duration
	AllowUnauthenticated bool
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDurationOrDefault(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func parseServerFlags() serverConfig {
	cfg := serverConfig{}
	flag.BoolVar(&cfg.ShowVersion, "version", false, "Print version information and exit")
	flag.BoolVar(&cfg.Healthcheck, "healthcheck", false, "Probe local /healthz endpoint and exit with status 0/1")
	flag.StringVar(&cfg.HTTPAddr, "http-addr", envOrDefault("QTUN_HTTP_ADDR", ":8080"), "HTTP listen address in local mode")
	flag.StringVar(&cfg.PQCAddr, "pqc-addr", envOrDefault("QTUN_PQC_ADDR", ":4443"), "PQC TLS agent control plane listen address")
	flag.StringVar(&cfg.MetricsAddr, "metrics-addr", envOrDefault("QTUN_METRICS_ADDR", "127.0.0.1:9090"), "Metrics and health endpoints listen address")
	flag.StringVar(&cfg.Domain, "domain", os.Getenv("QTUN_DOMAIN"), "Base domain for automatic HTTPS (e.g., tunnels.example.com)")
	flag.StringVar(&cfg.Email, "email", os.Getenv("QTUN_EMAIL"), "ACME registration email for Let's Encrypt")
	flag.StringVar(&cfg.Token, "token", os.Getenv("QTUN_TOKEN"), "Comma-separated agent authentication tokens")
	flag.StringVar(&cfg.TLSCertFile, "tls-cert", os.Getenv("QTUN_TLS_CERT"), "Optional TLS certificate PEM file for the PQC control plane")
	flag.StringVar(&cfg.TLSKeyFile, "tls-key", os.Getenv("QTUN_TLS_KEY"), "Optional TLS private key PEM file for the PQC control plane")
	flag.StringVar(&cfg.TrustedProxies, "trusted-proxies", os.Getenv("QTUN_TRUSTED_PROXIES"), "Comma-separated trusted reverse proxy CIDRs for X-Forwarded-For")
	flag.StringVar(&cfg.WAGConfigFile, "wag-config", os.Getenv("QTUN_WAG_CONFIG"), "Path to Workload Authorization Grant (WAG) JSON config file (env: QTUN_WAG_CONFIG)")
	flag.DurationVar(&cfg.MaxResponseTimeout, "max-response-timeout", envDurationOrDefault("QTUN_MAX_RESPONSE_TIMEOUT", server.DefaultMaxResponseTimeout), "Maximum per-tunnel upstream response header timeout allowed by agents (env: QTUN_MAX_RESPONSE_TIMEOUT)")
	flag.BoolVar(&cfg.AllowUnauthenticated, "allow-unauthenticated", envBool("QTUN_ALLOW_UNAUTHENTICATED"), "Allow agents to connect without QTUN_TOKEN (unsafe in production)")
	flag.Parse()
	return cfg
}

func runHealthcheck(metricsAddr string) int {
	host, port, err := net.SplitHostPort(metricsAddr)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	probeURL := fmt.Sprintf("http://%s/healthz", net.JoinHostPort(host, port))
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get(probeURL)
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "insight" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := insight.RunCLI(ctx, "qtunnel", os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "qtunnel insight error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	cfg := parseServerFlags()

	if cfg.ShowVersion {
		version.PrintBanner("qtunnel (Edge Server)")
		return
	}

	if cfg.Healthcheck {
		os.Exit(runHealthcheck(cfg.MetricsAddr))
	}

	logger.InitLogger()
	slog.Info("PostQ-Tunnel Edge Server starting (PQC-Ready)...", "version", version.Version)

	// Enforce authentication in production mode unless explicitly overridden.
	allowUnauth := cfg.AllowUnauthenticated
	if cfg.Token == "" {
		if cfg.Domain != "" && !allowUnauth {
			logger.Fatal("QTUN_TOKEN (or -token) is required when QTUN_DOMAIN is set; pass -allow-unauthenticated only if intentionally open")
		}
		allowUnauth = true
		slog.Warn("No QTUN_TOKEN configured: accepting unauthenticated agents (local development only)")
	}
	authenticator := server.NewTokenAuthenticator(cfg.Token, allowUnauth)

	var trustedProxies []*net.IPNet
	if cfg.TrustedProxies != "" {
		var err error
		trustedProxies, err = middleware.ParseCIDRs(strings.Split(cfg.TrustedProxies, ","))
		if err != nil {
			logger.Fatal("Invalid QTUN_TRUSTED_PROXIES configuration", "error", err)
		}
	}

	var wagMgr *server.WAGManager
	if cfg.WAGConfigFile != "" {
		wagCfg, err := server.LoadWAGConfigFile(cfg.WAGConfigFile)
		if err != nil {
			logger.Fatal("Invalid QTUN_WAG_CONFIG file", "path", cfg.WAGConfigFile, "error", err)
		}
		wagMgr, err = server.NewWAGManager(wagCfg)
		if err != nil {
			logger.Fatal("Failed to initialize WAG manager", "error", err)
		}
		slog.Info("Workload Authorization Grant (WAG) edge gateway enabled",
			"profiles", wagMgr.ProfileNames(),
			"signing_alg", string(wagMgr.SigningAlgorithm()),
			"signing_pqc", wagMgr.SigningAlgorithm().IsPQC(),
		)
	}

	registry := server.NewRegistry()
	authLimiter := ratelimit.NewAuthFailLimiter()
	defer authLimiter.Close()

	proxyHandler := server.BuildHandler(registry, server.ProxyConfig{
		BaseDomain:     cfg.Domain,
		TrustedProxies: trustedProxies,
		AuthLimiter:    authLimiter,
		WAGManager:     wagMgr,
	})

	// Graceful shutdown context.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Metrics and Health server (with timeouts and graceful shutdown).
	metricsMux := http.NewServeMux()
	metricsMux.HandleFunc("/metrics", metrics.MetricsHandler)
	metricsMux.HandleFunc("/healthz", metrics.HealthzHandler)
	metricsMux.HandleFunc("/readyz", metrics.ReadyzHandler)

	metricsSrv := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		slog.Info("Metrics server listening", "addr", cfg.MetricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("Metrics server failed", "error", err)
		}
	}()

	// 2. Configure CertMagic On-Demand TLS if QTUN_DOMAIN is set.
	var magic *certmagic.Config
	if cfg.Domain != "" {
		certmagic.DefaultACME.Email = cfg.Email
		certmagic.DefaultACME.Agreed = true

		baseDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.Domain), "."))
		certmagic.Default.OnDemand = &certmagic.OnDemandConfig{
			DecisionFunc: func(_ context.Context, name string) error {
				normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
				if normalized == baseDomain {
					return nil
				}
				sub, err := server.ExtractSubdomain(normalized, baseDomain)
				if err != nil {
					return fmt.Errorf("certificate denied for %q: %w", name, err)
				}
				if !registry.HasTunnel(sub) {
					return fmt.Errorf("certificate denied: tunnel %q is not active", sub)
				}
				return nil
			},
		}
		magic = certmagic.NewDefault()
	}

	// 3. Build PQC Control Plane TLS configuration.
	pqcTLSConfig := buildControlPlaneTLS(cfg, magic)

	// 4. Start the PQC control plane for connecting agents.
	pqcReady := make(chan struct{})
	go startPQCListener(ctx, cfg.PQCAddr, pqcTLSConfig, registry, authenticator, cfg.Domain, cfg.MaxResponseTimeout, wagMgr, pqcReady)

	select {
	case <-pqcReady:
		metrics.SetReady(true)
	case <-ctx.Done():
		return
	}

	// 5. Run Edge Proxy (local HTTP mode vs production Automatic HTTPS with On-Demand TLS).
	if cfg.Domain == "" {
		slog.Info("No QTUN_DOMAIN set. Starting local HTTP proxy", "addr", cfg.HTTPAddr)
		httpSrv := &http.Server{
			Addr:              cfg.HTTPAddr,
			Handler:           proxyHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Fatal("Proxy error", "error", err)
			}
		}()

		<-ctx.Done()
		gracefulShutdown(registry, metricsSrv, httpSrv)
		return
	}

	slog.Info("Starting Automatic HTTPS edge proxy with On-Demand TLS", "domain", cfg.Domain)

	// HTTP-01 ACME challenge + HTTPS redirect server on :80.
	redirectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := "https://" + r.Host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
	var httpChallengeHandler http.Handler = redirectHandler
	if len(magic.Issuers) > 0 {
		if acmeIssuer, ok := magic.Issuers[0].(*certmagic.ACMEIssuer); ok {
			httpChallengeHandler = acmeIssuer.HTTPChallengeHandler(redirectHandler)
		}
	}

	httpRedirectSrv := &http.Server{
		Addr:              ":80",
		Handler:           httpChallengeHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := httpRedirectSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal("HTTP challenge/redirect server error", "error", err)
		}
	}()

	httpsSrv := &http.Server{
		Addr:              ":443",
		Handler:           proxyHandler,
		TLSConfig:         magic.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := httpsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal("HTTPS edge server error", "error", err)
		}
	}()

	<-ctx.Done()
	gracefulShutdown(registry, metricsSrv, httpRedirectSrv, httpsSrv)
}

func buildControlPlaneTLS(cfg serverConfig, magic *certmagic.Config) *tls.Config {
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			logger.Fatal("Both -tls-cert and -tls-key must be provided together")
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			logger.Fatal("Failed to load PQC control plane TLS keypair", "error", err)
		}
		slog.Info("Loaded custom TLS certificate for PQC control plane", "fingerprint_sha256", tunnel.CertFingerprintSHA256(&cert))
		return tunnel.ServerTLSConfig(&cert, nil)
	}

	if magic != nil {
		slog.Info("Using CertMagic managed certificate for PQC control plane", "domain", cfg.Domain)
		return tunnel.ServerTLSConfig(nil, magic.GetCertificate)
	}

	dummy := tunnel.GenerateDummyCert()
	slog.Warn("Using ephemeral self-signed TLS certificate for PQC control plane (local dev only)",
		"fingerprint_sha256", tunnel.CertFingerprintSHA256(dummy))
	return tunnel.ServerTLSConfig(dummy, nil)
}

func gracefulShutdown(registry core.TunnelRegistry, servers ...*http.Server) {
	metrics.SetReady(false)
	slog.Info("Shutting down Edge Server gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	for _, srv := range servers {
		if srv == nil {
			continue
		}
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("HTTP server shutdown error", "addr", srv.Addr, "error", err)
		}
	}

	slog.Info("Closing all active agent tunnels...", "count", registry.TunnelCount())
	registry.CloseAll()
}

func startPQCListener(
	ctx context.Context,
	addr string,
	tlsCfg *tls.Config,
	registry core.TunnelRegistry,
	authenticator core.Authenticator,
	baseDomain string,
	maxResponseTimeout time.Duration,
	wagMgr *server.WAGManager,
	ready chan<- struct{},
) {
	l, err := tunnel.ListenPQCWithConfig(addr, tlsCfg)
	if err != nil {
		logger.Fatal("Failed to start PQC listener", "error", err)
	}
	slog.Info("PQC Transport running for local agents", "addr", addr)
	close(ready)

	limiter := ratelimit.NewHandshakeLimiter()
	defer limiter.Close()

	handshakeSem := make(chan struct{}, maxConcurrentHandshakes)

	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		// Drop connections exceeding per-IP rate limit before any TLS handshake.
		if !limiter.Allow(conn.RemoteAddr().String()) {
			metrics.AddNetError()
			_ = conn.Close()
			continue
		}

		// Enforce global concurrency cap on in-flight handshakes.
		select {
		case handshakeSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-handshakeSem }()
				handleAgentConnection(ctx, c, registry, authenticator, baseDomain, maxResponseTimeout, wagMgr)
			}(conn)
		default:
			metrics.AddNetError()
			_ = conn.Close()
		}
	}
}

func handleAgentConnection(
	ctx context.Context,
	conn net.Conn,
	registry core.TunnelRegistry,
	authenticator core.Authenticator,
	baseDomain string,
	maxResponseTimeout time.Duration,
	wagMgr *server.WAGManager,
) {
	start := time.Now()
	remoteIP := conn.RemoteAddr().String()
	if h, _, err := net.SplitHostPort(remoteIP); err == nil {
		remoteIP = h
	}

	// Total connection + TLS + protocol handshake timeout (10 seconds).
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return
	}

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		metrics.AddNetError()
		_ = conn.Close()
		return
	}

	if err := tunnel.VerifyPQCState(tlsConn.ConnectionState()); err != nil {
		metrics.AddNetError()
		slog.Warn("Rejected non-PQC agent connection", "event", "pqc_rejected", "remote_ip", remoteIP, "error", err)
		_ = conn.Close()
		return
	}

	session, err := tunnel.ServerSession(tlsConn)
	if err != nil {
		metrics.AddNetError()
		_ = conn.Close()
		return
	}

	stream, err := session.Accept()
	if err != nil {
		metrics.AddNetError()
		_ = session.Close()
		return
	}
	defer func() { _ = stream.Close() }()

	// Stream handshake deadline.
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := core.ReadHandshake(stream)
	if err != nil {
		metrics.AddNetError()
		_ = session.Close()
		return
	}

	metrics.ObserveHandshake(time.Since(start).Milliseconds())

	if req.Version != core.ProtocolVersion {
		_ = core.WriteHandshakeResp(stream, core.HandshakeResp{
			Success: false,
			Error:   fmt.Sprintf("Unsupported protocol version %q (server requires %s)", req.Version, core.ProtocolVersion),
		})
		_ = session.Close()
		return
	}

	authed, authErr := authenticator.Authenticate(req.Token)
	if authErr != nil || !authed {
		slog.Warn("Agent authentication failed", "event", "agent_auth_failed", "remote_ip", remoteIP)
		_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: "Authentication failed: invalid or missing token"})
		_ = session.Close()
		return
	}

	subdomain := strings.ToLower(strings.TrimSpace(req.Subdomain))
	if !server.SubdomainRegex.MatchString(subdomain) {
		_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: "Invalid subdomain: use only a-z, 0-9, hyphens (max 63 chars)"})
		_ = session.Close()
		return
	}

	policy, err := server.BuildPolicyWithWAG(req, maxResponseTimeout, wagMgr)
	if err != nil {
		_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
		_ = session.Close()
		return
	}

	if err := registry.Register(subdomain, session, policy); err != nil {
		_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
		_ = session.Close()
		return
	}

	assignedURL := subdomain
	if baseDomain != "" {
		assignedURL = fmt.Sprintf("https://%s.%s", subdomain, baseDomain)
	}

	// Send handshake response while stream and connection deadlines are still enforced.
	if err := core.WriteHandshakeResp(stream, core.HandshakeResp{Success: true, AssignedURL: assignedURL}); err != nil {
		registry.Unregister(subdomain, session)
		_ = session.Close()
		return
	}

	// Reset underlying connection deadline for long-lived multiplexed streams.
	_ = conn.SetDeadline(time.Time{})

	mountedAt := time.Now()
	metrics.AddActiveTunnel(1)
	slog.Info("Subdomain Mounted",
		"event", "tunnel_mounted",
		"subdomain", subdomain,
		"active_tunnels", registry.TunnelCount(),
		"auth_mode", server.AuthModeLabel(policy),
		"wag_profile", policy.WAGProfile,
		"ip_whitelist_rules", len(policy.AllowCIDRs),
		"allow_paths", len(policy.AllowPaths),
		"host_rewrite", policy.HostHeader != "",
		"response_timeout_sec", int(policy.ResponseTimeout.Seconds()),
		"max_rps", policy.MaxRPS,
		"max_concurrency", policy.MaxConcurrency,
		"max_concurrency_per_ip", policy.MaxConcurrencyPerIP,
		"max_body_bytes", policy.MaxBodyBytes,
	)

	go func() {
		select {
		case <-session.CloseChan():
		case <-ctx.Done():
			_ = session.Close()
			<-session.CloseChan()
		}
		if registry.Unregister(subdomain, session) {
			metrics.AddActiveTunnel(-1)
			slog.Info("Subdomain Unmounted",
				"event", "tunnel_unmounted",
				"subdomain", subdomain,
				"active_tunnels", registry.TunnelCount(),
				"duration_sec", int(time.Since(mountedAt).Seconds()),
			)
		}
	}()
}
