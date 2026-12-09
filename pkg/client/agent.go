package client

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/tunnel"
)

const (
	localDialTimeout    = 10 * time.Second
	halfCloseDrainLimit = 30 * time.Second
)

// RejectedError indicates the server explicitly rejected the tunnel registration
// (e.g. invalid token, occupied subdomain, protocol mismatch, invalid CIDR).
type RejectedError struct {
	Reason string
}

func (e *RejectedError) Error() string {
	return "server rejected tunnel request: " + e.Reason
}

type Config struct {
	ServerAddr          string
	Token               string
	Subdomain           string
	LocalTarget         string
	AllowCIDRs          string
	BasicAuthUsr        string
	BasicAuthPwd        string
	APIKeys             []string
	WAGProfile          string
	WAGScopes           []string
	AllowPaths          []string
	HostHeader          string
	ResponseTimeout     time.Duration
	MaxRPS              float64
	MaxConcurrency      int
	MaxConcurrencyPerIP int
	MaxBodyBytes        int64
	CACertFile          string
	Insecure            bool
	ShowVersion         bool
	OnConnected         func(assignedURL string)
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func envDurationOrDefault(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envFloatOrDefault(key string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func envIntOrDefault(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ResolveHostHeader expands the special "rewrite" keyword into localTarget and validates the header.
func ResolveHostHeader(raw, localTarget string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.EqualFold(trimmed, "rewrite") {
		trimmed = strings.TrimSpace(localTarget)
	}
	return core.ValidateHostHeader(trimmed)
}

// ParseAuth parses a "user:pass" Basic Auth credential string.
func ParseAuth(raw string) (string, string, error) {
	if raw == "" {
		return "", "", nil
	}
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid -auth format: expected 'user:pass' with non-empty username and password")
	}
	return parts[0], parts[1], nil
}

// ParseFlags parses CLI flags (with environment variable fallbacks) into a validated Config.
func ParseFlags() (*Config, error) {
	return ParseFlagSet(flag.CommandLine, os.Args[1:])
}

// ParseFlagSet parses flags from an explicit FlagSet and argument slice (useful for testing).
func ParseFlagSet(fs *flag.FlagSet, args []string) (*Config, error) {
	cfg := &Config{}
	fs.StringVar(&cfg.ServerAddr, "server", envOrDefault("QTUN_SERVER", "tunnel.local:4443"), "PQC Edge Server address (env: QTUN_SERVER)")
	fs.StringVar(&cfg.Token, "token", os.Getenv("QTUN_TOKEN"), "Authentication token for the server (env: QTUN_TOKEN)")
	fs.StringVar(&cfg.Subdomain, "sub", os.Getenv("QTUN_SUB"), "Requested subdomain, e.g. 'myapp' (env: QTUN_SUB)")
	fs.StringVar(&cfg.LocalTarget, "local", envOrDefault("QTUN_LOCAL", "localhost:8080"), "Local service to expose (env: QTUN_LOCAL)")
	fs.StringVar(&cfg.AllowCIDRs, "allow-ip", os.Getenv("QTUN_ALLOW_IP"), "Comma-separated CIDRs to whitelist (env: QTUN_ALLOW_IP)")
	authFull := fs.String("auth", os.Getenv("QTUN_AUTH"), "Basic Auth in format 'user:pass' (env: QTUN_AUTH)")
	apiKeyRaw := fs.String("api-key", os.Getenv("QTUN_API_KEY"), "Comma-separated Bearer / X-API-Key secrets (env: QTUN_API_KEY)")
	wagProfileRaw := fs.String("wag-profile", os.Getenv("QTUN_WAG_PROFILE"), "Server-registered Workload Authorization Grant (WAG) profile name (env: QTUN_WAG_PROFILE)")
	wagScopesRaw := fs.String("wag-scopes", os.Getenv("QTUN_WAG_SCOPES"), "Comma-separated required OAuth/WAG scopes when -wag-profile is set (env: QTUN_WAG_SCOPES)")
	allowPathRaw := fs.String("allow-path", os.Getenv("QTUN_ALLOW_PATH"), "Comma-separated allowed URL path prefixes, e.g. '/v1/,/health' (env: QTUN_ALLOW_PATH)")
	hostHeaderRaw := fs.String("host-header", os.Getenv("QTUN_HOST_HEADER"), "Rewrite upstream Host header, e.g. 'localhost:8000' or 'rewrite' to match -local (env: QTUN_HOST_HEADER)")
	fs.DurationVar(&cfg.ResponseTimeout, "response-timeout", envDurationOrDefault("QTUN_RESPONSE_TIMEOUT", 30*time.Second), "Upstream response header timeout, e.g. '120s' or '5m' (env: QTUN_RESPONSE_TIMEOUT)")
	fs.Float64Var(&cfg.MaxRPS, "max-rps", envFloatOrDefault("QTUN_MAX_RPS", 0), "Max requests per second per client IP, 0=unlimited (env: QTUN_MAX_RPS)")
	fs.IntVar(&cfg.MaxConcurrency, "max-concurrency", envIntOrDefault("QTUN_MAX_CONCURRENCY", 0), "Max concurrent in-flight requests on this tunnel, 0=server default (env: QTUN_MAX_CONCURRENCY)")
	fs.IntVar(&cfg.MaxConcurrencyPerIP, "max-concurrency-per-ip", envIntOrDefault("QTUN_MAX_CONCURRENCY_PER_IP", 0), "Max concurrent in-flight requests per client IP, 0=unlimited (env: QTUN_MAX_CONCURRENCY_PER_IP)")
	maxBodyRaw := fs.String("max-body-size", os.Getenv("QTUN_MAX_BODY_SIZE"), "Max HTTP request body size, e.g. '10MB', '50MB', 0=unlimited (env: QTUN_MAX_BODY_SIZE)")
	fs.StringVar(&cfg.CACertFile, "ca-cert", os.Getenv("QTUN_CA_CERT"), "Path to custom CA/server PEM certificate for TLS verification (env: QTUN_CA_CERT)")
	fs.BoolVar(&cfg.Insecure, "insecure", envBool("QTUN_INSECURE"), "Skip TLS certificate verification (local dev only; env: QTUN_INSECURE)")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print version information and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	if cfg.ShowVersion {
		return cfg, nil
	}

	usr, pwd, err := ParseAuth(*authFull)
	if err != nil {
		return nil, err
	}
	cfg.BasicAuthUsr = usr
	cfg.BasicAuthPwd = pwd

	rawKeys := splitCSV(*apiKeyRaw)
	if len(rawKeys) > 0 {
		if _, err := core.ParseAPIKeys(rawKeys); err != nil {
			return nil, fmt.Errorf("invalid -api-key: %w", err)
		}
		cfg.APIKeys = rawKeys
	}

	wagProfile, err := core.ValidateWAGProfile(*wagProfileRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid -wag-profile: %w", err)
	}
	cfg.WAGProfile = wagProfile

	rawWAGScopes := splitCSV(*wagScopesRaw)
	if len(rawWAGScopes) > 0 {
		parsedScopes, err := core.ParseWAGScopes(rawWAGScopes)
		if err != nil {
			return nil, fmt.Errorf("invalid -wag-scopes: %w", err)
		}
		if cfg.WAGProfile == "" {
			return nil, errors.New("-wag-scopes requires -wag-profile")
		}
		cfg.WAGScopes = parsedScopes
	}

	authModes := 0
	if cfg.BasicAuthUsr != "" || cfg.BasicAuthPwd != "" {
		authModes++
	}
	if len(cfg.APIKeys) > 0 {
		authModes++
	}
	if cfg.WAGProfile != "" {
		authModes++
	}
	if authModes > 1 {
		return nil, errors.New("cannot combine -auth, -api-key, and -wag-profile on the same tunnel; pick one auth mode")
	}

	rawPaths := splitCSV(*allowPathRaw)
	if len(rawPaths) > 0 {
		parsedPaths, err := core.ParseAllowPaths(rawPaths)
		if err != nil {
			return nil, fmt.Errorf("invalid -allow-path: %w", err)
		}
		cfg.AllowPaths = parsedPaths
	}

	resolvedHost, err := ResolveHostHeader(*hostHeaderRaw, cfg.LocalTarget)
	if err != nil {
		return nil, fmt.Errorf("invalid -host-header: %w", err)
	}
	cfg.HostHeader = resolvedHost

	if cfg.ResponseTimeout < 0 {
		return nil, errors.New("-response-timeout must be non-negative")
	}
	if err := core.ValidateRPS(cfg.MaxRPS); err != nil {
		return nil, fmt.Errorf("invalid -max-rps: %w", err)
	}
	if cfg.MaxConcurrency < 0 {
		return nil, errors.New("-max-concurrency must be non-negative")
	}
	if cfg.MaxConcurrencyPerIP < 0 {
		return nil, errors.New("-max-concurrency-per-ip must be non-negative")
	}

	maxBodyBytes, err := core.ParseByteSize(*maxBodyRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid -max-body-size: %w", err)
	}
	cfg.MaxBodyBytes = maxBodyBytes

	if strings.TrimSpace(cfg.Subdomain) == "" {
		return nil, errors.New("subdomain is required (-sub or QTUN_SUB)")
	}
	return cfg, nil
}

func RunTunnel(ctx context.Context, cfg *Config) error {
	if cfg.Insecure {
		slog.Warn("TLS certificate verification is DISABLED (-insecure); do not use in production")
	}

	// 1. Dial Edge Server using strict PQC TLS 1.3 (tls.X25519MLKEM768).
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tlsConn, err := tunnel.DialPQCWithOptions(dialCtx, cfg.ServerAddr, tunnel.ClientTLSOptions{
		InsecureSkipVerify: cfg.Insecure,
		CACertFile:         cfg.CACertFile,
	})
	if err != nil {
		return fmt.Errorf("dial PQC edge server: %w", err)
	}
	defer func() { _ = tlsConn.Close() }()

	// 2. Wrap the Quantum-secure connection in Yamux client multiplexer.
	session, err := tunnel.ClientSession(tlsConn)
	if err != nil {
		return fmt.Errorf("create yamux client session: %w", err)
	}
	defer func() { _ = session.Close() }()

	// Close the Yamux session promptly when ctx is cancelled so Accept() unblocks.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-done:
		}
	}()

	// 3. Open handshake stream and send tunnel configuration to Edge Server.
	handshakeStream, err := session.Open()
	if err != nil {
		return fmt.Errorf("open handshake stream: %w", err)
	}
	defer func() { _ = handshakeStream.Close() }()

	_ = handshakeStream.SetDeadline(time.Now().Add(10 * time.Second))

	var cidrs []string
	if cfg.AllowCIDRs != "" {
		cidrs = splitCSV(cfg.AllowCIDRs)
	}

	resolvedHost, err := ResolveHostHeader(cfg.HostHeader, cfg.LocalTarget)
	if err != nil {
		return fmt.Errorf("invalid host header: %w", err)
	}

	responseTimeoutSec := 0
	if cfg.ResponseTimeout > 0 {
		responseTimeoutSec = int(cfg.ResponseTimeout / time.Second)
		if responseTimeoutSec == 0 {
			responseTimeoutSec = 1
		}
	}

	req := core.HandshakeReq{
		Version:             core.ProtocolVersion,
		Subdomain:           cfg.Subdomain,
		Token:               cfg.Token,
		AllowCIDRs:          cidrs,
		BasicAuthUsr:        cfg.BasicAuthUsr,
		BasicAuthPwd:        cfg.BasicAuthPwd,
		APIKeys:             cfg.APIKeys,
		WAGProfile:          cfg.WAGProfile,
		WAGScopes:           cfg.WAGScopes,
		AllowPaths:          cfg.AllowPaths,
		HostHeader:          resolvedHost,
		ResponseTimeoutSec:  responseTimeoutSec,
		MaxRPS:              cfg.MaxRPS,
		MaxConcurrency:      cfg.MaxConcurrency,
		MaxConcurrencyPerIP: cfg.MaxConcurrencyPerIP,
		MaxBodyBytes:        cfg.MaxBodyBytes,
	}

	if err := core.WriteHandshake(handshakeStream, req); err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}

	resp, err := core.ReadHandshakeResp(handshakeStream)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("read handshake response: %w", err)
	}
	if !resp.Success {
		return &RejectedError{Reason: resp.Error}
	}

	_ = handshakeStream.SetDeadline(time.Time{})
	_ = handshakeStream.Close()

	if cfg.OnConnected != nil {
		cfg.OnConnected(resp.AssignedURL)
	}

	slog.Info("Tunnel Established", "url", resp.AssignedURL)

	// 4. Accept proxied streams pushed by Edge Server and pipe them to the local service.
	var activeStreams sync.WaitGroup
	defer activeStreams.Wait()

	for {
		stream, err := session.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}

		activeStreams.Add(1)
		go func(s net.Conn) {
			defer activeStreams.Done()
			proxyLocal(ctx, s, cfg.LocalTarget)
		}(stream)
	}
}

type closeWriter interface {
	CloseWrite() error
}

// proxyLocal pipes raw TCP bytes bidirectionally between an incoming server stream and localTarget,
// preserving half-close semantics so responses are never truncated.
func proxyLocal(ctx context.Context, remoteStream net.Conn, localTarget string) {
	defer func() { _ = remoteStream.Close() }()

	dialer := &net.Dialer{Timeout: localDialTimeout}
	localConn, err := dialer.DialContext(ctx, "tcp", localTarget)
	if err != nil {
		slog.Error("Failed to dial local agent service", "target", localTarget, "error", err)
		return
	}
	defer func() { _ = localConn.Close() }()

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		<-streamCtx.Done()
		_ = localConn.Close()
		_ = remoteStream.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Remote -> Local: when remote finishes writing, half-close localConn write side
	// so the local service can still flush its full response.
	go func() {
		defer wg.Done()
		_, _ = io.Copy(localConn, remoteStream)
		if cw, ok := localConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		_ = localConn.SetReadDeadline(time.Now().Add(halfCloseDrainLimit))
	}()

	// Local -> Remote: once local service finishes sending its response, close remoteStream
	// so the edge ReverseProxy observes EOF cleanly.
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remoteStream, localConn)
		_ = remoteStream.Close()
	}()

	wg.Wait()
}
