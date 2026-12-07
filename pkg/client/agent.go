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
	"strings"
	"sync"
	"time"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/Cyber-Def/postq-tunnel/pkg/tunnel"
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
	ServerAddr   string
	Token        string
	Subdomain    string
	LocalTarget  string
	AllowCIDRs   string
	BasicAuthUsr string
	BasicAuthPwd string
	CACertFile   string
	Insecure     bool
	ShowVersion  bool
	OnConnected  func(assignedURL string)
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
		for _, s := range strings.Split(cfg.AllowCIDRs, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				cidrs = append(cidrs, trimmed)
			}
		}
	}

	req := core.HandshakeReq{
		Version:      core.ProtocolVersion,
		Subdomain:    cfg.Subdomain,
		Token:        cfg.Token,
		AllowCIDRs:   cidrs,
		BasicAuthUsr: cfg.BasicAuthUsr,
		BasicAuthPwd: cfg.BasicAuthPwd,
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
