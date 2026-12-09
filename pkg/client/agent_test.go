package client

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"testing"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/tunnel"
)

func TestParseFlagSet(t *testing.T) {
	t.Run("env fallbacks and valid auth", func(t *testing.T) {
		t.Setenv("QTUN_TOKEN", "env-tok")
		t.Setenv("QTUN_SUB", "envsub")
		t.Setenv("QTUN_AUTH", "alice:secret")
		t.Setenv("QTUN_INSECURE", "true")

		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		cfg, err := ParseFlagSet(fs, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Token != "env-tok" || cfg.Subdomain != "envsub" || cfg.BasicAuthUsr != "alice" || cfg.BasicAuthPwd != "secret" || !cfg.Insecure {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("malformed auth rejected instead of silently ignored", func(t *testing.T) {
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		if _, err := ParseFlagSet(fs, []string{"-sub", "demo", "-auth", "no-colon"}); err == nil {
			t.Fatal("expected error for malformed -auth without colon")
		}
	})

	t.Run("missing subdomain rejected", func(t *testing.T) {
		t.Setenv("QTUN_SUB", "")
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		if _, err := ParseFlagSet(fs, nil); err == nil {
			t.Fatal("expected error when -sub is empty")
		}
	})

	t.Run("version flag skips subdomain requirement", func(t *testing.T) {
		t.Setenv("QTUN_SUB", "")
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		cfg, err := ParseFlagSet(fs, []string{"-version"})
		if err != nil {
			t.Fatalf("unexpected error for -version: %v", err)
		}
		if !cfg.ShowVersion {
			t.Fatal("expected ShowVersion to be true")
		}
	})

	t.Run("AI-ready flags and host-header rewrite", func(t *testing.T) {
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		cfg, err := ParseFlagSet(fs, []string{
			"-sub", "vllm",
			"-local", "127.0.0.1:8000",
			"-api-key", "sk-one,sk-two",
			"-allow-path", "/v1/,/health",
			"-host-header", "rewrite",
			"-response-timeout", "3m",
			"-max-rps", "5.5",
			"-max-concurrency", "8",
			"-max-concurrency-per-ip", "2",
			"-max-body-size", "25MB",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.APIKeys) != 2 || cfg.APIKeys[0] != "sk-one" || cfg.APIKeys[1] != "sk-two" {
			t.Fatalf("unexpected APIKeys: %v", cfg.APIKeys)
		}
		if len(cfg.AllowPaths) != 2 || cfg.AllowPaths[0] != "/v1/" || cfg.AllowPaths[1] != "/health" {
			t.Fatalf("unexpected AllowPaths: %v", cfg.AllowPaths)
		}
		if cfg.HostHeader != "127.0.0.1:8000" {
			t.Fatalf("expected rewritten host header 127.0.0.1:8000, got %q", cfg.HostHeader)
		}
		if cfg.ResponseTimeout != 3*time.Minute {
			t.Fatalf("unexpected ResponseTimeout: %v", cfg.ResponseTimeout)
		}
		if cfg.MaxRPS != 5.5 || cfg.MaxConcurrency != 8 || cfg.MaxConcurrencyPerIP != 2 {
			t.Fatalf("unexpected rate limits: %+v", cfg)
		}
		if cfg.MaxBodyBytes != 25*1024*1024 {
			t.Fatalf("unexpected MaxBodyBytes: %d", cfg.MaxBodyBytes)
		}
	})

	t.Run("auth and api-key are mutually exclusive", func(t *testing.T) {
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		if _, err := ParseFlagSet(fs, []string{"-sub", "vllm", "-auth", "u:p", "-api-key", "sk-1"}); err == nil {
			t.Fatal("expected error when both -auth and -api-key are specified")
		}
	})

	t.Run("wag-profile and wag-scopes parsed and mutually exclusive with other auth", func(t *testing.T) {
		fs := flag.NewFlagSet("qtun", flag.ContinueOnError)
		cfg, err := ParseFlagSet(fs, []string{"-sub", "mytools", "-wag-profile", "Anthropic", "-wag-scopes", "mcp:read,mcp:write"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.WAGProfile != "anthropic" || len(cfg.WAGScopes) != 2 || cfg.WAGScopes[0] != "mcp:read" {
			t.Fatalf("unexpected WAG config: %+v", cfg)
		}

		fs2 := flag.NewFlagSet("qtun", flag.ContinueOnError)
		if _, err := ParseFlagSet(fs2, []string{"-sub", "mytools", "-wag-scopes", "mcp:read"}); err == nil {
			t.Fatal("expected error when -wag-scopes is set without -wag-profile")
		}

		fs3 := flag.NewFlagSet("qtun", flag.ContinueOnError)
		if _, err := ParseFlagSet(fs3, []string{"-sub", "mytools", "-wag-profile", "anthropic", "-api-key", "sk-1"}); err == nil {
			t.Fatal("expected error when -wag-profile and -api-key are both set")
		}
	})
}

func TestRunTunnel_RejectedVsNetworkError(t *testing.T) {
	cert := tunnel.GenerateDummyCert()
	ln, err := tunnel.ListenPQC("127.0.0.1:0", cert)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// Reject first connection explicitly, drop second connection mid-handshake.
	go func() {
		// Conn 1: explicit rejection.
		if c, err := ln.Accept(); err == nil {
			tc := c.(*tls.Conn)
			if tc.Handshake() == nil {
				if sess, err := tunnel.ServerSession(tc); err == nil {
					if st, err := sess.Accept(); err == nil {
						_, _ = core.ReadHandshake(st)
						_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: false, Error: "bad token"})
						_ = st.Close()
					}
					_ = sess.Close()
				}
			}
		}
		// Conn 2: abrupt drop before response (transient network failure).
		if c, err := ln.Accept(); err == nil {
			tc := c.(*tls.Conn)
			if tc.Handshake() == nil {
				if sess, err := tunnel.ServerSession(tc); err == nil {
					if st, err := sess.Accept(); err == nil {
						_, _ = core.ReadHandshake(st)
						_ = sess.Close()
					}
				}
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Explicit rejection returns *RejectedError (does NOT call os.Exit).
	err = RunTunnel(ctx, &Config{
		ServerAddr: ln.Addr().String(),
		Subdomain:  "demo",
		Insecure:   true,
	})
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("expected *RejectedError, got %T (%v)", err, err)
	}

	// 2. Network drop during ReadHandshakeResp returns a regular retryable error (NOT *RejectedError).
	err = RunTunnel(ctx, &Config{
		ServerAddr: ln.Addr().String(),
		Subdomain:  "demo",
		Insecure:   true,
	})
	if err == nil {
		t.Fatal("expected network error on abrupt drop")
	}
	if errors.As(err, &rej) {
		t.Fatalf("network drop must not be classified as RejectedError: %v", err)
	}
}
