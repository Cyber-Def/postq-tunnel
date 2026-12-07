package client

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"testing"
	"time"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/Cyber-Def/postq-tunnel/pkg/tunnel"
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
