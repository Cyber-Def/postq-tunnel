package server

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cyber-Def/postq-tunnel/internal/core"
	"github.com/Cyber-Def/postq-tunnel/internal/middleware"
	"github.com/Cyber-Def/postq-tunnel/pkg/client"
	"github.com/Cyber-Def/postq-tunnel/pkg/ratelimit"
	"github.com/Cyber-Def/postq-tunnel/pkg/tunnel"
)

func TestTokenAuthenticator(t *testing.T) {
	auth := NewTokenAuthenticator("tok-one, tok-two", false)
	if !auth.Enabled() {
		t.Fatal("expected authenticator to be enabled")
	}
	for _, valid := range []string{"tok-one", "tok-two"} {
		ok, err := auth.Authenticate(valid)
		if err != nil || !ok {
			t.Fatalf("expected %q to authenticate", valid)
		}
	}
	for _, invalid := range []string{"", "tok-three", "tok-one "} {
		ok, err := auth.Authenticate(invalid)
		if err != nil || ok {
			t.Fatalf("expected %q to be rejected", invalid)
		}
	}

	closed := NewTokenAuthenticator("", false)
	if ok, _ := closed.Authenticate(""); ok {
		t.Fatal("empty authenticator with allowUnauthenticated=false must deny")
	}
	open := NewTokenAuthenticator("", true)
	if ok, _ := open.Authenticate(""); !ok {
		t.Fatal("empty authenticator with allowUnauthenticated=true must allow")
	}
}

func TestExtractSubdomain(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		baseDomain string
		want       string
		wantErr    bool
	}{
		{"local dev valid", "demo.localhost:8080", "", "demo", false},
		{"local dev uppercase", "MyApp.Localhost", "", "myapp", false},
		{"local dev bare host rejected", "localhost:8080", "", "", true},
		{"ipv4 rejected", "127.0.0.1:8080", "", "", true},
		{"ipv6 with port rejected", "[::1]:8080", "", "", true},
		{"ipv6 bare rejected", "[::1]", "", "", true},
		{"prod base domain valid", "api-1.tunnels.example.com:443", "tunnels.example.com", "api-1", false},
		{"prod apex domain rejected", "tunnels.example.com", "tunnels.example.com", "", true},
		{"prod wrong suffix rejected", "api.evil.com", "tunnels.example.com", "", true},
		{"prod nested label rejected", "a.b.tunnels.example.com", "tunnels.example.com", "", true},
		{"invalid leading hyphen", "-bad.localhost", "", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractSubdomain(tc.host, tc.baseDomain)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for host=%q base=%q, got %q", tc.host, tc.baseDomain, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestRegistryLimitsAndSafeUnregister(t *testing.T) {
	cert := tunnel.GenerateDummyCert()
	ln, err := tunnel.ListenPQC("127.0.0.1:0", cert)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serverSessCh := make(chan *tls.Conn, 2)
	go func() {
		for range 2 {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err == nil {
				serverSessCh <- tc
			}
		}
	}()

	ctx := context.Background()
	dial1, err := tunnel.DialPQC(ctx, ln.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dial1.Close() }()
	clientY1, err := tunnel.ClientSession(dial1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientY1.Close() }()
	go func() {
		for {
			s, err := clientY1.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, s)
			}()
		}
	}()
	srvY1, err := tunnel.ServerSession(<-serverSessCh)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvY1.Close() }()

	dial2, err := tunnel.DialPQC(ctx, ln.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dial2.Close() }()
	clientY2, err := tunnel.ClientSession(dial2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientY2.Close() }()
	srvY2, err := tunnel.ServerSession(<-serverSessCh)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvY2.Close() }()

	// MaxTunnels = 1, MaxStreamsPerTunnel = 1.
	reg := NewRegistryWithLimits(1, 1)
	if err := reg.Register("App1", srvY1, core.TunnelPolicy{BasicAuthUsr: "u"}); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if !reg.HasTunnel("app1") {
		t.Fatal("expected case-insensitive HasTunnel match")
	}

	// Unregister with wrong session pointer must NOT remove App1.
	if reg.Unregister("app1", srvY2) {
		t.Fatal("Unregister with mismatched session pointer must return false")
	}
	if reg.TunnelCount() != 1 {
		t.Fatalf("expected TunnelCount 1, got %d", reg.TunnelCount())
	}

	// Capacity cap enforced.
	if err := reg.Register("app2", srvY2, core.TunnelPolicy{}); err != ErrTunnelCapacityReached {
		t.Fatalf("expected ErrTunnelCapacityReached, got %v", err)
	}

	// Per-tunnel stream limit enforced and released on Close().
	st1, err := reg.OpenStream("app1")
	if err != nil {
		t.Fatalf("OpenStream 1 failed: %v", err)
	}
	if _, err := reg.OpenStream("app1"); err != ErrStreamLimitReached {
		t.Fatalf("expected ErrStreamLimitReached, got %v", err)
	}
	_ = st1.Close()
	st2, err := reg.OpenStream("app1")
	if err != nil {
		t.Fatalf("expected OpenStream to succeed after slot release, got %v", err)
	}
	_ = st2.Close()

	// CloseAll closes active sessions and clears registry.
	reg.CloseAll()
	if reg.TunnelCount() != 0 {
		t.Fatalf("expected TunnelCount 0 after CloseAll, got %d", reg.TunnelCount())
	}
}

func TestEndToEndProxyWithMiddlewareAndGracefulShutdown(t *testing.T) {
	// 1. Start local backend returning a large response to also verify no half-close truncation.
	wantBody := strings.Repeat("POSTQ-TUNNEL-DATA-", 5000)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Host", r.Host)
		_, _ = w.Write([]byte(wantBody))
	}))
	defer backend.Close()
	backendTarget := strings.TrimPrefix(backend.URL, "http://")

	// 2. Start PQC control plane listener with a real self-signed cert + CA file.
	cert, err := tunnel.GenerateSelfSignedCert([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}

	pqcLn, err := tunnel.ListenPQC("127.0.0.1:0", cert)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pqcLn.Close() }()

	reg := NewRegistry()
	defer reg.CloseAll()
	authLimiter := ratelimit.NewAuthFailLimiter()
	defer authLimiter.Close()
	authenticator := NewTokenAuthenticator("integration-secret", false)

	// Minimal control plane accept loop mirroring cmd/server/main.go.
	go func() {
		for {
			c, err := pqcLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					_ = conn.Close()
					return
				}
				sess, err := tunnel.ServerSession(tc)
				if err != nil {
					_ = conn.Close()
					return
				}
				stream, err := sess.Accept()
				if err != nil {
					_ = sess.Close()
					return
				}
				defer func() { _ = stream.Close() }()

				req, err := core.ReadHandshake(stream)
				if err != nil {
					_ = sess.Close()
					return
				}
				ok, _ := authenticator.Authenticate(req.Token)
				if !ok {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: "unauthorized"})
					_ = sess.Close()
					return
				}
				cidrs, err := middleware.ParseCIDRs(req.AllowCIDRs)
				if err != nil {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				if err := reg.Register(req.Subdomain, sess, core.TunnelPolicy{
					AllowCIDRs:   cidrs,
					BasicAuthUsr: req.BasicAuthUsr,
					BasicAuthPwd: req.BasicAuthPwd,
				}); err != nil {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: true, AssignedURL: req.Subdomain})
				go func() {
					<-sess.CloseChan()
					reg.Unregister(req.Subdomain, sess)
				}()
			}(c)
		}
	}()

	// 3. Start Edge HTTP proxy with middleware wired.
	edgeSrv := httptest.NewServer(BuildHandler(reg, ProxyConfig{
		BaseDomain:  "tunnels.test",
		AuthLimiter: authLimiter,
	}))
	defer edgeSrv.Close()

	// 4. Start agent with CA verification, token auth, Basic Auth, and IP whitelist (127.0.0.1/32).
	agentCtx, agentCancel := context.WithCancel(context.Background())
	connected := make(chan string, 1)
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- client.RunTunnel(agentCtx, &client.Config{
			ServerAddr:   pqcLn.Addr().String(),
			Token:        "integration-secret",
			Subdomain:    "secureapp",
			LocalTarget:  backendTarget,
			AllowCIDRs:   "127.0.0.1/32",
			BasicAuthUsr: "dev",
			BasicAuthPwd: "p@ss",
			CACertFile:   caPath,
			OnConnected: func(url string) {
				connected <- url
			},
		})
	}()

	select {
	case <-connected:
	case err := <-agentDone:
		t.Fatalf("agent exited prematurely: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for agent to connect")
	}

	httpClient := edgeSrv.Client()

	// Missing Basic Auth -> 401.
	req, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/hello", nil)
	req.Host = "secureapp.tunnels.test"
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Basic Auth, got %d", resp.StatusCode)
	}

	// Valid Basic Auth + allowed IP (127.0.0.1) -> 200 with full untruncated body.
	req, _ = http.NewRequest(http.MethodGet, edgeSrv.URL+"/hello", nil)
	req.Host = "SecureApp.Tunnels.Test" // case-insensitive Host test
	req.SetBasicAuth("dev", "p@ss")
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid creds, got %d", resp.StatusCode)
	}
	if string(gotBody) != wantBody {
		t.Fatalf("body length mismatch: got %d want %d", len(gotBody), len(wantBody))
	}

	// Cancel context: agent MUST shut down promptly without hanging in session.Accept().
	agentCancel()
	select {
	case err := <-agentDone:
		if err != nil {
			t.Fatalf("expected nil error on graceful context cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent hung on context cancellation (session.Accept did not unblock)")
	}
}
