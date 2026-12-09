package mcpserver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	wag "github.com/Cyber-Def/go-wag"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/server"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/tunnel"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func startMCPTestEdgeServer(t *testing.T, token string) (pqcAddr string, caPath string, edgeSrv *httptest.Server, reg *server.Registry) {
	t.Helper()

	cert, err := tunnel.GenerateSelfSignedCert([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}

	pqcLn, err := tunnel.ListenPQC("127.0.0.1:0", cert)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pqcLn.Close() })

	reg = server.NewRegistry()
	t.Cleanup(reg.CloseAll)

	authLimiter := ratelimit.NewAuthFailLimiter()
	t.Cleanup(authLimiter.Close)

	authenticator := server.NewTokenAuthenticator(token, false)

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
				if err != nil || req.Version != core.ProtocolVersion {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: "invalid handshake"})
					_ = sess.Close()
					return
				}
				if ok, _ := authenticator.Authenticate(req.Token); !ok {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: "unauthorized"})
					_ = sess.Close()
					return
				}
				policy, err := server.BuildPolicy(req, server.DefaultMaxResponseTimeout)
				if err != nil {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				if err := reg.Register(req.Subdomain, sess, policy); err != nil {
					_ = core.WriteHandshakeResp(stream, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				_ = core.WriteHandshakeResp(stream, core.HandshakeResp{
					Success:     true,
					AssignedURL: "https://" + req.Subdomain + ".tunnels.test",
				})
				go func() {
					<-sess.CloseChan()
					reg.Unregister(req.Subdomain, sess)
				}()
			}(c)
		}
	}()

	edgeSrv = httptest.NewServer(server.BuildHandler(reg, server.ProxyConfig{
		BaseDomain:  "tunnels.test",
		AuthLimiter: authLimiter,
	}))
	t.Cleanup(edgeSrv.Close)

	return pqcLn.Addr().String(), caPath, edgeSrv, reg
}

func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	var out T
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal StructuredContent into %T: %v (raw=%s)", out, err, string(raw))
	}
	return out
}

func TestMCPServer_EndToEndToolsAndSecurityInvariants(t *testing.T) {
	// Start a local backend service on 127.0.0.1:<port>.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		_, _ = w.Write([]byte("LOCAL_SERVICE_OK:" + r.URL.Path))
	}))
	defer backend.Close()
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	backendPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	pqcAddr, caPath, edgeSrv, _ := startMCPTestEdgeServer(t, "mcp-agent-token")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewTunnelManager(ctx, ManagerConfig{
		ServerAddr:   pqcAddr,
		Token:        "mcp-agent-token",
		CACertFile:   caPath,
		LoopbackAddr: "127.0.0.1",
		DefaultTTL:   10 * time.Minute,
		MaxTTL:       15 * time.Minute,
		MaxTunnels:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseAll()

	mcpSrv := NewMCPServer(mgr, "test")
	t1, t2 := mcp.NewInMemoryTransports()

	srvSess, err := mcpSrv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect failed: %v", err)
	}
	defer func() { _ = srvSess.Close() }()

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	clientSess, err := mcpClient.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect failed: %v", err)
	}
	defer func() { _ = clientSess.Close() }()

	// 1. Security invariant: auth_mode="none" MUST fail.
	res, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "open_tunnel",
		Arguments: map[string]any{"port": backendPort, "auth_mode": "none"},
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected auth_mode='none' to be rejected as tool error")
	}

	// 2. Security invariant: privileged port (22) MUST fail.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "open_tunnel",
		Arguments: map[string]any{"port": 22},
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected privileged port 22 to be rejected")
	}

	// 3. Security invariant: TTL exceeding MaxTTL (15m) MUST fail.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "open_tunnel",
		Arguments: map[string]any{"port": backendPort, "ttl_minutes": 60},
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected ttl_minutes=60 > MaxTTL(15m) to be rejected")
	}

	// 4. Open Basic Auth tunnel via MCP tool.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "open_tunnel",
		Arguments: map[string]any{"port": backendPort, "auth_mode": "basic", "ttl_minutes": 5},
	})
	if err != nil || res.IsError {
		t.Fatalf("open_tunnel(basic) failed: err=%v res=%+v", err, res)
	}
	basicOut := decodeStructured[OpenTunnelOutput](t, res)
	if !strings.HasPrefix(basicOut.ID, "mcp-") || basicOut.Username == "" || basicOut.Secret == "" {
		t.Fatalf("unexpected basic tunnel output: %+v", basicOut)
	}

	// Verify edge enforces generated Basic Auth + rewrites Host to localhost:<port>.
	httpClient := edgeSrv.Client()
	reqNoAuth, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/preview", nil)
	reqNoAuth.Host = basicOut.ID + ".tunnels.test"
	httpResp, err := httpClient.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request to MCP basic tunnel got %d, want 401", httpResp.StatusCode)
	}

	reqAuth, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/preview", nil)
	reqAuth.Host = basicOut.ID + ".tunnels.test"
	reqAuth.SetBasicAuth(basicOut.Username, basicOut.Secret)
	httpResp, err = httpClient.Do(reqAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated request to MCP basic tunnel got %d, want 200", httpResp.StatusCode)
	}
	wantHost := "localhost:" + strconv.Itoa(backendPort)
	if got := httpResp.Header.Get("X-Seen-Host"); got != wantHost {
		t.Fatalf("expected rewritten host %q, got %q", wantHost, got)
	}

	// 5. Open Bearer Auth tunnel with path allowlist.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "open_tunnel",
		Arguments: map[string]any{
			"port":        backendPort,
			"auth_mode":   "bearer",
			"allow_paths": []string{"/v1/"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("open_tunnel(bearer) failed: err=%v res=%+v", err, res)
	}
	bearerOut := decodeStructured[OpenTunnelOutput](t, res)
	if !strings.HasPrefix(bearerOut.Secret, "qtun_") {
		t.Fatalf("expected bearer secret prefix qtun_, got %q", bearerOut.Secret)
	}

	reqV1, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/v1/models", nil)
	reqV1.Host = bearerOut.ID + ".tunnels.test"
	reqV1.Header.Set("Authorization", "Bearer "+bearerOut.Secret)
	httpResp, err = httpClient.Do(reqV1)
	if err != nil {
		t.Fatal(err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("authorized /v1/models got %d, want 200", httpResp.StatusCode)
	}

	reqBlocked, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/metrics", nil)
	reqBlocked.Host = bearerOut.ID + ".tunnels.test"
	reqBlocked.Header.Set("Authorization", "Bearer "+bearerOut.Secret)
	httpResp, err = httpClient.Do(reqBlocked)
	if err != nil {
		t.Fatal(err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked /metrics got %d, want 403", httpResp.StatusCode)
	}

	// 6. Security invariant: MaxTunnels (2) cap rejects 3rd tunnel.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "open_tunnel",
		Arguments: map[string]any{"port": backendPort},
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected 3rd tunnel to be rejected by MaxTunnels=2 cap")
	}

	// 7. list_tunnels returns both tunnels without exposing secrets.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_tunnels",
		Arguments: map[string]any{},
	})
	if err != nil || res.IsError {
		t.Fatalf("list_tunnels failed: err=%v res=%+v", err, res)
	}
	listOut := decodeStructured[ListTunnelsOutput](t, res)
	if listOut.Count != 2 || len(listOut.Tunnels) != 2 {
		t.Fatalf("expected 2 active tunnels, got %+v", listOut)
	}
	rawListJSON, _ := json.Marshal(listOut)
	if strings.Contains(string(rawListJSON), basicOut.Secret) || strings.Contains(string(rawListJSON), bearerOut.Secret) {
		t.Fatal("list_tunnels must NOT leak raw secrets")
	}

	// 8. close_tunnel immediately closes and unmounts the tunnel.
	res, err = clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "close_tunnel",
		Arguments: map[string]any{"id": basicOut.ID},
	})
	if err != nil || res.IsError {
		t.Fatalf("close_tunnel failed: err=%v res=%+v", err, res)
	}

	// Wait briefly for server unregister goroutine to process session close.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.NewRequest(http.MethodGet, edgeSrv.URL+"/preview", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = basicOut.ID + ".tunnels.test"
		resp, err := httpClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if got := len(mgr.List()); got != 1 {
		t.Fatalf("expected 1 remaining tunnel after close_tunnel, got %d", got)
	}
}

func TestTunnelManager_TTLAutoExpiryAndPortRanges(t *testing.T) {
	ranges, err := ParsePortRanges("3000-3005,8000")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePortRanges("bad-range"); err == nil {
		t.Fatal("expected error for invalid port range")
	}
	if _, err := NewTunnelManager(context.Background(), ManagerConfig{
		ServerAddr:   "127.0.0.1:4443",
		LoopbackAddr: "192.168.1.10", // non-loopback MUST be rejected!
	}); err == nil {
		t.Fatal("expected non-loopback address to be rejected")
	}

	pqcAddr, caPath, _, reg := startMCPTestEdgeServer(t, "ttl-tok")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewTunnelManager(ctx, ManagerConfig{
		ServerAddr:   pqcAddr,
		Token:        "ttl-tok",
		CACertFile:   caPath,
		LoopbackAddr: "127.0.0.1",
		AllowPorts:   ranges,
		DefaultTTL:   250 * time.Millisecond,
		MaxTTL:       1 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.CloseAll()

	// Port outside AllowPorts must be rejected.
	if _, err := mgr.Open(ctx, OpenRequest{Port: 5432, AuthMode: "basic", TTL: 250 * time.Millisecond}); err == nil {
		t.Fatal("expected port 5432 outside AllowPorts to be rejected")
	}

	// Port inside AllowPorts opens and auto-expires after TTL.
	res, err := mgr.Open(ctx, OpenRequest{Port: 8000, AuthMode: "bearer", TTL: 250 * time.Millisecond})
	if err != nil {
		t.Fatalf("Open(8000) failed: %v", err)
	}
	if !reg.HasTunnel(res.ID) {
		t.Fatal("expected tunnel to be registered on edge server")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(mgr.List()) == 0 && !reg.HasTunnel(res.ID) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected tunnel %s to auto-expire after 250ms TTL (active=%d, serverHas=%v)",
		res.ID, len(mgr.List()), reg.HasTunnel(res.ID))
}

func TestMCPServer_WAGAuthModePolicyBoundaries(t *testing.T) {
	// Operator configures a WAG-enabled edge server.
	widpKP, err := wag.GenerateKeyPair(wag.AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	wagMgr, err := server.NewWAGManager(server.WAGConfig{
		SigningAlgorithm:       "ML-DSA-65",
		AllowInsecureLocalhost: true,
		Profiles: map[string]server.WAGProfileConfig{
			"anthropic": {
				Mode: "as",
				Providers: []server.WAGProviderConfig{
					{
						ID:               "anthropic-org",
						Issuer:           "https://identity.anthropic.com/agents",
						TenantClaimName:  "tenant",
						TenantClaimValue: "org_01MCP",
						JWKS:             &wag.JWKS{Keys: []wag.JWK{widpKP.PublicJWK}},
					},
				},
				AllowedScopes: []string{"mcp:read"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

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

	reg := server.NewRegistry()
	defer reg.CloseAll()
	go func() {
		for {
			c, err := pqcLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				tc := conn.(*tls.Conn)
				if tc.Handshake() != nil {
					_ = conn.Close()
					return
				}
				sess, err := tunnel.ServerSession(tc)
				if err != nil {
					_ = conn.Close()
					return
				}
				st, err := sess.Accept()
				if err != nil {
					_ = sess.Close()
					return
				}
				defer func() { _ = st.Close() }()
				req, err := core.ReadHandshake(st)
				if err != nil {
					_ = sess.Close()
					return
				}
				pol, err := server.BuildPolicyWithWAG(req, server.DefaultMaxResponseTimeout, wagMgr)
				if err != nil {
					_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				_ = reg.Register(req.Subdomain, sess, pol)
				_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: true, AssignedURL: "https://" + req.Subdomain + ".tunnels.test"})
				go func() {
					<-sess.CloseChan()
					reg.Unregister(req.Subdomain, sess)
				}()
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Without AllowWAGProfiles, auth_mode="wag" MUST be denied by operator policy.
	lockedMgr, err := NewTunnelManager(ctx, ManagerConfig{
		ServerAddr: pqcLn.Addr().String(),
		CACertFile: caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockedMgr.Open(ctx, OpenRequest{Port: 3001, AuthMode: "wag", WAGProfile: "anthropic"}); err == nil {
		t.Fatal("expected auth_mode='wag' to fail when operator did not configure -wag-profiles")
	}

	// 2. With AllowWAGProfiles=["anthropic"], unapproved profile fails and approved profile opens cleanly.
	wagEnabledMgr, err := NewTunnelManager(ctx, ManagerConfig{
		ServerAddr:       pqcLn.Addr().String(),
		CACertFile:       caPath,
		AllowWAGProfiles: []string{"anthropic"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wagEnabledMgr.CloseAll()

	if _, err := wagEnabledMgr.Open(ctx, OpenRequest{Port: 3001, AuthMode: "wag", WAGProfile: "other"}); err == nil {
		t.Fatal("expected unapproved wag_profile to be rejected")
	}

	res, err := wagEnabledMgr.Open(ctx, OpenRequest{
		Port:       3001,
		AuthMode:   "wag",
		WAGScopes:  []string{"mcp:read"},
		AllowPaths: []string{"/mcp"},
	})
	if err != nil {
		t.Fatalf("expected approved WAG tunnel to open (defaulting to single profile), got %v", err)
	}
	if res.AuthMode != "wag" || res.WAGProfile != "anthropic" || res.Secret != "" {
		t.Fatalf("unexpected WAG open result: %+v", res)
	}
}
