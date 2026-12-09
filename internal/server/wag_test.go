package server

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
	"strings"
	"testing"
	"time"

	wag "github.com/Cyber-Def/go-wag"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/client"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/tunnel"
)

func TestWAGConfigStrictValidation(t *testing.T) {
	// Unknown JSON field must fail closed.
	if _, err := ParseWAGConfig([]byte(`{"unknown_field":true,"profiles":{}}`)); err == nil {
		t.Fatal("expected ParseWAGConfig to reject unknown JSON fields")
	}

	// Shared multi-tenant issuer (Anthropic) without tenant binding must fail closed.
	_, err := NewWAGManager(WAGConfig{
		Profiles: map[string]WAGProfileConfig{
			"unsafe-anthropic": {
				Providers: []WAGProviderConfig{
					{Issuer: "https://identity.anthropic.com/agents"},
				},
			},
		},
	})
	if err == nil {
		t.Fatal("expected NewWAGManager to reject unscoped shared Anthropic issuer")
	}

	// Policy validation rejects unknown profiles, disallowed scopes, and mixed auth modes.
	kp, err := wag.GenerateKeyPair(wag.AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	cfg := WAGConfig{
		SigningAlgorithm: "ML-DSA-65",
		Profiles: map[string]WAGProfileConfig{
			"anthropic": {
				Providers: []WAGProviderConfig{
					{
						ID:               "anthropic-org",
						Issuer:           "https://identity.anthropic.com/agents",
						TenantClaimName:  "tenant",
						TenantClaimValue: "org_01TEST",
						JWKS:             &wag.JWKS{Keys: []wag.JWK{kp.PublicJWK}},
					},
				},
				AllowedScopes: []string{"mcp:read", "mcp:write"},
			},
		},
	}
	mgr, err := NewWAGManager(cfg)
	if err != nil {
		t.Fatalf("NewWAGManager failed: %v", err)
	}

	if _, err := BuildPolicyWithWAG(core.HandshakeReq{WAGProfile: "missing"}, 0, mgr); err == nil {
		t.Fatal("expected unknown wag_profile to be rejected")
	}
	if _, err := BuildPolicyWithWAG(core.HandshakeReq{WAGProfile: "anthropic", WAGScopes: []string{"admin:all"}}, 0, mgr); err == nil {
		t.Fatal("expected disallowed wag_scope to be rejected")
	}
	if _, err := BuildPolicyWithWAG(core.HandshakeReq{WAGProfile: "anthropic", APIKeys: []string{"sk-1"}}, 0, mgr); err == nil {
		t.Fatal("expected combining wag_profile and api_keys to be rejected")
	}
	if _, err := BuildPolicyWithWAG(core.HandshakeReq{WAGProfile: "anthropic"}, 0, nil); err == nil {
		t.Fatal("expected wag_profile when server has nil WAGManager to be rejected")
	}

	pol, err := BuildPolicyWithWAG(core.HandshakeReq{WAGProfile: "anthropic", WAGScopes: []string{"mcp:read"}}, 0, mgr)
	if err != nil {
		t.Fatalf("expected valid WAG policy to succeed, got %v", err)
	}
	if AuthModeLabel(pol) != "wag" {
		t.Fatalf("expected AuthModeLabel=wag, got %q", AuthModeLabel(pol))
	}

	profile := cfg.Profiles["anthropic"]
	profile.DisableReplayStore = true
	cfg.Profiles["anthropic"] = profile
	if _, err := NewWAGManager(cfg); err == nil || !strings.Contains(err.Error(), "disable_replay_store requires direct mode") {
		t.Fatalf("expected AS profile to require replay protection, got %v", err)
	}
	profile.Mode = wagModeDirect
	cfg.Profiles["anthropic"] = profile
	if _, err := NewWAGManager(cfg); err != nil {
		t.Fatalf("direct profile should accept disable_replay_store: %v", err)
	}
}

func TestWAGRegistrationIDRotates(t *testing.T) {
	reg := NewRegistry()
	register := func() string {
		t.Helper()
		if err := reg.Register("mcp", nil, core.TunnelPolicy{WAGProfile: "anthropic"}); err != nil {
			t.Fatal(err)
		}
		policy, ok := reg.GetPolicy("mcp")
		if !ok || policy.WAGRegistrationID == "" {
			t.Fatal("WAG tunnel has no registration ID")
		}
		return policy.WAGRegistrationID
	}
	first := register()
	if !reg.Unregister("mcp", nil) {
		t.Fatal("failed to unregister WAG tunnel")
	}
	if second := register(); second == first {
		t.Fatal("WAG tunnel registration ID was reused")
	}
}

func TestStripUntrustedAgentHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-QTUN-Agent-Principal", "")
	r.Header["x-qtun-agent-custom"] = []string{"first", "second"}
	r.Header.Set("X-QTUN-Auth-Alg", "")
	r.Header.Set("Accept", "application/json")

	clean := StripUntrustedAgentHeaders(r)
	if len(clean.Header) != 1 || clean.Header.Get("Accept") != "application/json" {
		t.Fatalf("unexpected sanitized headers: %v", clean.Header)
	}
	if len(r.Header) != 4 {
		t.Fatal("sanitization modified the input headers")
	}
}

func TestEndToEndWAGEdgeGatewayASAndDirectModes(t *testing.T) {
	metrics.Reset()

	// 1. Local mock MCP backend inspecting forwarded headers (must NEVER see Authorization or spoofed headers).
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"path":      r.URL.Path,
			"auth":      r.Header.Get("Authorization"),
			"principal": r.Header.Get("X-QTUN-Agent-Principal"),
			"issuer":    r.Header.Get("X-QTUN-Agent-Issuer"),
			"scopes":    r.Header.Get("X-QTUN-Agent-Scopes"),
			"alg":       r.Header.Get("X-QTUN-Auth-Alg"),
		})
	}))
	defer backend.Close()
	backendTarget := strings.TrimPrefix(backend.URL, "http://")

	// 2. External WIdP keypair (classical ES256 — matching Anthropic / Okta / external platforms).
	widpKeys, err := wag.GenerateKeyPair(wag.AlgES256)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Configure qtunnel WAGManager with BOTH "as" (PQC ML-DSA-65) and "direct" (Claude Tag) profiles.
	wagMgr, err := NewWAGManager(WAGConfig{
		SigningAlgorithm:       "ML-DSA-65",
		AccessTokenTTL:         "5m",
		AllowInsecureLocalhost: true,
		Profiles: map[string]WAGProfileConfig{
			"anthropic-as": {
				Mode: "as",
				Providers: []WAGProviderConfig{
					{
						ID:               "anthropic-prod",
						Issuer:           "https://identity.anthropic.com/agents",
						TenantClaimName:  "tenant",
						TenantClaimValue: "org_01PROD",
						JWKS:             &wag.JWKS{Keys: []wag.JWK{widpKeys.PublicJWK}},
					},
				},
				AllowedScopes:          []string{"mcp:read", "mcp:write"},
				DefaultScopes:          []string{"mcp:read"},
				ForwardIdentityHeaders: true,
			},
			"claude-tag": {
				Mode:    "direct",
				Profile: "claude_tag",
				Providers: []WAGProviderConfig{
					{
						ID:               "anthropic-tag",
						Issuer:           "https://identity.anthropic.com/agents",
						TenantClaimName:  "tenant",
						TenantClaimValue: "org_01PROD",
						JWKS:             &wag.JWKS{Keys: []wag.JWK{widpKeys.PublicJWK}},
					},
				},
				ForwardIdentityHeaders: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewWAGManager failed: %v", err)
	}

	// 4. Spin up PQC control plane + Edge HTTP proxy with WAGManager.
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
				st, err := sess.Accept()
				if err != nil {
					_ = sess.Close()
					return
				}
				defer func() { _ = st.Close() }()
				req, err := core.ReadHandshake(st)
				if err != nil || req.Version != core.ProtocolVersion {
					_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: false, Error: "bad handshake"})
					_ = sess.Close()
					return
				}
				pol, err := BuildPolicyWithWAG(req, DefaultMaxResponseTimeout, wagMgr)
				if err != nil {
					_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				if err := reg.Register(req.Subdomain, sess, pol); err != nil {
					_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: false, Error: err.Error()})
					_ = sess.Close()
					return
				}
				_ = core.WriteHandshakeResp(st, core.HandshakeResp{Success: true, AssignedURL: "http://" + req.Subdomain + ".localhost"})
				go func() {
					<-sess.CloseChan()
					reg.Unregister(req.Subdomain, sess)
				}()
			}(c)
		}
	}()

	edgeSrv := httptest.NewServer(BuildHandler(reg, ProxyConfig{
		AuthLimiter: authLimiter,
		WAGManager:  wagMgr,
	}))
	defer edgeSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Helper to mount an agent tunnel with its own cancellable lifecycle and wait until registered.
	mountTunnelCtx := func(tCtx context.Context, cfg *client.Config) <-chan struct{} {
		ready := make(chan struct{})
		done := make(chan struct{})
		cfg.ServerAddr = pqcLn.Addr().String()
		cfg.LocalTarget = backendTarget
		cfg.CACertFile = caPath
		cfg.OnConnected = func(_ string) { close(ready) }
		go func() {
			defer close(done)
			_ = client.RunTunnel(tCtx, cfg)
		}()
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for tunnel %q", cfg.Subdomain)
		}
		return done
	}
	mountTunnel := func(cfg *client.Config) {
		mountTunnelCtx(ctx, cfg)
	}

	const tokenBodyLimit = 4096
	mcpAsCtx, mcpAsCancel := context.WithCancel(ctx)
	mcpAsDone := mountTunnelCtx(mcpAsCtx, &client.Config{
		Subdomain:      "mcp-as",
		WAGProfile:     "anthropic-as",
		WAGScopes:      []string{"mcp:read"},
		AllowPaths:     []string{"/mcp"},
		MaxConcurrency: 1,
		MaxBodyBytes:   tokenBodyLimit,
	})
	mountTunnel(&client.Config{
		Subdomain:  "mcp-as-other",
		WAGProfile: "anthropic-as",
		WAGScopes:  []string{"mcp:read"},
		AllowPaths: []string{"/mcp"},
	})
	mountTunnel(&client.Config{
		Subdomain:  "mcp-tag",
		WAGProfile: "claude-tag",
		AllowPaths: []string{"/mcp"},
	})
	mountTunnel(&client.Config{
		Subdomain: "plain",
	})

	// Helper to send HTTP request to edgeSrv with custom Host header.
	doEdge := func(method, host, reqPath string, headers map[string]string, body string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, method, edgeSrv.URL+reqPath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := edgeSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// --- Test A: Spoofed X-QTUN-Agent-* headers are ALWAYS stripped on non-WAG tunnels too ---
	resp := doEdge(http.MethodGet, "plain.localhost", "/hello", map[string]string{
		"X-QTUN-Agent-Principal": "spoofed-admin",
		"X-QTUN-Agent-Scopes":    "admin:all",
	}, "")
	var plainOut map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&plainOut)
	_ = resp.Body.Close()
	if plainOut["principal"] != "" || plainOut["scopes"] != "" {
		t.Fatalf("spoofed X-QTUN-Agent headers leaked to upstream: %+v", plainOut)
	}

	// --- Test B: Full Two-Step OAuth/WAG Flow with Post-Quantum ML-DSA-65 at+jwt ---
	asHost := "mcp-as.localhost"
	asOrigin := "http://" + asHost
	formHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	entry, ok := reg.getEntry("mcp-as")
	if !ok || entry.concLimiter == nil {
		t.Fatal("missing concurrency limiter for WAG tunnel")
	}
	release, acquired, _ := entry.concLimiter.Acquire("127.0.0.1")
	if !acquired {
		t.Fatal("failed to reserve the WAG tunnel's concurrency slot")
	}
	resp = doEdge(http.MethodPost, asHost, "/oauth/token", formHeaders, "")
	_ = resp.Body.Close()
	release()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("token endpoint reached its concurrency limit, got %d, want 429", resp.StatusCode)
	}
	resp = doEdge(http.MethodPost, asHost, "/oauth/token", formHeaders, strings.Repeat("a", tokenBodyLimit+1))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("token endpoint exceeded its body size limit, got %d, want 413", resp.StatusCode)
	}

	// 1. Discover RFC 9728 Protected Resource Metadata (even though allow_paths=["/mcp"]).
	resp = doEdge(http.MethodGet, asHost, "/.well-known/oauth-protected-resource/mcp", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PRM endpoint returned %d, want 200", resp.StatusCode)
	}
	var prm wag.ProtectedResourceMetadata
	if err := json.NewDecoder(resp.Body).Decode(&prm); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if prm.Resource != asOrigin+"/mcp" || len(prm.AuthorizationServers) != 1 || prm.AuthorizationServers[0] != asOrigin {
		t.Fatalf("unexpected PRM: %+v", prm)
	}

	// 2. Discover RFC 8414 AS Metadata + JWKS (must publish ML-DSA-65 AKP key).
	resp = doEdge(http.MethodGet, asHost, "/.well-known/oauth-authorization-server", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("AS metadata returned %d, want 200", resp.StatusCode)
	}
	var asMeta wag.ASMetadata
	_ = json.NewDecoder(resp.Body).Decode(&asMeta)
	_ = resp.Body.Close()
	if asMeta.Issuer != asOrigin || asMeta.TokenEndpoint != asOrigin+"/oauth/token" {
		t.Fatalf("unexpected AS metadata: %+v", asMeta)
	}

	resp = doEdge(http.MethodGet, asHost, "/.well-known/jwks.json", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("JWKS returned %d, want 200", resp.StatusCode)
	}
	var jwks wag.JWKS
	_ = json.NewDecoder(resp.Body).Decode(&jwks)
	_ = resp.Body.Close()
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kty != "AKP" || jwks.Keys[0].Alg != string(wag.AlgMLDSA65) {
		t.Fatalf("expected ML-DSA-65 AKP public key in JWKS, got %+v", jwks)
	}

	// 3. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate header.
	resp = doEdge(http.MethodPost, asHost, "/mcp", nil, "{}")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("unauthenticated /mcp got %d WWW-Authenticate=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// 4. Wrong-tenant WAG assertion rejected at /oauth/token (400 invalid_grant).
	wrongTenantWAG, err := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/evil",
		Audience:    asOrigin,
		Signer:      widpKeys.PrivateKey,
		Algorithm:   wag.AlgES256,
		KID:         widpKeys.KID,
		Scopes:      []string{"mcp:read"},
		ExtraClaims: map[string]any{"tenant": "org_OTHER"},
	})
	if err != nil {
		t.Fatal(err)
	}
	formBody := "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + wrongTenantWAG + "&resource=" + asOrigin + "/mcp"
	resp = doEdge(http.MethodPost, asHost, "/oauth/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, formBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong-tenant WAG exchange got %d, want 400", resp.StatusCode)
	}

	// 5. Valid WAG assertion exchanged for ML-DSA-65 RFC 9068 access token (no refresh_token).
	validWAG, err := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/claude-77",
		Audience:    asOrigin,
		Signer:      widpKeys.PrivateKey,
		Algorithm:   wag.AlgES256,
		KID:         widpKeys.KID,
		Scopes:      []string{"mcp:read"},
		Nickname:    "MCP Helper",
		ExtraClaims: map[string]any{"tenant": "org_01PROD"},
	})
	if err != nil {
		t.Fatal(err)
	}
	formBody = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + validWAG + "&resource=" + asOrigin + "/mcp/"
	resp = doEdge(http.MethodPost, asHost, "/oauth/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, formBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid WAG exchange got %d, want 200", resp.StatusCode)
	}
	var tokResp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&tokResp)
	_ = resp.Body.Close()
	if _, hasRefresh := tokResp["refresh_token"]; hasRefresh {
		t.Fatal("WAG §5 violation: /oauth/token returned refresh_token")
	}
	accessToken, _ := tokResp["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("missing access_token in response: %+v", tokResp)
	}
	decoded, err := wag.DecodeCompactJWS(accessToken)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Claims[wagRegistrationClaim] != entry.policy.WAGRegistrationID {
		t.Fatal("access token must be bound to the tunnel registration")
	}

	// 6. Replaying same WAG assertion at /oauth/token MUST be rejected!
	resp = doEdge(http.MethodPost, asHost, "/oauth/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, formBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed WAG exchange got %d, want 400", resp.StatusCode)
	}

	// 7. Call the protected resource with the issued token and verify identity forwarding.
	resp = doEdge(http.MethodPost, asHost, "/mcp/", map[string]string{
		"Authorization":          "Bearer " + accessToken,
		"X-QTUN-Agent-Principal": "attacker-spoof", // must be overwritten with verified principal
	}, `{"jsonrpc":"2.0"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorized /mcp/ got %d, want 200", resp.StatusCode)
	}
	var mcpOut map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&mcpOut)
	_ = resp.Body.Close()
	if mcpOut["auth"] != "" {
		t.Fatalf("Authorization header was NOT stripped: %q", mcpOut["auth"])
	}
	wantPrincipal := wag.PrincipalKey("anthropic-prod", "agent/claude-77")
	if mcpOut["principal"] != wantPrincipal {
		t.Fatalf("got principal %q, want %q", mcpOut["principal"], wantPrincipal)
	}
	if mcpOut["alg"] != string(wag.AlgMLDSA65) {
		t.Fatalf("expected ML-DSA-65 edge access token, got %q", mcpOut["alg"])
	}

	// 7b. Subpath under /mcp/ (e.g. /mcp/messages) MUST also accept the token bound to resource ".../mcp/".
	resp = doEdge(http.MethodPost, asHost, "/mcp/messages", map[string]string{
		"Authorization": "Bearer " + accessToken,
	}, `{"jsonrpc":"2.0"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorized /mcp/messages with resource '.../mcp/' got %d, want 200", resp.StatusCode)
	}

	// 8. Path allowlist still blocks /admin even with valid access token!
	resp = doEdge(http.MethodGet, asHost, "/admin", map[string]string{
		"Authorization": "Bearer " + accessToken,
	}, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/admin should be denied (401 aud mismatch or 403 path allowlist), got %d", resp.StatusCode)
	}

	// 9. Cross-subdomain token confusion: token minted for mcp-as MUST fail on mcp-as-other!
	resp = doEdge(http.MethodPost, "mcp-as-other.localhost", "/mcp", map[string]string{
		"Authorization": "Bearer " + accessToken,
	}, "{}")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-subdomain access token should fail with 401, got %d", resp.StatusCode)
	}

	// 10. Re-registering the same subdomain MUST invalidate the previous tunnel's access token!
	mcpAsCancel()
	<-mcpAsDone
	deadline := time.Now().Add(2 * time.Second)
	for reg.HasTunnel("mcp-as") && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	mountTunnel(&client.Config{
		Subdomain:  "mcp-as",
		WAGProfile: "anthropic-as",
		WAGScopes:  []string{"mcp:read"},
		AllowPaths: []string{"/mcp"},
	})
	resp = doEdge(http.MethodPost, asHost, "/mcp/", map[string]string{
		"Authorization": "Bearer " + accessToken,
	}, `{"jsonrpc":"2.0"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale access token from previous tunnel registration should return 401, got %d", resp.StatusCode)
	}

	// 11. Even when a tunnel omits -max-concurrency, WAGManager enforces its default server-side token concurrency limiter.
	var releases []func()
	for range defaultWAGTokenMaxConcurrencyPerIP {
		rel, ok, _ := wagMgr.tokenConcLimiter.Acquire("127.0.0.1")
		if !ok {
			t.Fatal("expected to acquire server default token concurrency slot")
		}
		releases = append(releases, rel)
	}
	resp = doEdge(http.MethodPost, "mcp-as-other.localhost", "/oauth/token", formHeaders, "")
	_ = resp.Body.Close()
	for _, rel := range releases {
		rel()
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("server default token concurrency limiter should return 429 on tunnel without -max-concurrency, got %d", resp.StatusCode)
	}

	// --- Test C: Direct-Bearer Claude Tag Mode ---
	tagHost := "mcp-tag.localhost"
	tagOrigin := "http://" + tagHost
	directWAG, err := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/tag-99",
		Audience:    tagOrigin + "/mcp",
		Signer:      widpKeys.PrivateKey,
		Algorithm:   wag.AlgES256,
		KID:         widpKeys.KID,
		Typ:         "jwt", // Accepted by claude_tag profile!
		ExtraClaims: map[string]any{"tenant": "org_01PROD"},
	})
	if err != nil {
		t.Fatal(err)
	}

	resp = doEdge(http.MethodPost, tagHost, "/mcp", map[string]string{
		"Authorization": "Bearer " + directWAG,
	}, "{}")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("direct claude_tag /mcp got %d, want 200", resp.StatusCode)
	}
	var tagOut map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&tagOut)
	_ = resp.Body.Close()
	if tagOut["principal"] != wag.PrincipalKey("anthropic-tag", "agent/tag-99") || tagOut["auth"] != "" {
		t.Fatalf("unexpected direct claude_tag upstream payload: %+v", tagOut)
	}

	// Replaying direct WAG assertion MUST fail with 401!
	resp = doEdge(http.MethodPost, tagHost, "/mcp", map[string]string{
		"Authorization": "Bearer " + directWAG,
	}, "{}")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed direct WAG should return 401, got %d", resp.StatusCode)
	}

	// Verify Prometheus metrics captured WAG events.
	mText := metrics.ProbeMetrics()
	if !strings.Contains(mText, "qtun_wag_tokens_issued_total 1") {
		t.Fatalf("expected qtun_wag_tokens_issued_total 1 in metrics:\n%s", mText)
	}
	if !strings.Contains(mText, "qtun_wag_verified_total 3") {
		t.Fatalf("expected qtun_wag_verified_total 3 in metrics:\n%s", mText)
	}
}

func TestWAGReplayStoreScopedPerProfile(t *testing.T) {
	base := wag.NewMemoryReplayStore(100)
	storeA := scopedReplayStore{scope: "profile-a", base: base}
	storeB := scopedReplayStore{scope: "profile-b", base: base}

	exp := time.Now().Add(time.Minute)
	ok, err := storeA.Consume(context.Background(), "shared-provider-id", "jti-1", exp)
	if err != nil || !ok {
		t.Fatalf("first consume in profile-a failed: ok=%v err=%v", ok, err)
	}
	ok, err = storeA.Consume(context.Background(), "shared-provider-id", "jti-1", exp)
	if err != nil || ok {
		t.Fatalf("replay in profile-a should fail: ok=%v err=%v", ok, err)
	}
	// Same provider ID + same JTI in a distinct profile MUST NOT collide.
	ok, err = storeB.Consume(context.Background(), "shared-provider-id", "jti-1", exp)
	if err != nil || !ok {
		t.Fatalf("consume in profile-b should not collide with profile-a: ok=%v err=%v", ok, err)
	}
}
