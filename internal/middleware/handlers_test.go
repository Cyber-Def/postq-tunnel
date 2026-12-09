package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
)

func TestParseCIDRs(t *testing.T) {
	nets, err := ParseCIDRs([]string{"192.168.1.0/24", "10.0.0.5", "2001:db8::1", "  "})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nets) != 3 {
		t.Fatalf("expected 3 networks, got %d", len(nets))
	}

	if _, err := ParseCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	if _, err := ParseCIDRs([]string{"192.168.1.0/99"}); err == nil {
		t.Fatal("expected error for invalid mask")
	}
}

func TestIPWhitelistMiddleware_AntiSpoofing(t *testing.T) {
	allowed, err := ParseCIDRs([]string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. Without trusted proxies, spoofed X-Forwarded-For MUST NOT bypass whitelist.
	hNoProxy := IPWhitelistMiddleware(allowed, nil, okHandler)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.50:4444"
	req.Header.Set("X-Forwarded-For", "192.168.1.10")
	rec := httptest.NewRecorder()
	hNoProxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed XFF must be blocked (got %d, want 403)", rec.Code)
	}

	// Direct allowed IP succeeds.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.42:1234"
	rec = httptest.NewRecorder()
	hNoProxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed direct IP got %d, want 200", rec.Code)
	}

	// 2. With trusted proxy, walk XFF right-to-left so client-prepended values cannot spoof.
	hWithProxy := IPWhitelistMiddleware(allowed, trusted, okHandler)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "192.168.1.9, 203.0.113.77")
	rec = httptest.NewRecorder()
	hWithProxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("prepended spoofed XFF via trusted proxy got %d, want 403", rec.Code)
	}

	// Real allowed client behind trusted proxy succeeds.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 192.168.1.25")
	rec = httptest.NewRecorder()
	hWithProxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed client behind trusted proxy got %d, want 200", rec.Code)
	}
}

func TestBasicAuthMiddleware_LockoutAndNilLimiter(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Nil limiter must not panic.
	hNil := BasicAuthMiddleware("admin", "secret", nil, nil, okHandler)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.1:1234"
	req.SetBasicAuth("admin", "wrong")
	rec := httptest.NewRecorder()
	hNil.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rec.Code)
	}

	// With limiter: missing Authorization header must NOT trigger lockout.
	limiter := ratelimit.NewAuthFailLimiter()
	defer limiter.Close()
	h := BasicAuthMiddleware("admin", "secret", limiter, nil, okHandler)

	for range 25 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "203.0.113.2:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated probe got %d, want 401 (must not lock out)", w.Code)
		}
	}

	// 19 bad credential attempts + 1 valid login resets failure counter.
	for range 19 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "203.0.113.2:1234"
		r.SetBasicAuth("admin", "bad")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("bad creds got %d, want 401", w.Code)
		}
	}

	rOK := httptest.NewRequest(http.MethodGet, "/", nil)
	rOK.RemoteAddr = "203.0.113.2:1234"
	rOK.SetBasicAuth("admin", "secret")
	wOK := httptest.NewRecorder()
	h.ServeHTTP(wOK, rOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("valid creds got %d, want 200", wOK.Code)
	}

	// Now 20 bad attempts trigger 429 lockout.
	for range 20 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "203.0.113.2:1234"
		r.SetBasicAuth("admin", "bad")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 before threshold, got %d", w.Code)
		}
	}

	rBlocked := httptest.NewRequest(http.MethodGet, "/", nil)
	rBlocked.RemoteAddr = "203.0.113.2:1234"
	rBlocked.SetBasicAuth("admin", "secret")
	wBlocked := httptest.NewRecorder()
	h.ServeHTTP(wBlocked, rBlocked)
	if wBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("locked-out IP got %d, want 429", wBlocked.Code)
	}
	if wBlocked.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on 429 response")
	}
}

func TestSSOMiddleware_FailsClosed(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	hDisabled := SSOMiddleware(false, "https://idp.example.com", okHandler)
	rec := httptest.NewRecorder()
	hDisabled.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled SSO got %d, want 200", rec.Code)
	}

	hEnabled := SSOMiddleware(true, "https://idp.example.com", okHandler)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "qtunnel_sso_session", Value: "forged-value"})
	rec = httptest.NewRecorder()
	hEnabled.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("enabled unconfigured SSO with arbitrary cookie got %d, want 501", rec.Code)
	}
}

func TestAPIKeyMiddleware_BearerXAPIKeyLockoutAndStripping(t *testing.T) {
	var seenAuth, seenXAPIKey string
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenXAPIKey = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusOK)
	})

	limiter := ratelimit.NewAuthFailLimiter()
	defer limiter.Close()
	keys := [][]byte{[]byte("sk-primary-123"), []byte("sk-secondary-456")}
	h := APIKeyMiddleware(keys, limiter, nil, okHandler)

	// Missing header -> 401 with Bearer challenge, does NOT trigger lockout.
	for range 25 {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		req.RemoteAddr = "198.51.100.10:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing key got %d, want 401", rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("expected Bearer WWW-Authenticate, got %q", rec.Header().Get("WWW-Authenticate"))
		}
	}

	// Valid Bearer token -> 200 and Authorization header is stripped upstream.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.RemoteAddr = "198.51.100.10:5555"
	req.Header.Set("Authorization", "Bearer sk-primary-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid bearer got %d, want 200", rec.Code)
	}
	if seenAuth != "" || seenXAPIKey != "" {
		t.Fatalf("edge credentials leaked upstream: auth=%q x-api-key=%q", seenAuth, seenXAPIKey)
	}

	// Valid X-API-Key with secondary key -> 200 and stripped upstream.
	req = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.RemoteAddr = "198.51.100.10:5555"
	req.Header.Set("X-API-Key", "sk-secondary-456")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid X-API-Key got %d, want 200", rec.Code)
	}
	if seenAuth != "" || seenXAPIKey != "" {
		t.Fatalf("X-API-Key leaked upstream: auth=%q x-api-key=%q", seenAuth, seenXAPIKey)
	}

	// 20 invalid Bearer attempts trigger 429 lockout even for a subsequent valid key.
	for range 20 {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		r.RemoteAddr = "198.51.100.10:5555"
		r.Header.Set("Authorization", "Bearer wrong-key")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("bad key got %d, want 401", w.Code)
		}
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.RemoteAddr = "198.51.100.10:5555"
	req.Header.Set("Authorization", "Bearer sk-primary-123")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked out IP got %d, want 429", rec.Code)
	}
}

func TestPathAllowlistMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	h := PathAllowlistMiddleware([]string{"/v1/", "/mcp", "/health"}, nil, okHandler)

	allowed := []string{
		"/v1/chat/completions",
		"/v1/models",
		"/v1/",
		"/mcp",
		"/mcp/",
		"/mcp/sse",
		"/health",
	}
	for _, p := range allowed {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("path %q got %d, want 200", p, rec.Code)
		}
	}

	blocked := []string{
		"/",
		"/metrics",
		"/v10/models",
		"/mcp-admin",
		"/healthz",
		"/v1/../metrics",
		"/v1/%2e%2e/metrics",
		"/v1/..%2fmetrics",
		"/v1\\admin",
	}
	for _, p := range blocked {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+p, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("path %q got %d, want 403", p, rec.Code)
		}
	}
}

func TestRateLimitConcurrencyAndBodySizeMiddleware(t *testing.T) {
	readBodyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	// RPS limiter (burst 1).
	rl := ratelimit.NewIPRateLimiter(1, 1, 100)
	defer rl.Close()
	hRL := RateLimitMiddleware(rl, nil, readBodyHandler)
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "198.51.100.5:1111"
	rec1 := httptest.NewRecorder()
	hRL.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request got %d, want 200", rec1.Code)
	}
	rec2 := httptest.NewRecorder()
	hRL.ServeHTTP(rec2, r1)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second immediate request got %d, want 429", rec2.Code)
	}

	// Body size limiter (10 bytes).
	hBody := BodySizeMiddleware(10, nil, readBodyHandler)
	rOK := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("1234567890"))
	recOK := httptest.NewRecorder()
	hBody.ServeHTTP(recOK, rOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("10-byte body got %d, want 200", recOK.Code)
	}
	rBig := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("12345678901"))
	recBig := httptest.NewRecorder()
	hBody.ServeHTTP(recBig, rBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("11-byte body got %d, want 413", recBig.Code)
	}

	// Concurrency limiter.
	cl := ratelimit.NewConcurrencyLimiter(1, 1)
	release, ok, _ := cl.Acquire("198.51.100.8")
	if !ok {
		t.Fatal("failed to acquire initial slot")
	}
	defer release()
	hConc := ConcurrencyMiddleware(cl, nil, readBodyHandler)
	rConc := httptest.NewRequest(http.MethodGet, "/", nil)
	rConc.RemoteAddr = "198.51.100.8:2222"
	recConc := httptest.NewRecorder()
	hConc.ServeHTTP(recConc, rConc)
	if recConc.Code != http.StatusTooManyRequests {
		t.Fatalf("over-concurrency request got %d, want 429", recConc.Code)
	}
}
