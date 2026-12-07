package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Cyber-Def/postq-tunnel/pkg/ratelimit"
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
