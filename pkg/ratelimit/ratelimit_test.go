package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestHandshakeLimiter_TokenBucketAndBounds(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	rl := newHandshakeLimiter(10, 10, 3, clk.Now)
	defer rl.Close()
	// Calling Close twice must be safe.
	defer rl.Close()

	// Burst of 10 allowed for 1.2.3.4, 11th rejected.
	for i := range 10 {
		if !rl.Allow("1.2.3.4:12345") {
			t.Fatalf("expected request %d to be allowed", i+1)
		}
	}
	if rl.Allow("1.2.3.4:54321") {
		t.Fatal("expected 11th burst request from same IP to be denied")
	}

	// After 100ms, 1 token should have refilled (rate = 10/s).
	clk.Advance(100 * time.Millisecond)
	if !rl.Allow("1.2.3.4:12345") {
		t.Fatal("expected 1 refilled token after 100ms")
	}
	if rl.Allow("1.2.3.4:12345") {
		t.Fatal("expected next immediate request to be denied")
	}

	// Fill maxEntries (3 IPs total: 1.2.3.4, 2.2.2.2, 3.3.3.3).
	if !rl.Allow("2.2.2.2:1111") {
		t.Fatal("expected 2.2.2.2 to be allowed")
	}
	if !rl.Allow("3.3.3.3:1111") {
		t.Fatal("expected 3.3.3.3 to be allowed")
	}
	// 4th unique IP must be shed while map is at capacity and entries are fresh.
	if rl.Allow("4.4.4.4:1111") {
		t.Fatal("expected unseen IP to be denied when maxEntries is full")
	}

	// After idle TTL, expired entries are evicted and new IPs succeed again.
	clk.Advance(handshakeIdleTTL + time.Second)
	if !rl.Allow("4.4.4.4:1111") {
		t.Fatal("expected 4.4.4.4 to be allowed after idle entries expired")
	}
}

func TestAuthFailLimiter_SlidingWindowLockoutAndReset(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	al := newAuthFailLimiter(30*time.Second, 5, 1*time.Minute, 3, clk.Now)
	defer al.Close()
	defer al.Close()

	ip := "10.0.0.5"
	// 4 failures: not blocked yet.
	for range 4 {
		al.RecordFailure(ip)
	}
	if al.IsBlocked(ip) {
		t.Fatal("should not be blocked below threshold")
	}

	// Advance past window: previous 4 failures should age out in sliding window.
	clk.Advance(31 * time.Second)
	al.RecordFailure(ip)
	if al.IsBlocked(ip) {
		t.Fatal("old failures outside sliding window should not trigger lockout")
	}

	// RecordSuccess clears failures.
	al.RecordSuccess(ip)
	for range 4 {
		al.RecordFailure(ip)
	}
	if al.IsBlocked(ip) {
		t.Fatal("RecordSuccess should have cleared prior failures")
	}

	// 5th failure within window triggers lockout.
	al.RecordFailure(ip)
	if !al.IsBlocked(ip) {
		t.Fatal("expected IP to be locked out at threshold")
	}

	// Still blocked at 59s, unblocked after 60s.
	clk.Advance(59 * time.Second)
	if !al.IsBlocked(ip) {
		t.Fatal("expected IP to remain blocked before lockout expires")
	}
	clk.Advance(2 * time.Second)
	if al.IsBlocked(ip) {
		t.Fatal("expected IP to be unblocked after lockout expires")
	}

	// Bounded maxEntries: adding many IPs must not exceed maxEntries and should retain blocked IPs.
	blockedIP := "10.0.0.99"
	for range 5 {
		al.RecordFailure(blockedIP)
	}
	if !al.IsBlocked(blockedIP) {
		t.Fatal("expected blockedIP to be locked out")
	}
	for i := range 10 {
		al.RecordFailure(fmt.Sprintf("192.0.2.%d", i))
	}
	al.mu.Lock()
	count := len(al.entries)
	al.mu.Unlock()
	if count > 3 {
		t.Fatalf("expected entries count <= 3, got %d", count)
	}
	if !al.IsBlocked(blockedIP) {
		t.Fatal("active lockout should be preserved when evicting non-blocked entries")
	}
}

func TestIPRateLimiter_FractionalRate(t *testing.T) {
	rl := NewIPRateLimiter(0.5, 1, 10)
	defer rl.Close()
	if !rl.Allow("203.0.113.10") {
		t.Fatal("first request should be allowed")
	}
	if rl.Allow("203.0.113.10") {
		t.Fatal("immediate second request should be denied for 0.5 rps, burst 1")
	}
}

func TestConcurrencyLimiter(t *testing.T) {
	cl := NewConcurrencyLimiter(3, 2)

	r1, ok, _ := cl.Acquire("1.1.1.1")
	if !ok {
		t.Fatal("expected acquire 1 to succeed")
	}
	r2, ok, _ := cl.Acquire("1.1.1.1")
	if !ok {
		t.Fatal("expected acquire 2 to succeed")
	}
	// 3rd from same IP blocked by per-IP limit (2).
	if _, ok, reason := cl.Acquire("1.1.1.1"); ok || reason != "ip_concurrency" {
		t.Fatalf("expected ip_concurrency rejection, got ok=%v reason=%q", ok, reason)
	}

	// Another IP takes the 3rd global slot.
	r3, ok, _ := cl.Acquire("2.2.2.2")
	if !ok {
		t.Fatal("expected acquire from 2.2.2.2 to succeed")
	}
	// 4th total blocked by global tunnel limit (3).
	if _, ok, reason := cl.Acquire("3.3.3.3"); ok || reason != "tunnel_concurrency" {
		t.Fatalf("expected tunnel_concurrency rejection, got ok=%v reason=%q", ok, reason)
	}

	// Calling release twice must be idempotent and not underflow counts.
	r1()
	r1()
	r2()
	r3()

	cl.mu.Lock()
	if cl.inFlight != 0 || len(cl.perIP) != 0 {
		t.Fatalf("expected clean state after releases, got inFlight=%d perIP=%v", cl.inFlight, cl.perIP)
	}
	cl.mu.Unlock()
}
