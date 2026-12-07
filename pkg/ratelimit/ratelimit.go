// Package ratelimit provides IP-based rate limiting for incoming agent connections
// and HTTP Basic Auth brute-force protection.
package ratelimit

import (
	"net"
	"sync"
	"time"
)

const (
	// MaxHandshakesPerSecond is the sustained rate and burst capacity of new agent
	// connections allowed from a single IP address per second.
	MaxHandshakesPerSecond = 10

	// MaxTrackedIPs caps in-memory map size to prevent OOM under distributed IP floods.
	MaxTrackedIPs = 10000

	// handshakeIdleTTL is how long an idle IP bucket is retained before eviction.
	handshakeIdleTTL = 1 * time.Minute

	// cleanupInterval is how often background cleanup evicts expired entries.
	cleanupInterval = 1 * time.Minute
)

// tokenBucket implements a per-IP token bucket for smooth rate limiting without boundary bursts.
type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

// IPRateLimiter is a bounded per-IP token bucket rate limiter.
type IPRateLimiter = HandshakeLimiter

// HandshakeLimiter limits incoming connections or HTTP requests per IP using a bounded per-IP token bucket.
type HandshakeLimiter struct {
	mu         sync.Mutex
	entries    map[string]*tokenBucket
	rate       float64
	burst      float64
	idleTTL    time.Duration
	maxEntries int
	now        func() time.Time
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// NewHandshakeLimiter creates a new HandshakeLimiter with default settings and starts background cleanup.
// Call Close() when the limiter is no longer needed to release the background goroutine.
func NewHandshakeLimiter() *HandshakeLimiter {
	return newHandshakeLimiter(MaxHandshakesPerSecond, MaxHandshakesPerSecond, MaxTrackedIPs, time.Now)
}

// NewIPRateLimiter creates a bounded per-IP token-bucket rate limiter with the specified rate (req/s) and burst.
// Call Close() when the limiter is no longer needed to release its background cleanup goroutine.
func NewIPRateLimiter(rate, burst float64, maxEntries int) *IPRateLimiter {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	if maxEntries <= 0 {
		maxEntries = MaxTrackedIPs
	}
	return newHandshakeLimiter(rate, burst, maxEntries, time.Now)
}

func newHandshakeLimiter(rate, burst float64, maxEntries int, nowFn func() time.Time) *HandshakeLimiter {
	idleTTL := handshakeIdleTTL
	if rate > 0 {
		// Retain idle buckets long enough for at least 2 full refill periods when rate < 1/s.
		if refillWindow := time.Duration(float64(time.Second) * (2.0 / rate)); refillWindow > idleTTL {
			idleTTL = refillWindow
		}
	}
	rl := &HandshakeLimiter{
		entries:    make(map[string]*tokenBucket),
		rate:       rate,
		burst:      burst,
		idleTTL:    idleTTL,
		maxEntries: maxEntries,
		now:        nowFn,
		stopCh:     make(chan struct{}),
	}
	go rl.cleanup()
	return rl
}

// Close stops the background cleanup goroutine.
func (rl *HandshakeLimiter) Close() {
	rl.stopOnce.Do(func() {
		close(rl.stopCh)
	})
}

// Allow returns true if the connection attempt from the given address is within the rate limit.
func (rl *HandshakeLimiter) Allow(addr string) bool {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		ip = addr
	}

	now := rl.now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	bucket, exists := rl.entries[ip]
	if !exists {
		if len(rl.entries) >= rl.maxEntries {
			rl.evictExpiredLocked(now)
			if len(rl.entries) >= rl.maxEntries {
				// Capacity reached under distributed flood: shed load from unseen IPs.
				return false
			}
		}
		rl.entries[ip] = &tokenBucket{
			tokens:     rl.burst - 1,
			lastRefill: now,
		}
		return true
	}

	elapsed := now.Sub(bucket.lastRefill).Seconds()
	if elapsed > 0 {
		bucket.tokens += elapsed * rl.rate
		if bucket.tokens > rl.burst {
			bucket.tokens = rl.burst
		}
		bucket.lastRefill = now
	}

	if bucket.tokens < 1.0 {
		return false
	}

	bucket.tokens -= 1.0
	return true
}

func (rl *HandshakeLimiter) evictExpiredLocked(now time.Time) {
	for ip, bucket := range rl.entries {
		if now.Sub(bucket.lastRefill) > rl.idleTTL {
			delete(rl.entries, ip)
		}
	}
}

// cleanup periodically removes stale entries to prevent unbounded memory growth.
func (rl *HandshakeLimiter) cleanup() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case <-ticker.C:
			now := rl.now()
			rl.mu.Lock()
			rl.evictExpiredLocked(now)
			rl.mu.Unlock()
		}
	}
}

// --- Basic Auth Lockout ---

const (
	// authFailWindow is the sliding window for counting failed auth attempts.
	authFailWindow = 30 * time.Second
	// authFailThreshold is the number of failures within the sliding window that triggers lockout.
	authFailThreshold = 20
	// authLockoutDuration is how long a misbehaving IP is blocked after crossing the threshold.
	authLockoutDuration = 1 * time.Minute
)

// authEntry tracks failed auth timestamps within a sliding window and lockout expiry.
type authEntry struct {
	failures     []time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

// AuthFailLimiter blocks IPs that repeatedly fail Basic Auth challenges.
type AuthFailLimiter struct {
	mu         sync.Mutex
	entries    map[string]*authEntry
	window     time.Duration
	threshold  int
	lockout    time.Duration
	maxEntries int
	now        func() time.Time
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// NewAuthFailLimiter creates a new AuthFailLimiter and starts background cleanup.
// Call Close() when the limiter is no longer needed to release the background goroutine.
func NewAuthFailLimiter() *AuthFailLimiter {
	return newAuthFailLimiter(authFailWindow, authFailThreshold, authLockoutDuration, MaxTrackedIPs, time.Now)
}

func newAuthFailLimiter(window time.Duration, threshold int, lockout time.Duration, maxEntries int, nowFn func() time.Time) *AuthFailLimiter {
	al := &AuthFailLimiter{
		entries:    make(map[string]*authEntry),
		window:     window,
		threshold:  threshold,
		lockout:    lockout,
		maxEntries: maxEntries,
		now:        nowFn,
		stopCh:     make(chan struct{}),
	}
	go al.cleanup()
	return al
}

// Close stops the background cleanup goroutine.
func (al *AuthFailLimiter) Close() {
	al.stopOnce.Do(func() {
		close(al.stopCh)
	})
}

// IsBlocked returns true if the given IP is currently locked out.
func (al *AuthFailLimiter) IsBlocked(ip string) bool {
	now := al.now()
	al.mu.Lock()
	defer al.mu.Unlock()

	e, ok := al.entries[ip]
	if !ok {
		return false
	}
	return now.Before(e.blockedUntil)
}

// RecordFailure records a failed auth attempt for the given IP.
// If the failure count reaches threshold within the sliding window, the IP is locked out.
func (al *AuthFailLimiter) RecordFailure(ip string) {
	now := al.now()
	cutoff := now.Add(-al.window)

	al.mu.Lock()
	defer al.mu.Unlock()

	e, ok := al.entries[ip]
	if !ok {
		if len(al.entries) >= al.maxEntries {
			al.evictExpiredLocked(now)
			if len(al.entries) >= al.maxEntries {
				al.evictOldestLocked(now)
			}
		}
		e = &authEntry{
			failures: make([]time.Time, 0, al.threshold),
		}
		al.entries[ip] = e
	}

	// Prune timestamps outside the sliding window.
	kept := e.failures[:0]
	for _, ts := range e.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.failures = append(kept, now)
	e.lastSeen = now

	if len(e.failures) >= al.threshold {
		e.blockedUntil = now.Add(al.lockout)
		// Clear accumulated failures so after lockout expires the IP starts fresh.
		e.failures = e.failures[:0]
	}
}

// RecordSuccess clears accumulated failures for the given IP upon successful authentication.
func (al *AuthFailLimiter) RecordSuccess(ip string) {
	al.mu.Lock()
	defer al.mu.Unlock()
	delete(al.entries, ip)
}

func (al *AuthFailLimiter) evictExpiredLocked(now time.Time) {
	cutoff := now.Add(-al.window)
	for ip, e := range al.entries {
		if now.After(e.blockedUntil) && e.lastSeen.Before(cutoff) {
			delete(al.entries, ip)
		}
	}
}

func (al *AuthFailLimiter) evictOldestLocked(now time.Time) {
	var oldestIP string
	var oldestTime time.Time
	found := false

	// Prefer evicting non-blocked entries first so active lockouts remain enforced.
	for ip, e := range al.entries {
		if now.Before(e.blockedUntil) {
			continue
		}
		if !found || e.lastSeen.Before(oldestTime) {
			oldestIP = ip
			oldestTime = e.lastSeen
			found = true
		}
	}
	if !found {
		for ip, e := range al.entries {
			if !found || e.lastSeen.Before(oldestTime) {
				oldestIP = ip
				oldestTime = e.lastSeen
				found = true
			}
		}
	}
	if found {
		delete(al.entries, oldestIP)
	}
}

// cleanup removes stale auth entries.
func (al *AuthFailLimiter) cleanup() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-al.stopCh:
			return
		case <-ticker.C:
			now := al.now()
			al.mu.Lock()
			al.evictExpiredLocked(now)
			al.mu.Unlock()
		}
	}
}

// --- In-Flight Concurrency Limiter ---

// ConcurrencyLimiter caps total and per-IP active concurrent requests for a tunnel.
// It is critical for protecting local LLM/GPU inference backends (vLLM, llama.cpp, etc.)
// where even low RPS with long generation times can saturate VRAM/KV-cache.
type ConcurrencyLimiter struct {
	mu        sync.Mutex
	maxGlobal int
	maxPerIP  int
	inFlight  int
	perIP     map[string]int
}

// NewConcurrencyLimiter creates a concurrency limiter enforcing optional global and per-IP caps.
// A limit <= 0 disables that dimension.
func NewConcurrencyLimiter(maxGlobal, maxPerIP int) *ConcurrencyLimiter {
	return &ConcurrencyLimiter{
		maxGlobal: maxGlobal,
		maxPerIP:  maxPerIP,
		perIP:     make(map[string]int),
	}
}

// Acquire reserves an in-flight slot for ip. When ok is true, the caller MUST invoke
// the returned release function exactly once (calling it multiple times is safe).
// When ok is false, reason is "tunnel_concurrency" or "ip_concurrency".
func (cl *ConcurrencyLimiter) Acquire(ip string) (release func(), ok bool, reason string) {
	cl.mu.Lock()
	defer cl.mu.Unlock()

	if cl.maxGlobal > 0 && cl.inFlight >= cl.maxGlobal {
		return nil, false, "tunnel_concurrency"
	}
	if cl.maxPerIP > 0 && cl.perIP[ip] >= cl.maxPerIP {
		return nil, false, "ip_concurrency"
	}

	cl.inFlight++
	if cl.maxPerIP > 0 {
		cl.perIP[ip]++
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			cl.mu.Lock()
			defer cl.mu.Unlock()
			cl.inFlight--
			if cl.maxPerIP > 0 {
				if n := cl.perIP[ip] - 1; n <= 0 {
					delete(cl.perIP, ip)
				} else {
					cl.perIP[ip] = n
				}
			}
		})
	}, true, ""
}
