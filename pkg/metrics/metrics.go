package metrics

import (
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
)

var (
	activeTunnels     atomic.Int64
	totalBytesRead    atomic.Uint64
	totalBytesWritten atomic.Uint64
	totalHandshakes   atomic.Uint64
	totalHandshakesMs atomic.Uint64
	totalNetErrors    atomic.Uint64
	ready             atomic.Bool
)

// AddActiveTunnel increments or decrements the active tunnel gauge.
func AddActiveTunnel(delta int) {
	activeTunnels.Add(int64(delta))
}

// ActiveTunnelsCount returns the current active tunnel gauge value.
func ActiveTunnelsCount() int64 {
	return activeTunnels.Load()
}

// AddBytesRead adds to the total bytes read counter (ignores non-positive values).
func AddBytesRead(n int) {
	if n <= 0 {
		return
	}
	totalBytesRead.Add(uint64(n))
}

// AddBytesWritten adds to the total bytes written counter (ignores non-positive values).
func AddBytesWritten(n int) {
	if n <= 0 {
		return
	}
	totalBytesWritten.Add(uint64(n))
}

// ObserveHandshake records a handshake and its latency in milliseconds.
func ObserveHandshake(latencyMs int64) {
	if latencyMs < 0 {
		latencyMs = 0
	}
	totalHandshakes.Add(1)
	totalHandshakesMs.Add(uint64(latencyMs))
}

// AddNetError increments the network error counter.
func AddNetError() {
	totalNetErrors.Add(1)
}

// SetReady sets the server readiness state reported by /readyz.
func SetReady(v bool) {
	ready.Store(v)
}

// IsReady reports whether the server is currently marked ready.
func IsReady() bool {
	return ready.Load()
}

// Reset zeroes all counters and resets readiness. Intended for tests.
func Reset() {
	activeTunnels.Store(0)
	totalBytesRead.Store(0)
	totalBytesWritten.Store(0)
	totalHandshakes.Store(0)
	totalHandshakesMs.Store(0)
	totalNetErrors.Store(0)
	ready.Store(false)
}

// ProbeMetrics returns Prometheus text exposition format metrics.
func ProbeMetrics() string {
	active := activeTunnels.Load()
	read := totalBytesRead.Load()
	written := totalBytesWritten.Load()
	handshakes := totalHandshakes.Load()
	handshakesMs := totalHandshakesMs.Load()
	netErrors := totalNetErrors.Load()

	return fmt.Sprintf(`# HELP qtun_active_tunnels The total number of active agent tunnels.
# TYPE qtun_active_tunnels gauge
qtun_active_tunnels %d

# HELP qtun_bytes_read_total Total bytes read from multiplexed streams.
# TYPE qtun_bytes_read_total counter
qtun_bytes_read_total %d

# HELP qtun_bytes_written_total Total bytes written to multiplexed streams.
# TYPE qtun_bytes_written_total counter
qtun_bytes_written_total %d

# HELP qtun_handshakes_total Total number of agent handshakes.
# TYPE qtun_handshakes_total counter
qtun_handshakes_total %d

# HELP qtun_handshake_latency_ms_total Total latency of all handshakes in milliseconds.
# TYPE qtun_handshake_latency_ms_total counter
qtun_handshake_latency_ms_total %d

# HELP qtun_network_errors_total Total network or proxying errors.
# TYPE qtun_network_errors_total counter
qtun_network_errors_total %d
`, active, read, written, handshakes, handshakesMs, netErrors)
}

// MetricsHandler serves Prometheus metrics.
func MetricsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(ProbeMetrics()))
}

// HealthzHandler is used for liveness probes.
func HealthzHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// ReadyzHandler is used for readiness probes.
func ReadyzHandler(w http.ResponseWriter, r *http.Request) {
	if !ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}

// TrackedConn wraps a net.Conn to track I/O metrics.
type TrackedConn struct {
	net.Conn
}

func (c *TrackedConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 {
		AddBytesRead(n)
	}
	return n, err
}

func (c *TrackedConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	if n > 0 {
		AddBytesWritten(n)
	}
	return n, err
}
