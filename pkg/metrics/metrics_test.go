package metrics

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsCountersAndHandlers(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	AddActiveTunnel(2)
	AddActiveTunnel(-1)
	if got := ActiveTunnelsCount(); got != 1 {
		t.Fatalf("expected 1 active tunnel, got %d", got)
	}

	// Negative values must be safely ignored/clamped.
	AddBytesRead(-50)
	AddBytesRead(128)
	AddBytesWritten(-10)
	AddBytesWritten(256)
	ObserveHandshake(-5)
	ObserveHandshake(42)
	AddNetError()
	AddRequest()
	AddRequest()
	AddAuthFailure()
	AddAuthLockout()
	AddRateLimited()
	AddForbidden()
	AddUpstreamTimeout()

	out := ProbeMetrics()
	if strings.HasPrefix(out, "\n") {
		t.Fatal("ProbeMetrics output must not start with a leading newline")
	}
	for _, want := range []string{
		"qtun_active_tunnels 1\n",
		"qtun_bytes_read_total 128\n",
		"qtun_bytes_written_total 256\n",
		"qtun_handshakes_total 2\n",
		"qtun_handshake_latency_ms_total 42\n",
		"qtun_network_errors_total 1\n",
		"qtun_requests_total 2\n",
		"qtun_auth_failures_total 1\n",
		"qtun_auth_lockouts_total 1\n",
		"qtun_rate_limited_total 1\n",
		"qtun_forbidden_total 1\n",
		"qtun_upstream_timeouts_total 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected metrics output to contain %q, got:\n%s", want, out)
		}
	}

	// MetricsHandler Content-Type.
	rec := httptest.NewRecorder()
	MetricsHandler(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "version=0.0.4") {
		t.Errorf("unexpected Content-Type: %q", ct)
	}

	// Healthz always 200.
	rec = httptest.NewRecorder()
	HealthzHandler(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("healthz status = %d, want 200", rec.Code)
	}

	// Readyz reflects SetReady state.
	rec = httptest.NewRecorder()
	ReadyzHandler(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("readyz status before ready = %d, want 503", rec.Code)
	}

	SetReady(true)
	rec = httptest.NewRecorder()
	ReadyzHandler(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("readyz status when ready = %d, want 200", rec.Code)
	}
}

func TestTrackedConn(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	tracked := &TrackedConn{Conn: c1}
	payload := []byte("hello-pqc")

	go func() {
		buf := make([]byte, len(payload))
		_, _ = io.ReadFull(c2, buf)
		_, _ = c2.Write(buf)
	}()

	if _, err := tracked.Write(payload); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tracked, got); err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	out := ProbeMetrics()
	if !strings.Contains(out, "qtun_bytes_read_total 9\n") || !strings.Contains(out, "qtun_bytes_written_total 9\n") {
		t.Fatalf("expected 9 bytes read and written, got:\n%s", out)
	}
}
