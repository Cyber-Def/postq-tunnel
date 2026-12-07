package tunnel

import (
	"crypto/tls"
	"log/slog"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
)

// slogWriter routes yamux internal logs through the structured slog JSON logger
// instead of leaking unstructured plain-text lines to stderr.
type slogWriter struct{}

func (slogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		slog.Warn("yamux", "message", msg)
	}
	return len(p), nil
}

func defaultYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 30 * time.Second
	cfg.MaxStreamWindowSize = 1 * 1024 * 1024 // 1MB per stream to prevent OOM
	cfg.StreamCloseTimeout = 5 * time.Minute  // Prevent hanging half-closed streams
	cfg.AcceptBacklog = 256
	cfg.LogOutput = slogWriter{}
	return cfg
}

// ServerSession wraps a PQC TLS connection in a yamux server multiplexer.
// This allows the server to accept/open multiple logical streams over a single connection.
func ServerSession(conn *tls.Conn) (*yamux.Session, error) {
	return yamux.Server(conn, defaultYamuxConfig())
}

// ClientSession wraps a PQC TLS connection in a yamux client multiplexer.
// This allows the client agent to open/accept streams (e.g. for auth and proxying web traffic).
func ClientSession(conn *tls.Conn) (*yamux.Session, error) {
	return yamux.Client(conn, defaultYamuxConfig())
}
