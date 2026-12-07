package version

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteBanner(t *testing.T) {
	origVer, origTime := Version, BuildTime
	t.Cleanup(func() {
		Version = origVer
		BuildTime = origTime
	})

	Version = "1.2.3"
	BuildTime = "2026-01-02_03:04:05"

	var buf bytes.Buffer
	WriteBanner(&buf, "qtunnel (Edge Server)")
	out := buf.String()

	for _, want := range []string{"PostQ-Tunnel", "qtunnel (Edge Server)", "1.2.3", "2026-01-02_03:04:05"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected banner to contain %q, got:\n%s", want, out)
		}
	}
}
