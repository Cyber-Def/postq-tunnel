package version

import (
	"bytes"
	"runtime/debug"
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

func TestApplyBuildInfo(t *testing.T) {
	origVer, origTime := Version, BuildTime
	t.Cleanup(func() {
		Version = origVer
		BuildTime = origTime
	})

	tests := []struct {
		name     string
		initVer  string
		initTime string
		info     *debug.BuildInfo
		wantVer  string
		wantTime string
	}{
		{
			name:     "ldflags take precedence",
			initVer:  "1.0.0",
			initTime: "2026-06-01T00:00:00Z",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.9.0"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abcdef1234567890"},
					{Key: "vcs.time", Value: "2026-05-01T00:00:00Z"},
				},
			},
			wantVer:  "1.0.0",
			wantTime: "2026-06-01T00:00:00Z",
		},
		{
			name:     "module version from go install or git tag",
			initVer:  "dev",
			initTime: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.2.0"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.time", Value: "2026-05-01T12:00:00Z"},
				},
			},
			wantVer:  "v0.2.0",
			wantTime: "2026-05-01T12:00:00Z",
		},
		{
			name:     "untagged clean commit falls back to short sha",
			initVer:  "dev",
			initTime: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "4d18231deadbeef"},
					{Key: "vcs.time", Value: "2026-12-07T20:00:00Z"},
					{Key: "vcs.modified", Value: "false"},
				},
			},
			wantVer:  "dev-4d18231",
			wantTime: "2026-12-07T20:00:00Z",
		},
		{
			name:     "untagged dirty worktree appends -dirty",
			initVer:  "dev",
			initTime: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "4d18231deadbeef"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			wantVer:  "dev-4d18231-dirty",
			wantTime: "unknown",
		},
		{
			name:     "no vcs info keeps defaults",
			initVer:  "dev",
			initTime: "unknown",
			info:     &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			wantVer:  "dev",
			wantTime: "unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Version = tc.initVer
			BuildTime = tc.initTime
			applyBuildInfo(tc.info)
			if Version != tc.wantVer {
				t.Errorf("Version = %q, want %q", Version, tc.wantVer)
			}
			if BuildTime != tc.wantTime {
				t.Errorf("BuildTime = %q, want %q", BuildTime, tc.wantTime)
			}
		})
	}
}
