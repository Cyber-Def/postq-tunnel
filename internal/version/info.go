package version

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

var (
	// Version may be injected at build time via -ldflags (e.g. GoReleaser, Docker).
	// When left as "dev", init populates it from Go's embedded VCS/module build info.
	Version = "dev"
	// BuildTime may be injected at build time via -ldflags.
	// When left as "unknown", init falls back to the embedded vcs.time commit timestamp.
	BuildTime = "unknown"
)

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		applyBuildInfo(info)
	}
}

func applyBuildInfo(info *debug.BuildInfo) {
	if info == nil {
		return
	}

	var revision, commitTime string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			commitTime = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}

	if Version == "dev" {
		switch {
		case info.Main.Version != "" && info.Main.Version != "(devel)":
			Version = info.Main.Version
		case revision != "":
			short := revision
			if len(short) > 7 {
				short = short[:7]
			}
			if dirty {
				Version = "dev-" + short + "-dirty"
			} else {
				Version = "dev-" + short
			}
		}
	}

	if BuildTime == "unknown" && commitTime != "" {
		BuildTime = commitTime
	}
}

// WriteBanner writes the application banner with version and build time information to w.
func WriteBanner(w io.Writer, appName string) {
	_, _ = fmt.Fprintf(w, "=========================================\n")
	_, _ = fmt.Fprintf(w, "  PostQ-Tunnel\n")
	_, _ = fmt.Fprintf(w, "  %s\n", appName)
	_, _ = fmt.Fprintf(w, "  Version:    %s\n", Version)
	_, _ = fmt.Fprintf(w, "  Build Time: %s\n", BuildTime)
	_, _ = fmt.Fprintf(w, "=========================================\n")
}

// PrintBanner prints the application banner to stdout.
func PrintBanner(appName string) {
	WriteBanner(os.Stdout, appName)
}
