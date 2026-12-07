package version

import (
	"fmt"
	"io"
	"os"
)

var (
	// Version is injected during build time via ldflags.
	Version = "dev"
	// BuildTime is injected during build time via ldflags.
	BuildTime = "unknown"
)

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
