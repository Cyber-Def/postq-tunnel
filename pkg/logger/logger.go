package logger

import (
	"io"
	"log/slog"
	"os"
)

// InitLogger initializes the global slog instance with a JSON handler writing to stdout.
func InitLogger() {
	InitLoggerTo(os.Stdout)
}

// InitLoggerTo initializes the global slog instance with a JSON handler writing to w.
// Use os.Stderr in stdio protocol modes (such as `qtun mcp`) so logs never corrupt stdout.
func InitLoggerTo(w io.Writer) {
	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	logger := slog.New(handler)
	slog.SetDefault(logger)
}

// Fatal is a helper to log an error and exit the application, simulating log.Fatalf.
func Fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}
