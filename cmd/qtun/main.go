package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/insight"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/mcpserver"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/version"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/client"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/logger"
)

const (
	initialBackoff = 1 * time.Second
	maxBackoff     = 30 * time.Second
)

// jitteredBackoff applies +/-25% random jitter to prevent thundering-herd reconnect storms.
func jitteredBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	factor := 0.75 + rand.Float64()*0.5 // [0.75, 1.25)
	return time.Duration(float64(base) * factor)
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "mcp":
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := mcpserver.RunCLI(ctx, os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "qtun mcp error: %v\n", err)
				os.Exit(1)
			}
			return
		case "insight":
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := insight.RunCLI(ctx, "qtun", os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "qtun insight error: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	logger.InitLogger()
	cfg, err := client.ParseFlags()
	if err != nil {
		logger.Fatal("Invalid agent configuration", "error", err)
	}

	if cfg.ShowVersion {
		version.PrintBanner("qtun (Agent)")
		return
	}

	slog.Info("Starting qtun agent", "version", version.Version, "server", cfg.ServerAddr, "subdomain", cfg.Subdomain, "target", cfg.LocalTarget)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	backoff := initialBackoff
	cfg.OnConnected = func(_ string) {
		backoff = initialBackoff
	}

	for {
		if ctx.Err() != nil {
			slog.Info("Context cancelled, shutting down gracefully.")
			break
		}

		err := client.RunTunnel(ctx, cfg)
		if err == nil {
			slog.Info("Tunnel gracefully closed.")
			break
		}

		var rejectedErr *client.RejectedError
		if errors.As(err, &rejectedErr) {
			logger.Fatal("Tunnel registration rejected by server", "reason", rejectedErr.Reason)
		}

		slog.Error("Tunnel transport dropped/failed", "error", err)

		wait := jitteredBackoff(backoff)
		slog.Info("Reconnecting to Edge Server...", "backoff", wait.Round(time.Millisecond))

		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			slog.Info("Context cancelled during backoff, shutting down.")
			return
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}
