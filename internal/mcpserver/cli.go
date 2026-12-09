package mcpserver

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/version"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/logger"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

// ParseMCPFlags parses CLI flags for `qtun mcp`.
func ParseMCPFlags(args []string) (ManagerConfig, error) {
	fs := flag.NewFlagSet("qtun mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		cfg          ManagerConfig
		allowPorts   string
		allowWAGRaw  string
		maxBodyRaw   string
		maxRPS       float64
		maxConc      int
		maxConcPerIP int
	)

	fs.StringVar(&cfg.ServerAddr, "server", envOrDefault("QTUN_SERVER", "tunnel.local:4443"), "PQC Edge Server address (env: QTUN_SERVER)")
	fs.StringVar(&cfg.Token, "token", os.Getenv("QTUN_TOKEN"), "Agent authentication token (env: QTUN_TOKEN)")
	fs.StringVar(&cfg.CACertFile, "ca-cert", os.Getenv("QTUN_CA_CERT"), "Path to custom CA/server PEM certificate (env: QTUN_CA_CERT)")
	fs.BoolVar(&cfg.Insecure, "insecure", envBool("QTUN_INSECURE"), "Skip TLS certificate verification (local dev only; env: QTUN_INSECURE)")
	fs.StringVar(&cfg.LoopbackAddr, "loopback-addr", envOrDefault("QTUN_MCP_LOOPBACK", "127.0.0.1"), "Loopback IP to dial locally (127.0.0.1 or ::1)")
	fs.StringVar(&allowPorts, "allow-ports", os.Getenv("QTUN_MCP_ALLOW_PORTS"), "Optional comma-separated allowed local ports/ranges, e.g. '3000-3999,5173,8000' (default: 1024-65535)")
	fs.StringVar(&allowWAGRaw, "wag-profiles", os.Getenv("QTUN_MCP_WAG_PROFILES"), "Optional comma-separated server WAG profiles that MCP agents may select for auth_mode='wag' (env: QTUN_MCP_WAG_PROFILES)")
	fs.StringVar(&cfg.AllowCIDRs, "allow-ip", os.Getenv("QTUN_ALLOW_IP"), "Optional CIDR whitelist automatically applied to every MCP tunnel (env: QTUN_ALLOW_IP)")
	fs.DurationVar(&cfg.DefaultTTL, "default-ttl", envDuration("QTUN_MCP_DEFAULT_TTL", DefaultMCPDefaultTTL), "Default tunnel auto-close lifetime (env: QTUN_MCP_DEFAULT_TTL)")
	fs.DurationVar(&cfg.MaxTTL, "max-ttl", envDuration("QTUN_MCP_MAX_TTL", DefaultMCPMaxTTL), "Hard maximum tunnel lifetime allowed for agents (env: QTUN_MCP_MAX_TTL)")
	fs.IntVar(&cfg.MaxTunnels, "max-tunnels", envInt("QTUN_MCP_MAX_TUNNELS", DefaultMCPMaxTunnels), "Maximum concurrent tunnels an agent may open (env: QTUN_MCP_MAX_TUNNELS)")
	fs.Float64Var(&maxRPS, "max-rps", envFloat("QTUN_MAX_RPS", DefaultMCPMaxRPS), "Per-IP RPS limit applied to agent-opened tunnels")
	fs.IntVar(&maxConc, "max-concurrency", envInt("QTUN_MAX_CONCURRENCY", DefaultMCPMaxConcurrency), "Max concurrent requests applied to agent-opened tunnels")
	fs.IntVar(&maxConcPerIP, "max-concurrency-per-ip", envInt("QTUN_MAX_CONCURRENCY_PER_IP", DefaultMCPMaxConcurrencyPerIP), "Max concurrent requests per IP applied to agent-opened tunnels")
	fs.StringVar(&maxBodyRaw, "max-body-size", envOrDefault("QTUN_MAX_BODY_SIZE", "50MB"), "Max HTTP request body size applied to agent-opened tunnels")
	fs.DurationVar(&cfg.MaxResponseTimeout, "max-response-timeout", envDuration("QTUN_RESPONSE_TIMEOUT", DefaultMCPMaxResponseTimeout), "Hard maximum response header timeout for agent-opened tunnels")

	if err := fs.Parse(args); err != nil {
		return ManagerConfig{}, err
	}

	ports, err := ParsePortRanges(allowPorts)
	if err != nil {
		return ManagerConfig{}, fmt.Errorf("invalid -allow-ports: %w", err)
	}
	var wagProfiles []string
	for _, entry := range strings.Split(allowWAGRaw, ",") {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			valid, err := core.ValidateWAGProfile(trimmed)
			if err != nil {
				return ManagerConfig{}, fmt.Errorf("invalid -wag-profiles entry %q: %w", trimmed, err)
			}
			wagProfiles = append(wagProfiles, valid)
		}
	}
	bodyBytes, err := core.ParseByteSize(maxBodyRaw)
	if err != nil {
		return ManagerConfig{}, fmt.Errorf("invalid -max-body-size: %w", err)
	}

	cfg.AllowPorts = ports
	cfg.AllowWAGProfiles = wagProfiles
	cfg.MaxRPS = maxRPS
	cfg.MaxConcurrency = maxConc
	cfg.MaxConcurrencyPerIP = maxConcPerIP
	cfg.MaxBodyBytes = bodyBytes
	return cfg, nil
}

// RunCLI runs the `qtun mcp` stdio MCP server until stdin closes or ctx is cancelled.
func RunCLI(ctx context.Context, args []string) error {
	// CRITICAL: in MCP stdio mode, stdout carries JSON-RPC frames; all logs MUST go to stderr.
	logger.InitLoggerTo(os.Stderr)

	cfg, err := ParseMCPFlags(args)
	if err != nil {
		return err
	}

	mgr, err := NewTunnelManager(ctx, cfg)
	if err != nil {
		return err
	}
	defer mgr.CloseAll()

	slog.Info("Starting qtun MCP server (stdio)",
		"version", version.Version,
		"server", cfg.ServerAddr,
		"max_ttl", cfg.MaxTTL.String(),
		"max_tunnels", cfg.MaxTunnels,
	)

	srv := NewMCPServer(mgr, version.Version)
	return srv.Run(ctx, &mcp.StdioTransport{})
}
