package mcpserver

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// OpenTunnelInput defines the typed JSON Schema arguments for the open_tunnel MCP tool.
// Notice: there is intentionally NO host/IP parameter (always loopback) and NO option to disable auth.
type OpenTunnelInput struct {
	Port               int      `json:"port" jsonschema:"Local TCP port on localhost to expose (e.g. 5173 for Vite, 8000 for vLLM, 3000 for web app)"`
	AuthMode           string   `json:"auth_mode,omitempty" jsonschema:"Authentication scheme enforced at edge: 'basic' (browser preview), 'bearer' (API/MCP clients), or 'wag' (Workload Authorization Grant when operator configured -wag-profiles). Defaults to 'basic'."`
	WAGProfile         string   `json:"wag_profile,omitempty" jsonschema:"Operator-approved server WAG profile name (required when auth_mode='wag' and multiple profiles are enabled)."`
	WAGScopes          []string `json:"wag_scopes,omitempty" jsonschema:"Optional required OAuth/WAG scopes enforced at edge when auth_mode='wag'."`
	TTLMinutes         int      `json:"ttl_minutes,omitempty" jsonschema:"Auto-close lifetime in minutes (capped by operator's -max-ttl). Defaults to operator's -default-ttl."`
	HostHeaderRewrite  *bool    `json:"host_header_rewrite,omitempty" jsonschema:"Rewrite upstream Host header to localhost:<port> (recommended for Vite, MCP servers, Ollama). Defaults to true."`
	ResponseTimeoutSec int      `json:"response_timeout_sec,omitempty" jsonschema:"Upstream response header timeout in seconds for slow LLM/tool calls. Defaults to 120."`
	AllowPaths         []string `json:"allow_paths,omitempty" jsonschema:"Optional list of allowed URL path prefixes (e.g. ['/v1/', '/health'] or ['/mcp'])."`
}

// OpenTunnelOutput is returned as structured output from open_tunnel.
type OpenTunnelOutput struct {
	ID          string   `json:"id"`
	URL         string   `json:"url"`
	LocalTarget string   `json:"local_target"`
	AuthMode    string   `json:"auth_mode"`
	Username    string   `json:"username,omitempty"`
	Secret      string   `json:"secret,omitempty"`
	WAGProfile  string   `json:"wag_profile,omitempty"`
	WAGScopes   []string `json:"wag_scopes,omitempty"`
	ExpiresAt   string   `json:"expires_at"`
	TTLSeconds  int      `json:"ttl_seconds"`
	UsageHint   string   `json:"usage_hint"`
}

// ListTunnelsInput is the empty argument object for list_tunnels.
type ListTunnelsInput struct{}

// ListTunnelsOutput wraps active tunnels (never re-exposing secrets).
type ListTunnelsOutput struct {
	Count   int             `json:"count"`
	Tunnels []TunnelSummary `json:"tunnels"`
}

// CloseTunnelInput specifies the tunnel ID to terminate.
type CloseTunnelInput struct {
	ID string `json:"id" jsonschema:"Tunnel ID returned by open_tunnel or list_tunnels (e.g. 'mcp-a1b2c3d4e5f6')."`
}

// CloseTunnelOutput confirms tunnel termination.
type CloseTunnelOutput struct {
	ID     string `json:"id"`
	Closed bool   `json:"closed"`
}

// NewMCPServer constructs an MCP Server exposing open_tunnel, list_tunnels, and close_tunnel.
func NewMCPServer(mgr *TunnelManager, versionStr string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "qtun-mcp",
		Title:   "PostQ-Tunnel Agent MCP Server",
		Version: versionStr,
	}, &mcp.ServerOptions{
		Instructions: "Manages ephemeral, post-quantum encrypted (X25519MLKEM768) HTTPS tunnels to localhost ports. " +
			"Every tunnel always uses a random subdomain, generated authentication credentials (basic or bearer), and automatic TTL expiration. " +
			"Close tunnels with close_tunnel as soon as they are no longer needed.",
	})

	openWorld := true
	readOnly := true
	destructive := true

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "open_tunnel",
		Title:       "Open Ephemeral PQC Tunnel",
		Description: "Expose a local port on localhost via a post-quantum encrypted HTTPS tunnel with a random subdomain, mandatory generated credentials (Basic Auth or Bearer API key), and automatic TTL expiry.",
		Annotations: &mcp.ToolAnnotations{
			OpenWorldHint: &openWorld,
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in OpenTunnelInput) (*mcp.CallToolResult, OpenTunnelOutput, error) {
		rewrite := true
		if in.HostHeaderRewrite != nil {
			rewrite = *in.HostHeaderRewrite
		}

		req := OpenRequest{
			Port:              in.Port,
			AuthMode:          in.AuthMode,
			WAGProfile:        in.WAGProfile,
			WAGScopes:         in.WAGScopes,
			HostHeaderRewrite: rewrite,
			AllowPaths:        in.AllowPaths,
		}
		if in.TTLMinutes > 0 {
			req.TTL = time.Duration(in.TTLMinutes) * time.Minute
		} else if in.TTLMinutes < 0 {
			return nil, OpenTunnelOutput{}, fmt.Errorf("ttl_minutes must be positive")
		}
		if in.ResponseTimeoutSec > 0 {
			req.ResponseTimeout = time.Duration(in.ResponseTimeoutSec) * time.Second
		} else if in.ResponseTimeoutSec < 0 {
			return nil, OpenTunnelOutput{}, fmt.Errorf("response_timeout_sec must be positive")
		}

		res, err := mgr.Open(ctx, req)
		if err != nil {
			return nil, OpenTunnelOutput{}, err
		}

		var hint string
		switch res.AuthMode {
		case "basic":
			hint = fmt.Sprintf("Open %s in a browser with username %q and password %q (expires at %s).",
				res.URL, res.Username, res.Secret, res.ExpiresAt.Format(time.RFC3339))
		case "wag":
			hint = fmt.Sprintf("Protected by Workload Authorization Grant (WAG profile %q). Agents can discover OAuth/WAG metadata at %s/.well-known/oauth-protected-resource (expires at %s).",
				res.WAGProfile, res.URL, res.ExpiresAt.Format(time.RFC3339))
		default:
			hint = fmt.Sprintf("Send requests to %s with header 'Authorization: Bearer %s' (expires at %s).",
				res.URL, res.Secret, res.ExpiresAt.Format(time.RFC3339))
		}

		return nil, OpenTunnelOutput{
			ID:          res.ID,
			URL:         res.URL,
			LocalTarget: res.LocalTarget,
			AuthMode:    res.AuthMode,
			Username:    res.Username,
			Secret:      res.Secret,
			WAGProfile:  res.WAGProfile,
			WAGScopes:   res.WAGScopes,
			ExpiresAt:   res.ExpiresAt.Format(time.RFC3339),
			TTLSeconds:  res.TTLSeconds,
			UsageHint:   hint,
		}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_tunnels",
		Title:       "List Active Tunnels",
		Description: "List currently active ephemeral tunnels managed by this qtun MCP session (credentials are omitted).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint: readOnly,
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ ListTunnelsInput) (*mcp.CallToolResult, ListTunnelsOutput, error) {
		list := mgr.List()
		return nil, ListTunnelsOutput{
			Count:   len(list),
			Tunnels: list,
		}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "close_tunnel",
		Title:       "Close Ephemeral Tunnel",
		Description: "Immediately close an active tunnel by its ID and unregister its subdomain from the edge server.",
		Annotations: &mcp.ToolAnnotations{
			DestructiveHint: &destructive,
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in CloseTunnelInput) (*mcp.CallToolResult, CloseTunnelOutput, error) {
		if err := mgr.Close(in.ID); err != nil {
			return nil, CloseTunnelOutput{}, err
		}
		return nil, CloseTunnelOutput{
			ID:     in.ID,
			Closed: true,
		}, nil
	})

	return srv
}
