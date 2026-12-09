package server

import (
	"errors"
	"fmt"
	"time"

	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/middleware"
)

// BuildPolicy validates all edge policy fields in a v3 HandshakeReq and returns a TunnelPolicy.
// Any invalid or conflicting policy fails closed with an explicit error.
func BuildPolicy(req core.HandshakeReq, maxResponseTimeout time.Duration) (core.TunnelPolicy, error) {
	return BuildPolicyWithWAG(req, maxResponseTimeout, nil)
}

// BuildPolicyWithWAG validates all edge policy fields in a HandshakeReq including optional
// server-registered Workload Authorization Grant (WAG) profiles.
func BuildPolicyWithWAG(req core.HandshakeReq, maxResponseTimeout time.Duration, wagMgr *WAGManager) (core.TunnelPolicy, error) {
	if maxResponseTimeout <= 0 {
		maxResponseTimeout = DefaultMaxResponseTimeout
	}

	hasBasic := req.BasicAuthUsr != "" || req.BasicAuthPwd != ""
	if hasBasic && (req.BasicAuthUsr == "" || req.BasicAuthPwd == "") {
		return core.TunnelPolicy{}, errors.New("basic auth requires both non-empty username and password")
	}

	apiKeys, err := core.ParseAPIKeys(req.APIKeys)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid api_keys: %w", err)
	}

	wagProfile, err := core.ValidateWAGProfile(req.WAGProfile)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid wag_profile: %w", err)
	}
	wagScopes, err := core.ParseWAGScopes(req.WAGScopes)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid wag_scopes: %w", err)
	}
	if len(wagScopes) > 0 && wagProfile == "" {
		return core.TunnelPolicy{}, errors.New("wag_scopes requires wag_profile")
	}

	authModes := 0
	if hasBasic {
		authModes++
	}
	if len(apiKeys) > 0 {
		authModes++
	}
	if wagProfile != "" {
		authModes++
	}
	if authModes > 1 {
		return core.TunnelPolicy{}, errors.New("basic auth, api_keys, and wag_profile are mutually exclusive on a tunnel")
	}

	if wagProfile != "" {
		if err := wagMgr.ValidateTunnelPolicy(wagProfile, wagScopes); err != nil {
			return core.TunnelPolicy{}, err
		}
	}

	allowCIDRs, err := middleware.ParseCIDRs(req.AllowCIDRs)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid allow_cidrs: %w", err)
	}

	allowPaths, err := core.ParseAllowPaths(req.AllowPaths)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid allow_paths: %w", err)
	}

	hostHeader, err := core.ValidateHostHeader(req.HostHeader)
	if err != nil {
		return core.TunnelPolicy{}, fmt.Errorf("invalid host_header: %w", err)
	}

	if req.ResponseTimeoutSec < 0 {
		return core.TunnelPolicy{}, errors.New("response_timeout_sec must be non-negative")
	}
	respTimeout := DefaultResponseTimeout
	if req.ResponseTimeoutSec > 0 {
		respTimeout = time.Duration(req.ResponseTimeoutSec) * time.Second
		if respTimeout > maxResponseTimeout {
			return core.TunnelPolicy{}, fmt.Errorf("response_timeout_sec (%ds) exceeds server maximum (%ds)",
				req.ResponseTimeoutSec, int(maxResponseTimeout.Seconds()))
		}
	}

	if err := core.ValidateRPS(req.MaxRPS); err != nil {
		return core.TunnelPolicy{}, err
	}

	if req.MaxConcurrency < 0 || req.MaxConcurrency > MaxStreamsPerTunnel {
		return core.TunnelPolicy{}, fmt.Errorf("max_concurrency must be between 0 and %d", MaxStreamsPerTunnel)
	}
	if req.MaxConcurrencyPerIP < 0 || req.MaxConcurrencyPerIP > MaxStreamsPerTunnel {
		return core.TunnelPolicy{}, fmt.Errorf("max_concurrency_per_ip must be between 0 and %d", MaxStreamsPerTunnel)
	}
	if req.MaxBodyBytes < 0 {
		return core.TunnelPolicy{}, errors.New("max_body_bytes must be non-negative")
	}

	return core.TunnelPolicy{
		AllowCIDRs:          allowCIDRs,
		BasicAuthUsr:        req.BasicAuthUsr,
		BasicAuthPwd:        req.BasicAuthPwd,
		APIKeys:             apiKeys,
		WAGProfile:          wagProfile,
		WAGScopes:           wagScopes,
		AllowPaths:          allowPaths,
		HostHeader:          hostHeader,
		ResponseTimeout:     respTimeout,
		MaxRPS:              req.MaxRPS,
		MaxConcurrency:      req.MaxConcurrency,
		MaxConcurrencyPerIP: req.MaxConcurrencyPerIP,
		MaxBodyBytes:        req.MaxBodyBytes,
	}, nil
}

// AuthModeLabel returns a sanitized label describing the tunnel's authentication mode for logs.
func AuthModeLabel(p core.TunnelPolicy) string {
	switch {
	case p.WAGProfile != "":
		return "wag"
	case len(p.APIKeys) > 0:
		return "api_key"
	case p.BasicAuthUsr != "" || p.BasicAuthPwd != "":
		return "basic"
	default:
		return "none"
	}
}
