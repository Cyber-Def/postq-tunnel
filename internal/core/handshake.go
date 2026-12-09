package core

import (
	"encoding/json"
	"io"
)

// ProtocolVersion is embedded in all handshakes to ensure client-server compatibility.
// v3 adds Workload Authorization Grant (WAG) edge authentication policies
// (wag_profile, wag_scopes) with strict unknown-field rejection.
const ProtocolVersion = "v3"

// MaxHandshakeSize caps JSON handshake requests and responses at 8KB to prevent memory exhaustion.
const MaxHandshakeSize = 8192

// HandshakeReq is sent by the qtun agent to the server over the designated auth stream.
type HandshakeReq struct {
	Version   string `json:"version"`
	Subdomain string `json:"subdomain"`
	Token     string `json:"token"`

	// Edge access-control constraints enforced before traffic reaches the agent.
	AllowCIDRs   []string `json:"allow_cidrs,omitempty"`
	BasicAuthUsr string   `json:"basic_auth_usr,omitempty"`
	BasicAuthPwd string   `json:"basic_auth_pwd,omitempty"`
	APIKeys      []string `json:"api_keys,omitempty"`
	WAGProfile   string   `json:"wag_profile,omitempty"`
	WAGScopes    []string `json:"wag_scopes,omitempty"`
	AllowPaths   []string `json:"allow_paths,omitempty"`

	// Edge proxy behavior & resource limits for AI/LLM, MCP, and webhook workloads.
	HostHeader          string  `json:"host_header,omitempty"`
	ResponseTimeoutSec  int     `json:"response_timeout_sec,omitempty"`
	MaxRPS              float64 `json:"max_rps,omitempty"`
	MaxConcurrency      int     `json:"max_concurrency,omitempty"`
	MaxConcurrencyPerIP int     `json:"max_concurrency_per_ip,omitempty"`
	MaxBodyBytes        int64   `json:"max_body_bytes,omitempty"`
}

// HandshakeResp is the server's reply.
type HandshakeResp struct {
	Success     bool   `json:"success"`
	Error       string `json:"error,omitempty"`
	AssignedURL string `json:"assigned_url,omitempty"`
}

func WriteHandshake(w io.Writer, req HandshakeReq) error {
	return json.NewEncoder(w).Encode(req)
}

func ReadHandshake(r io.Reader) (HandshakeReq, error) {
	var req HandshakeReq
	limitedReader := io.LimitReader(r, MaxHandshakeSize)
	dec := json.NewDecoder(limitedReader)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	return req, err
}

func WriteHandshakeResp(w io.Writer, resp HandshakeResp) error {
	return json.NewEncoder(w).Encode(resp)
}

func ReadHandshakeResp(r io.Reader) (HandshakeResp, error) {
	var resp HandshakeResp
	limitedReader := io.LimitReader(r, MaxHandshakeSize)
	dec := json.NewDecoder(limitedReader)
	dec.DisallowUnknownFields()
	err := dec.Decode(&resp)
	return resp, err
}
