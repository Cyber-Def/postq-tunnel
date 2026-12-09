package insight

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// maxLogLineBytes caps individual log line size when scanning untrusted log streams.
	maxLogLineBytes = 1024 * 1024
	// maxLogLines caps scanned lines to bound memory/CPU in a single insight invocation.
	maxLogLines = 500000
	// topOffendersLimit caps how many IPs appear in the aggregated summary.
	topOffendersLimit = 15
	// topAgentsLimit caps how many WAG agent principals appear in the aggregated summary.
	topAgentsLimit = 20
	// maxTunnelsInSummary caps per-subdomain breakdown entries.
	maxTunnelsInSummary = 50
)

var (
	validSubdomainRe = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]$|^[a-z0-9]$`)
	validPrincipalRe = regexp.MustCompile(`^[A-Za-z0-9._:@/%+\-]{1,128}$`)
	knownMetricRe    = regexp.MustCompile(`^(qtun_[a-z0-9_]+)\s+([0-9]+)$`)
)

// ParseOptions configures deterministic log aggregation.
type ParseOptions struct {
	Since time.Duration // If > 0, ignore events older than Now - Since.
	Now   func() time.Time
}

// IPStats holds sanitized security-event counts for a single validated IP address.
type IPStats struct {
	IP              string `json:"ip"`
	AuthFailed      int    `json:"auth_failed,omitempty"`
	AuthLockedOut   int    `json:"auth_locked_out,omitempty"`
	IPBlocked       int    `json:"ip_blocked,omitempty"`
	PathBlocked     int    `json:"path_blocked,omitempty"`
	RateLimited     int    `json:"rate_limited,omitempty"`
	BodyTooLarge    int    `json:"body_too_large,omitempty"`
	AgentAuthFailed int    `json:"agent_auth_failed,omitempty"`
	PQCRejected     int    `json:"pqc_rejected,omitempty"`
	TotalEvents     int    `json:"total_events"`
}

// TunnelStats holds sanitized operational metrics for a single validated subdomain.
type TunnelStats struct {
	Subdomain        string `json:"subdomain"`
	Mounts           int    `json:"mounts,omitempty"`
	Unmounts         int    `json:"unmounts,omitempty"`
	AvgDurationSec   int    `json:"avg_duration_sec,omitempty"`
	AuthFailed       int    `json:"auth_failed,omitempty"`
	AuthLockedOut    int    `json:"auth_locked_out,omitempty"`
	IPBlocked        int    `json:"ip_blocked,omitempty"`
	PathBlocked      int    `json:"path_blocked,omitempty"`
	RateLimited      int    `json:"rate_limited,omitempty"`
	BodyTooLarge     int    `json:"body_too_large,omitempty"`
	UpstreamTimeouts int    `json:"upstream_timeouts,omitempty"`
	UpstreamErrors   int    `json:"upstream_errors,omitempty"`
	WAGTokensIssued  int    `json:"wag_tokens_issued,omitempty"`
	WAGVerified      int    `json:"wag_verified,omitempty"`

	totalDurationSec int
	durationSamples  int
}

// AgentStats holds sanitized WAG workload activity counts keyed on compound wag_principal
// (never untrusted nickname free text).
type AgentStats struct {
	Principal    string `json:"principal"`
	TokensIssued int    `json:"tokens_issued,omitempty"`
	Verified     int    `json:"verified,omitempty"`
	TotalEvents  int    `json:"total_events"`
}

// Anomaly represents a deterministic rule-based finding.
type Anomaly struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // "high", "medium", "low"
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail"`
}

// Summary contains strictly sanitized, prompt-injection-safe telemetry aggregates.
// Every string field is either a validated IP, validated DNS subdomain label,
// fixed enum, RFC3339 timestamp, or deterministic rule description.
type Summary struct {
	TimeStart       string            `json:"time_start,omitempty"`
	TimeEnd         string            `json:"time_end,omitempty"`
	TotalLines      int               `json:"total_lines"`
	ParsedEvents    int               `json:"parsed_events"`
	SkippedLines    int               `json:"skipped_lines"`
	Truncated       bool              `json:"truncated,omitempty"`
	EventCounts     map[string]int    `json:"event_counts"`
	TopOffendingIPs []IPStats         `json:"top_offending_ips,omitempty"`
	TopAgents       []AgentStats      `json:"top_agents,omitempty"`
	Tunnels         []TunnelStats     `json:"tunnels,omitempty"`
	Metrics         map[string]uint64 `json:"metrics,omitempty"`
	Anomalies       []Anomaly         `json:"anomalies,omitempty"`
}

// rawLogRecord captures ONLY known structured fields from slog JSON output.
// Attacker-controlled free text (User-Agent, raw query strings, error details, paths)
// is intentionally never forwarded into the LLM prompt.
type rawLogRecord struct {
	Time         string `json:"time"`
	Level        string `json:"level"`
	Msg          string `json:"msg"`
	Event        string `json:"event"`
	Subdomain    string `json:"subdomain"`
	IP           string `json:"ip"`
	Remote       string `json:"remote"`
	RemoteIP     string `json:"remote_ip"`
	DurationSec  int    `json:"duration_sec"`
	WAGPrincipal string `json:"wag_principal"`
}

func sanitizeIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = h
	}
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return "invalid-ip"
	}
	return ip.String()
}

func sanitizeSubdomain(raw string) string {
	sub := strings.ToLower(strings.TrimSpace(raw))
	if sub == "" {
		return ""
	}
	if !validSubdomainRe.MatchString(sub) {
		return "invalid-subdomain"
	}
	return sub
}

func sanitizePrincipal(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if !validPrincipalRe.MatchString(p) {
		return "invalid-principal"
	}
	return p
}

// inferEvent normalizes both explicit v2/v3 `event` tags and legacy v1 slog `msg` strings.
func inferEvent(rec rawLogRecord) string {
	switch rec.Event {
	case "tunnel_mounted", "tunnel_unmounted", "agent_auth_failed", "pqc_rejected",
		"auth_failed", "auth_locked_out", "ip_blocked", "path_blocked",
		"rate_limited", "body_too_large", "upstream_timeout", "upstream_error",
		"wag_token_issued", "wag_verified":
		return rec.Event
	}

	switch rec.Msg {
	case "Subdomain Mounted":
		return "tunnel_mounted"
	case "Subdomain Unmounted":
		return "tunnel_unmounted"
	case "Agent authentication failed":
		return "agent_auth_failed"
	case "Rejected non-PQC agent connection":
		return "pqc_rejected"
	case "Basic Auth: IP blocked due to too many failures", "API Key Auth: IP blocked due to too many failures":
		return "auth_locked_out"
	case "Basic Auth failed", "API Key Auth failed":
		return "auth_failed"
	case "IP blocked by whitelist":
		return "ip_blocked"
	case "Path blocked by allowlist":
		return "path_blocked"
	case "Request rate-limited", "Request rejected by concurrency limit":
		return "rate_limited"
	case "Upstream response header timeout":
		return "upstream_timeout"
	case "Reverse proxy error", "Proxy dial error":
		return "upstream_error"
	default:
		return ""
	}
}

// ParseLogs reads newline-delimited slog JSON logs from r and returns a sanitized Summary.
// Prefixes before the first '{' (such as docker compose service prefixes) are automatically skipped.
func ParseLogs(r io.Reader, opts ParseOptions) (*Summary, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var cutoff time.Time
	if opts.Since > 0 {
		cutoff = nowFn().Add(-opts.Since)
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLogLineBytes)

	summary := &Summary{
		EventCounts: make(map[string]int),
	}
	ipMap := make(map[string]*IPStats)
	tunnelMap := make(map[string]*TunnelStats)
	agentMap := make(map[string]*AgentStats)

	var firstTime, lastTime time.Time

	getIP := func(ip string) *IPStats {
		st, ok := ipMap[ip]
		if !ok {
			st = &IPStats{IP: ip}
			ipMap[ip] = st
		}
		return st
	}
	getTunnel := func(sub string) *TunnelStats {
		st, ok := tunnelMap[sub]
		if !ok {
			st = &TunnelStats{Subdomain: sub}
			tunnelMap[sub] = st
		}
		return st
	}
	getAgent := func(principal string) *AgentStats {
		st, ok := agentMap[principal]
		if !ok {
			st = &AgentStats{Principal: principal}
			agentMap[principal] = st
		}
		return st
	}

	for scanner.Scan() {
		if summary.TotalLines >= maxLogLines {
			summary.Truncated = true
			break
		}
		summary.TotalLines++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, '{')
		if idx < 0 {
			summary.SkippedLines++
			continue
		}

		var rec rawLogRecord
		if err := json.Unmarshal([]byte(line[idx:]), &rec); err != nil {
			summary.SkippedLines++
			continue
		}

		var ts time.Time
		if rec.Time != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, rec.Time); err == nil {
				ts = parsed
				if !cutoff.IsZero() && ts.Before(cutoff) {
					continue
				}
				if firstTime.IsZero() || ts.Before(firstTime) {
					firstTime = ts
				}
				if lastTime.IsZero() || ts.After(lastTime) {
					lastTime = ts
				}
			}
		}

		event := inferEvent(rec)
		if event == "" {
			continue
		}
		summary.ParsedEvents++
		summary.EventCounts[event]++

		ipRaw := rec.IP
		if ipRaw == "" {
			ipRaw = rec.RemoteIP
		}
		if ipRaw == "" {
			ipRaw = rec.Remote
		}
		ip := sanitizeIP(ipRaw)
		sub := sanitizeSubdomain(rec.Subdomain)
		principal := sanitizePrincipal(rec.WAGPrincipal)

		if ip != "" && event != "tunnel_mounted" && event != "tunnel_unmounted" &&
			event != "upstream_error" && event != "upstream_timeout" &&
			event != "wag_token_issued" && event != "wag_verified" {
			st := getIP(ip)
			st.TotalEvents++
			switch event {
			case "auth_failed":
				st.AuthFailed++
			case "auth_locked_out":
				st.AuthLockedOut++
			case "ip_blocked":
				st.IPBlocked++
			case "path_blocked":
				st.PathBlocked++
			case "rate_limited":
				st.RateLimited++
			case "body_too_large":
				st.BodyTooLarge++
			case "agent_auth_failed":
				st.AgentAuthFailed++
			case "pqc_rejected":
				st.PQCRejected++
			}
		}

		if sub != "" {
			ts := getTunnel(sub)
			switch event {
			case "tunnel_mounted":
				ts.Mounts++
			case "tunnel_unmounted":
				ts.Unmounts++
				if rec.DurationSec >= 0 {
					ts.totalDurationSec += rec.DurationSec
					ts.durationSamples++
				}
			case "auth_failed":
				ts.AuthFailed++
			case "auth_locked_out":
				ts.AuthLockedOut++
			case "ip_blocked":
				ts.IPBlocked++
			case "path_blocked":
				ts.PathBlocked++
			case "rate_limited":
				ts.RateLimited++
			case "body_too_large":
				ts.BodyTooLarge++
			case "upstream_timeout":
				ts.UpstreamTimeouts++
			case "upstream_error":
				ts.UpstreamErrors++
			case "wag_token_issued":
				ts.WAGTokensIssued++
			case "wag_verified":
				ts.WAGVerified++
			}
		}

		if principal != "" && (event == "wag_token_issued" || event == "wag_verified") {
			ag := getAgent(principal)
			ag.TotalEvents++
			switch event {
			case "wag_token_issued":
				ag.TokensIssued++
			case "wag_verified":
				ag.Verified++
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan logs: %w", err)
	}

	if !firstTime.IsZero() {
		summary.TimeStart = firstTime.UTC().Format(time.RFC3339)
		summary.TimeEnd = lastTime.UTC().Format(time.RFC3339)
	}

	// Sort offending IPs descending by TotalEvents, then IP for deterministic output.
	ips := make([]IPStats, 0, len(ipMap))
	for _, st := range ipMap {
		ips = append(ips, *st)
	}
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].TotalEvents != ips[j].TotalEvents {
			return ips[i].TotalEvents > ips[j].TotalEvents
		}
		return ips[i].IP < ips[j].IP
	})
	if len(ips) > topOffendersLimit {
		ips = ips[:topOffendersLimit]
	}
	summary.TopOffendingIPs = ips

	// Sort WAG agents descending by TotalEvents, then principal for deterministic output.
	agents := make([]AgentStats, 0, len(agentMap))
	for _, st := range agentMap {
		agents = append(agents, *st)
	}
	sort.Slice(agents, func(i, j int) bool {
		if agents[i].TotalEvents != agents[j].TotalEvents {
			return agents[i].TotalEvents > agents[j].TotalEvents
		}
		return agents[i].Principal < agents[j].Principal
	})
	if len(agents) > topAgentsLimit {
		agents = agents[:topAgentsLimit]
	}
	summary.TopAgents = agents

	// Finalize per-tunnel statistics sorted by subdomain.
	tunnels := make([]TunnelStats, 0, len(tunnelMap))
	for _, st := range tunnelMap {
		if st.durationSamples > 0 {
			st.AvgDurationSec = st.totalDurationSec / st.durationSamples
		}
		tunnels = append(tunnels, *st)
	}
	sort.Slice(tunnels, func(i, j int) bool {
		return tunnels[i].Subdomain < tunnels[j].Subdomain
	})
	if len(tunnels) > maxTunnelsInSummary {
		tunnels = tunnels[:maxTunnelsInSummary]
	}
	summary.Tunnels = tunnels

	summary.Anomalies = DetectAnomalies(summary)
	return summary, nil
}

// ParsePrometheusMetrics parses strictly whitelisted `qtun_*` counters/gauges from Prometheus text output.
func ParsePrometheusMetrics(r io.Reader) map[string]uint64 {
	out := make(map[string]uint64)
	scanner := bufio.NewScanner(io.LimitReader(r, 256*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := knownMetricRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		if v, err := strconv.ParseUint(m[2], 10, 64); err == nil {
			out[m[1]] = v
		}
	}
	return out
}

// FetchMetrics fetches and parses Prometheus metrics from a local or reachable metrics endpoint.
func FetchMetrics(ctx context.Context, metricsURL string) (map[string]uint64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build metrics request: %w", err)
	}
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch metrics %q: %w", metricsURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics endpoint returned HTTP %d", resp.StatusCode)
	}
	return ParsePrometheusMetrics(resp.Body), nil
}

// DetectAnomalies runs deterministic, rule-based checks over aggregated telemetry.
func DetectAnomalies(s *Summary) []Anomaly {
	var anomalies []Anomaly

	if n := s.EventCounts["pqc_rejected"]; n > 0 {
		anomalies = append(anomalies, Anomaly{
			Code:     "PQC_DOWNGRADE_ATTEMPT",
			Severity: "high",
			Detail:   fmt.Sprintf("%d non-PQC / downgrade connection attempt(s) rejected on :4443", n),
		})
	}
	if n := s.EventCounts["agent_auth_failed"]; n >= 3 {
		anomalies = append(anomalies, Anomaly{
			Code:     "AGENT_TOKEN_PROBING",
			Severity: "high",
			Detail:   fmt.Sprintf("%d failed agent handshake authentication attempt(s)", n),
		})
	}
	for _, ip := range s.TopOffendingIPs {
		if ip.AuthLockedOut > 0 || ip.AuthFailed >= 10 {
			anomalies = append(anomalies, Anomaly{
				Code:     "BRUTEFORCE_ACTIVITY",
				Severity: "high",
				Target:   ip.IP,
				Detail:   fmt.Sprintf("IP %s generated %d auth failures and %d lockouts", ip.IP, ip.AuthFailed, ip.AuthLockedOut),
			})
		}
	}
	for _, t := range s.Tunnels {
		if t.Mounts >= 5 && t.Unmounts >= 5 && t.AvgDurationSec < 60 {
			anomalies = append(anomalies, Anomaly{
				Code:     "TUNNEL_FLAPPING",
				Severity: "medium",
				Target:   t.Subdomain,
				Detail:   fmt.Sprintf("tunnel %q mounted %d times / unmounted %d times (avg lifetime %ds)", t.Subdomain, t.Mounts, t.Unmounts, t.AvgDurationSec),
			})
		}
		if t.UpstreamTimeouts >= 3 {
			anomalies = append(anomalies, Anomaly{
				Code:     "UPSTREAM_TIMEOUT_SPIKE",
				Severity: "medium",
				Target:   t.Subdomain,
				Detail:   fmt.Sprintf("tunnel %q hit %d upstream 504 timeouts (consider raising -response-timeout for slow LLM/tool calls)", t.Subdomain, t.UpstreamTimeouts),
			})
		}
		if t.RateLimited >= 5 {
			anomalies = append(anomalies, Anomaly{
				Code:     "RATE_LIMIT_SATURATION",
				Severity: "low",
				Target:   t.Subdomain,
				Detail:   fmt.Sprintf("tunnel %q rejected %d requests via RPS/concurrency limits", t.Subdomain, t.RateLimited),
			})
		}
	}

	return anomalies
}

// RenderDeterministicMarkdown formats Summary as a clean Markdown operations report without calling an LLM.
func RenderDeterministicMarkdown(s *Summary) string {
	var b strings.Builder
	b.WriteString("# PostQ-Tunnel Operational Insight (Deterministic Summary)\n\n")
	if s.TimeStart != "" {
		fmt.Fprintf(&b, "- **Window:** `%s` → `%s`\n", s.TimeStart, s.TimeEnd)
	}
	fmt.Fprintf(&b, "- **Scanned lines:** %d (parsed security/ops events: %d, skipped: %d)\n",
		s.TotalLines, s.ParsedEvents, s.SkippedLines)
	if s.Truncated {
		fmt.Fprintf(&b, "- **Note:** Input truncated at %d lines.\n", maxLogLines)
	}
	b.WriteString("\n## Anomalies\n\n")
	if len(s.Anomalies) == 0 {
		b.WriteString("No rule-based anomalies detected in the analyzed window.\n")
	} else {
		for _, a := range s.Anomalies {
			fmt.Fprintf(&b, "- **[%s] `%s`**: %s\n", strings.ToUpper(a.Severity), a.Code, a.Detail)
		}
	}

	if len(s.TopOffendingIPs) > 0 {
		b.WriteString("\n## Top Source IPs\n\n")
		b.WriteString("| IP | Total | Auth Fail | Lockouts | IP Blocked | Path Blocked | Rate Limited | Agent Auth | PQC Rej |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, ip := range s.TopOffendingIPs {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				ip.IP, ip.TotalEvents, ip.AuthFailed, ip.AuthLockedOut, ip.IPBlocked,
				ip.PathBlocked, ip.RateLimited, ip.AgentAuthFailed, ip.PQCRejected)
		}
	}

	if len(s.TopAgents) > 0 {
		b.WriteString("\n## Verified WAG Agents\n\n")
		b.WriteString("| Agent Principal | Tokens Issued | Direct Verifications | Total |\n")
		b.WriteString("|---|---:|---:|---:|\n")
		for _, a := range s.TopAgents {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %d |\n", a.Principal, a.TokensIssued, a.Verified, a.TotalEvents)
		}
	}

	if len(s.Tunnels) > 0 {
		b.WriteString("\n## Tunnels\n\n")
		b.WriteString("| Subdomain | Mounts | Unmounts | Avg Lifetime (s) | Auth Fail | Rate Limited | 504 Timeouts | 502 Errors |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, t := range s.Tunnels {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %d |\n",
				t.Subdomain, t.Mounts, t.Unmounts, t.AvgDurationSec,
				t.AuthFailed, t.RateLimited, t.UpstreamTimeouts, t.UpstreamErrors)
		}
	}

	if len(s.Metrics) > 0 {
		b.WriteString("\n## Edge Metrics Snapshot\n\n")
		keys := make([]string, 0, len(s.Metrics))
		for k := range s.Metrics {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: %d\n", k, s.Metrics[k])
		}
	}
	return b.String()
}
