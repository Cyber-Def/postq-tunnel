package core

import (
	"errors"
	"fmt"
	"math"
	"net"
	"path"
	"strconv"
	"strings"
)

const (
	// MaxAllowPaths caps the number of path allowlist rules per tunnel.
	MaxAllowPaths = 32
	// MaxAPIKeys caps the number of API keys per tunnel.
	MaxAPIKeys = 16
	// MaxWAGScopes caps the number of required WAG scopes per tunnel.
	MaxWAGScopes = 32
	// MaxWAGProfileNameLen is the maximum length of a server-registered WAG profile name.
	MaxWAGProfileNameLen = 64
	// MaxHostHeaderLen is the maximum RFC 1035 hostname length (plus optional port).
	MaxHostHeaderLen = 259
	// MaxAllowedRPS is the upper sanity bound for per-IP RPS policies.
	MaxAllowedRPS = 100000
)

// ValidateHostHeader checks that a custom upstream Host header override is syntactically safe
// (no CR/LF, whitespace, control characters, or invalid host:port syntax).
func ValidateHostHeader(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("host header must not contain CR/LF")
	}
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", nil
	}
	if len(h) > MaxHostHeaderLen {
		return "", fmt.Errorf("host header exceeds maximum length (%d)", MaxHostHeaderLen)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' {
			return "", fmt.Errorf("host header contains invalid character %q", c)
		}
	}

	host := h
	if strings.Contains(h, ":") {
		// Could be host:port, [ipv6]:port, or bare IPv6 (which must be bracketed in Host headers).
		parsedHost, portStr, err := net.SplitHostPort(h)
		if err != nil {
			// Accept bracketed IPv6 without port, e.g. [::1].
			if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
				inner := h[1 : len(h)-1]
				if net.ParseIP(inner) == nil {
					return "", fmt.Errorf("invalid IPv6 host header %q", h)
				}
				return h, nil
			}
			return "", fmt.Errorf("invalid host:port %q: %w", h, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid port %q in host header", portStr)
		}
		host = parsedHost
	} else if strings.ContainsAny(h, "[]") {
		return "", fmt.Errorf("invalid bracketed host header %q", h)
	}

	if host == "" {
		return "", errors.New("host header has empty hostname")
	}
	return h, nil
}

// ParseAllowPaths validates and normalizes path prefix allowlist entries.
// Each entry must start with '/' and must not contain traversal segments or control characters.
func ParseAllowPaths(raw []string) ([]string, error) {
	var paths []string
	for _, entry := range raw {
		if strings.ContainsAny(entry, "\r\n") {
			return nil, fmt.Errorf("allow_path %q contains forbidden newline", entry)
		}
		p := strings.TrimSpace(entry)
		if p == "" {
			continue
		}
		if len(paths) >= MaxAllowPaths {
			return nil, fmt.Errorf("too many allow_paths entries (max %d)", MaxAllowPaths)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("allow_path %q must start with '/'", p)
		}
		if strings.ContainsAny(p, "?#\\ \t\r\n") {
			return nil, fmt.Errorf("allow_path %q contains forbidden characters", p)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < 0x20 || p[i] == 0x7f {
				return nil, fmt.Errorf("allow_path %q contains control characters", p)
			}
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return nil, fmt.Errorf("allow_path %q must not contain '..'", p)
			}
		}
		hasTrailingSlash := len(p) > 1 && strings.HasSuffix(p, "/")
		cleaned := path.Clean(p)
		if hasTrailingSlash && cleaned != "/" {
			cleaned += "/"
		}
		paths = append(paths, cleaned)
	}
	return paths, nil
}

// ParseAPIKeys validates and converts non-empty API keys into byte slices for constant-time comparison.
func ParseAPIKeys(raw []string) ([][]byte, error) {
	var keys [][]byte
	for _, entry := range raw {
		if strings.ContainsAny(entry, "\r\n") {
			return nil, errors.New("api key must not contain CR/LF")
		}
		k := strings.TrimSpace(entry)
		if k == "" {
			continue
		}
		if len(keys) >= MaxAPIKeys {
			return nil, fmt.Errorf("too many api_keys (max %d)", MaxAPIKeys)
		}
		for i := 0; i < len(k); i++ {
			if k[i] <= 0x20 || k[i] >= 0x7f {
				return nil, errors.New("api key must contain printable non-whitespace ASCII characters")
			}
		}
		keys = append(keys, []byte(k))
	}
	return keys, nil
}

// ValidateRPS checks that maxRPS is a finite non-negative number within server bounds.
func ValidateRPS(maxRPS float64) error {
	if math.IsNaN(maxRPS) || math.IsInf(maxRPS, 0) || maxRPS < 0 {
		return errors.New("max_rps must be a non-negative finite number")
	}
	if maxRPS > MaxAllowedRPS {
		return fmt.Errorf("max_rps exceeds maximum allowed value (%d)", MaxAllowedRPS)
	}
	return nil
}

// ParseByteSize parses a human-friendly byte size string such as "1048576", "10MB", "50m", "512KB".
// Returns 0 when raw is empty or "0".
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}
	upper := strings.ToUpper(s)
	mult := int64(1)
	numPart := upper
	switch {
	case strings.HasSuffix(upper, "GB"):
		mult = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(upper, "GB")
	case strings.HasSuffix(upper, "G"):
		mult = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(upper, "G")
	case strings.HasSuffix(upper, "MB"):
		mult = 1024 * 1024
		numPart = strings.TrimSuffix(upper, "MB")
	case strings.HasSuffix(upper, "M"):
		mult = 1024 * 1024
		numPart = strings.TrimSuffix(upper, "M")
	case strings.HasSuffix(upper, "KB"):
		mult = 1024
		numPart = strings.TrimSuffix(upper, "KB")
	case strings.HasSuffix(upper, "K"):
		mult = 1024
		numPart = strings.TrimSuffix(upper, "K")
	case strings.HasSuffix(upper, "B"):
		mult = 1
		numPart = strings.TrimSuffix(upper, "B")
	}

	val, err := strconv.ParseInt(strings.TrimSpace(numPart), 10, 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}
	if val > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size %q overflows int64", raw)
	}
	return val * mult, nil
}

// ValidateWAGProfile validates a server-side WAG profile name (lowercase alphanumeric, '-', '_', 1-64 chars).
func ValidateWAGProfile(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("wag_profile must not contain CR/LF")
	}
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" {
		return "", nil
	}
	if len(name) > MaxWAGProfileNameLen {
		return "", fmt.Errorf("wag_profile exceeds maximum length (%d)", MaxWAGProfileNameLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isSep := (c == '-' || c == '_') && i > 0
		if !isLower && !isDigit && !isSep {
			return "", fmt.Errorf("wag_profile %q contains invalid character %q (allowed: a-z, 0-9, '-', '_')", raw, c)
		}
	}
	return name, nil
}

// ParseWAGScopes validates and deduplicates RFC 6749 §3.3 OAuth scope tokens.
func ParseWAGScopes(raw []string) ([]string, error) {
	var scopes []string
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		if strings.ContainsAny(entry, "\r\n") {
			return nil, errors.New("wag_scope must not contain CR/LF")
		}
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if len(scopes) >= MaxWAGScopes {
			return nil, fmt.Errorf("too many wag_scopes (max %d)", MaxWAGScopes)
		}
		if len(s) > 128 {
			return nil, fmt.Errorf("wag_scope %q exceeds maximum length (128)", s)
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			// RFC 6749 §3.3 scope-token: %x21 / %x23-5B / %x5D-7E
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return nil, fmt.Errorf("wag_scope %q contains forbidden character %q", s, c)
			}
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes, nil
}
