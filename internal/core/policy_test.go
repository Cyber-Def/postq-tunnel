package core

import (
	"bytes"
	"math"
	"slices"
	"testing"
)

func TestReadHandshake_RejectsUnknownFields(t *testing.T) {
	// Security invariant: unknown fields must fail closed instead of silently dropping policies.
	payload := `{"version":"v2","subdomain":"llm","token":"t","future_security_flag":true}`
	if _, err := ReadHandshake(bytes.NewBufferString(payload)); err == nil {
		t.Fatal("expected ReadHandshake to reject unknown JSON fields")
	}

	respPayload := `{"success":true,"unexpected":123}`
	if _, err := ReadHandshakeResp(bytes.NewBufferString(respPayload)); err == nil {
		t.Fatal("expected ReadHandshakeResp to reject unknown JSON fields")
	}
}

func TestValidateHostHeader(t *testing.T) {
	valid := []string{"", "localhost:8000", "localhost:11434", "127.0.0.1:8000", "vllm.internal", "[::1]:8000", "[::1]"}
	for _, h := range valid {
		got, err := ValidateHostHeader(h)
		if err != nil {
			t.Errorf("ValidateHostHeader(%q) unexpected error: %v", h, err)
		}
		if got != h {
			t.Errorf("ValidateHostHeader(%q) = %q, want %q", h, got, h)
		}
	}

	invalid := []string{
		"localhost:8000\r\nX-Injected: 1",
		"local host:8000",
		"localhost:99999",
		"localhost:0",
		"localhost:abc",
		"http://localhost:8000",
		"user@localhost:8000",
		":8000",
		"[not-ip]",
	}
	for _, h := range invalid {
		if _, err := ValidateHostHeader(h); err == nil {
			t.Errorf("ValidateHostHeader(%q) expected error, got nil", h)
		}
	}
}

func TestParseAllowPaths(t *testing.T) {
	got, err := ParseAllowPaths([]string{"/v1/", "/health", " /mcp ", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"/v1/", "/health", "/mcp"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	invalid := [][]string{
		{"v1/chat"},
		{"/v1/../admin"},
		{"/v1?foo=bar"},
		{"/v1#frag"},
		{"/v1\\admin"},
		{"/v1\n"},
	}
	for _, in := range invalid {
		if _, err := ParseAllowPaths(in); err == nil {
			t.Errorf("ParseAllowPaths(%v) expected error, got nil", in)
		}
	}
}

func TestParseAPIKeys(t *testing.T) {
	keys, err := ParseAPIKeys([]string{"sk-one", " sk-two ", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 2 || string(keys[0]) != "sk-one" || string(keys[1]) != "sk-two" {
		t.Fatalf("unexpected keys: %v", keys)
	}

	if _, err := ParseAPIKeys([]string{"bad key with spaces"}); err == nil {
		t.Fatal("expected error for API key containing spaces")
	}
	if _, err := ParseAPIKeys([]string{"bad\nkey"}); err == nil {
		t.Fatal("expected error for API key containing newline")
	}
}

func TestValidateRPS(t *testing.T) {
	for _, ok := range []float64{0, 0.5, 10, 1000} {
		if err := ValidateRPS(ok); err != nil {
			t.Errorf("ValidateRPS(%v) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []float64{-1, math.NaN(), math.Inf(1), MaxAllowedRPS + 1} {
		if err := ValidateRPS(bad); err == nil {
			t.Errorf("ValidateRPS(%v) expected error, got nil", bad)
		}
	}
}

func TestParseByteSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"", 0},
		{"0", 0},
		{"512", 512},
		{"512B", 512},
		{"2KB", 2048},
		{"2k", 2048},
		{"10MB", 10 * 1024 * 1024},
		{"10m", 10 * 1024 * 1024},
		{"1GB", 1024 * 1024 * 1024},
	}
	for _, tc := range cases {
		got, err := ParseByteSize(tc.in)
		if err != nil {
			t.Errorf("ParseByteSize(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"-5MB", "abc", "10TB"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) expected error, got nil", bad)
		}
	}
}

func TestValidateWAGProfileAndScopes(t *testing.T) {
	got, err := ValidateWAGProfile(" Anthropic_Prod-1 ")
	if err != nil || got != "anthropic_prod-1" {
		t.Fatalf("ValidateWAGProfile got (%q, %v), want (anthropic_prod-1, nil)", got, err)
	}
	for _, bad := range []string{"-bad", "bad name", "bad\nname", "https://issuer.example"} {
		if _, err := ValidateWAGProfile(bad); err == nil {
			t.Errorf("ValidateWAGProfile(%q) expected error", bad)
		}
	}

	scopes, err := ParseWAGScopes([]string{"mcp:read", " mcp:write ", "mcp:read", ""})
	if err != nil || !slices.Equal(scopes, []string{"mcp:read", "mcp:write"}) {
		t.Fatalf("ParseWAGScopes got (%v, %v)", scopes, err)
	}
	for _, bad := range [][]string{{"bad scope"}, {"bad\"scope"}, {"bad\\scope"}, {"bad\nscope"}} {
		if _, err := ParseWAGScopes(bad); err == nil {
			t.Errorf("ParseWAGScopes(%v) expected error", bad)
		}
	}
}
