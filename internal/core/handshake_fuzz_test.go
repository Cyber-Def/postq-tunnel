package core

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzReadHandshake feeds arbitrary bytes into ReadHandshake to detect panics,
// unexpected crashes, or resource issues in the JSON decoder + io.LimitReader pipeline.
// Run with: go test -fuzz=FuzzReadHandshake ./internal/core/
func FuzzReadHandshake(f *testing.F) {
	f.Add([]byte(`{"version":"v3","subdomain":"myapp","token":"secret"}`))
	f.Add([]byte(`{"version":"v3","subdomain":"mytools","token":"t","wag_profile":"anthropic","wag_scopes":["mcp:read"],"allow_paths":["/mcp"]}`))
	f.Add([]byte(`{"version":"v3","subdomain":"vllm","token":"t","api_keys":["k1"],"host_header":"localhost:8000","response_timeout_sec":120,"max_rps":5,"max_concurrency":8,"max_concurrency_per_ip":2,"allow_paths":["/v1/"],"max_body_bytes":10485760}`))
	f.Add([]byte(`{"version":"v3","subdomain":"x","token":"","unknown_field":true}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))
	f.Add([]byte(`{"version":"v2","subdomain":"` + strings.Repeat("a", MaxHandshakeSize) + `"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := ReadHandshake(bytes.NewReader(data))
		if err != nil {
			return
		}
		_ = req.Version
		_ = req.Subdomain
		_ = req.Token
	})
}

// FuzzWriteReadRoundtrip verifies that serialization is symmetrically reversible
// for all payloads within MaxHandshakeSize and safely rejected when oversized.
func FuzzWriteReadRoundtrip(f *testing.F) {
	f.Add("v2", "myapp", "tok", "192.168.1.0/24", "user", "pass")
	f.Add("v2", "a", "", "", "", "")
	f.Add("", "", "", "", "", "")

	f.Fuzz(func(t *testing.T, version, sub, tok, cidr, usr, pwd string) {
		var cidrs []string
		if cidr != "" {
			cidrs = []string{cidr}
		}

		req := HandshakeReq{
			Version:      version,
			Subdomain:    sub,
			Token:        tok,
			AllowCIDRs:   cidrs,
			BasicAuthUsr: usr,
			BasicAuthPwd: pwd,
		}

		var buf bytes.Buffer
		if err := WriteHandshake(&buf, req); err != nil {
			t.Fatalf("WriteHandshake failed: %v", err)
		}

		encoded := append([]byte(nil), buf.Bytes()...)
		got, err := ReadHandshake(&buf)
		if len(encoded) > MaxHandshakeSize {
			// Payloads exceeding the 4KB cap must be truncated and fail decoding cleanly.
			if err == nil {
				t.Fatalf("expected ReadHandshake error for oversized payload (%d bytes)", len(encoded))
			}
			return
		}
		if err != nil {
			t.Fatalf("ReadHandshake failed for %d-byte payload: %v", len(encoded), err)
		}

		// Re-encoding and re-decoding the struct must be strictly idempotent
		// (even when invalid UTF-8 bytes were replaced with U+FFFD on the first pass).
		var reencoded bytes.Buffer
		if err := WriteHandshake(&reencoded, got); err != nil {
			t.Fatalf("re-encode failed: %v", err)
		}
		if reencoded.Len() <= MaxHandshakeSize {
			got2, err := ReadHandshake(&reencoded)
			if err != nil {
				t.Fatalf("second ReadHandshake failed: %v", err)
			}
			if got2.Version != got.Version ||
				got2.Subdomain != got.Subdomain ||
				got2.Token != got.Token ||
				!slices.Equal(got2.AllowCIDRs, got.AllowCIDRs) ||
				got2.BasicAuthUsr != got.BasicAuthUsr ||
				got2.BasicAuthPwd != got.BasicAuthPwd {
				t.Fatalf("idempotence mismatch: first=%+v second=%+v", got, got2)
			}
		}

		// For valid UTF-8 inputs, every field must round-trip losslessly.
		if utf8.ValidString(version) && got.Version != version {
			t.Errorf("version mismatch: got %q want %q", got.Version, version)
		}
		if utf8.ValidString(sub) && got.Subdomain != sub {
			t.Errorf("subdomain mismatch: got %q want %q", got.Subdomain, sub)
		}
		if utf8.ValidString(tok) && got.Token != tok {
			t.Errorf("token mismatch: got %q want %q", got.Token, tok)
		}
		if utf8.ValidString(cidr) && !slices.Equal(got.AllowCIDRs, cidrs) {
			t.Errorf("allow_cidrs mismatch: got %v want %v", got.AllowCIDRs, cidrs)
		}
		if utf8.ValidString(usr) && got.BasicAuthUsr != usr {
			t.Errorf("basic_auth_usr mismatch: got %q want %q", got.BasicAuthUsr, usr)
		}
		if utf8.ValidString(pwd) && got.BasicAuthPwd != pwd {
			t.Errorf("basic_auth_pwd mismatch: got %q want %q", got.BasicAuthPwd, pwd)
		}
	})
}

func TestReadHandshakeRespLimit(t *testing.T) {
	oversized := HandshakeResp{
		Success: false,
		Error:   strings.Repeat("x", MaxHandshakeSize+100),
	}
	var buf bytes.Buffer
	if err := WriteHandshakeResp(&buf, oversized); err != nil {
		t.Fatalf("WriteHandshakeResp failed: %v", err)
	}
	if _, err := ReadHandshakeResp(&buf); err == nil {
		t.Fatal("expected ReadHandshakeResp to reject payload exceeding MaxHandshakeSize")
	}

	valid := HandshakeResp{Success: true, AssignedURL: "https://app.example.com"}
	buf.Reset()
	if err := WriteHandshakeResp(&buf, valid); err != nil {
		t.Fatalf("WriteHandshakeResp failed: %v", err)
	}
	got, err := ReadHandshakeResp(&buf)
	if err != nil {
		t.Fatalf("ReadHandshakeResp failed on valid payload: %v", err)
	}
	if got != valid {
		t.Fatalf("got %+v want %+v", got, valid)
	}
}
