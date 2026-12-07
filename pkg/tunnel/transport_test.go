package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPQCTransport_CertVerificationAndStrictMLKEM(t *testing.T) {
	cert, err := GenerateSelfSignedCert([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}
	if fp := CertFingerprintSHA256(cert); len(fp) != 64 {
		t.Fatalf("expected 64-char SHA-256 fingerprint, got %q", fp)
	}

	// Write self-signed cert PEM to temp file to verify -ca-cert pinning.
	caPath := filepath.Join(t.TempDir(), "server.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write temp CA cert: %v", err)
	}

	ln, err := ListenPQC("127.0.0.1:0", cert)
	if err != nil {
		t.Fatalf("ListenPQC failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Default strict verification without CA file MUST fail against self-signed cert.
	if c, err := DialPQCWithOptions(ctx, ln.Addr().String(), ClientTLSOptions{}); err == nil {
		_ = c.Close()
		t.Fatal("expected TLS verification failure for untrusted self-signed certificate")
	}

	// 2. Verification with -ca-cert succeeds and negotiates TLS 1.3 + X25519MLKEM768.
	conn, err := DialPQCWithOptions(ctx, ln.Addr().String(), ClientTLSOptions{
		CACertFile: caPath,
		ServerName: "localhost",
	})
	if err != nil {
		t.Fatalf("DialPQCWithOptions with CACertFile failed: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if err := VerifyPQCState(state); err != nil {
		t.Fatalf("VerifyPQCState failed: %v", err)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768, got %v", state.CurveID)
	}

	// 3. Classical-only client (downgrade attempt with CurveP256 only) MUST be rejected.
	downgradeCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.CurveP256},
		InsecureSkipVerify: true,
	}
	d := &tls.Dialer{Config: downgradeCfg}
	if c, err := d.DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("expected PQC server to reject classical CurveP256-only downgrade handshake")
	}
}
