package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// ClientTLSOptions configures TLS verification for agent-to-server PQC connections.
type ClientTLSOptions struct {
	// InsecureSkipVerify disables server certificate verification (local dev only).
	InsecureSkipVerify bool
	// CACertFile is an optional path to a PEM-encoded CA or self-signed server certificate.
	CACertFile string
	// ServerName optionally overrides the SNI / hostname verified against the certificate.
	ServerName string
}

// GenerateDummyCert creates a self-signed ECDSA P-256 certificate for local development.
// It includes a cryptographically random serial number and standard localhost SANs.
func GenerateDummyCert() *tls.Certificate {
	cert, err := GenerateSelfSignedCert([]string{"localhost", "qtunnel"}, []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback})
	if err != nil {
		panic(err)
	}
	return cert
}

// GenerateSelfSignedCert generates an ephemeral self-signed ECDSA P-256 certificate with the given SANs.
func GenerateSelfSignedCert(dnsNames []string, ipAddrs []net.IP) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"PostQ-Tunnel Local Dev"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

// CertFingerprintSHA256 returns the hex-encoded SHA-256 fingerprint of the leaf certificate.
func CertFingerprintSHA256(cert *tls.Certificate) string {
	if cert == nil || len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// ServerTLSConfig returns a strict Post-Quantum TLS 1.3 server configuration
// enforcing X25519MLKEM768 key exchange with no classical fallback or session resumption.
func ServerTLSConfig(cert *tls.Certificate, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			// Strictly enforce Post-Quantum Hybrid ML-KEM-768 on the control plane to prevent downgrade.
			tls.X25519MLKEM768,
		},
		SessionTicketsDisabled: true,
	}

	switch {
	case cert != nil:
		cfg.Certificates = []tls.Certificate{*cert}
	case getCert != nil:
		cfg.GetCertificate = getCert
	default:
		dummy := GenerateDummyCert()
		cfg.Certificates = []tls.Certificate{*dummy}
	}

	return cfg
}

// DefaultTLSConfig returns the strict Post-Quantum TLS 1.3 server configuration.
// Deprecated: prefer ServerTLSConfig or ClientTLSConfig to avoid generating unnecessary server certificates.
func DefaultTLSConfig(cert *tls.Certificate) *tls.Config {
	return ServerTLSConfig(cert, nil)
}

// ClientTLSConfig builds a strict Post-Quantum TLS 1.3 configuration for connecting agents.
// Unlike ServerTLSConfig, it never generates dummy server certificates.
func ClientTLSConfig(opts ClientTLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			// Strictly enforce Post-Quantum Hybrid ML-KEM-768 on the control plane.
			tls.X25519MLKEM768,
		},
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     opts.InsecureSkipVerify,
		ServerName:             opts.ServerName,
	}

	if opts.CACertFile != "" {
		pemBytes, err := os.ReadFile(opts.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", opts.CACertFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in %q", opts.CACertFile)
		}
		cfg.RootCAs = pool
	}

	return cfg, nil
}

// VerifyPQCState verifies that a completed TLS connection negotiated TLS 1.3 with X25519MLKEM768.
func VerifyPQCState(state tls.ConnectionState) error {
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("unexpected TLS version: 0x%x (expected TLS 1.3)", state.Version)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("PQC key exchange not negotiated: got curve %v, expected X25519MLKEM768", state.CurveID)
	}
	return nil
}

// ListenPQC creates a Quantum-Resistant TLS 1.3 listener using the provided certificate (or a local dummy cert if nil).
func ListenPQC(addr string, cert *tls.Certificate) (net.Listener, error) {
	return ListenPQCWithConfig(addr, ServerTLSConfig(cert, nil))
}

// ListenPQCWithConfig creates a Quantum-Resistant TLS 1.3 listener using the supplied tls.Config.
func ListenPQCWithConfig(addr string, tlsCfg *tls.Config) (net.Listener, error) {
	if tlsCfg == nil {
		return nil, errors.New("tls config is required")
	}
	return tls.Listen("tcp", addr, tlsCfg)
}

// DialPQC connects to a Quantum-Resistant TLS server.
func DialPQC(ctx context.Context, addr string, insecureSkipVerify bool) (*tls.Conn, error) {
	return DialPQCWithOptions(ctx, addr, ClientTLSOptions{
		InsecureSkipVerify: insecureSkipVerify,
	})
}

// DialPQCWithOptions connects to a Quantum-Resistant TLS server using the supplied options
// and verifies that X25519MLKEM768 was negotiated.
func DialPQCWithOptions(ctx context.Context, addr string, opts ClientTLSOptions) (*tls.Conn, error) {
	cfg, err := ClientTLSConfig(opts)
	if err != nil {
		return nil, err
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		},
		Config: cfg,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("unexpected non-TLS connection")
	}

	if err := VerifyPQCState(tlsConn.ConnectionState()); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	return tlsConn, nil
}
