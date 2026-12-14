package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTLSFiles(t *testing.T) (certPath, keyPath, caPath string) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	caPath = filepath.Join(dir, "ca.pem")
	for path, data := range map[string][]byte{certPath: certPEM, keyPath: keyPEM, caPath: certPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, caPath
}

func TestCheckGitleaksOutcomes(t *testing.T) {
	dir := t.TempDir()
	if err := checkGitleaks(dir); err == nil {
		t.Fatal("missing report must fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "gitleaks.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkGitleaks(dir); err != nil {
		t.Fatalf("empty array: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gitleaks.json"), []byte(`[{}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkGitleaks(dir); err == nil {
		t.Fatal("finding must fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "gitleaks.json"), []byte(`{"results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkGitleaks(dir); err != nil {
		t.Fatalf("empty results: %v", err)
	}
}

func TestNewProbeEmptyAndInvalid(t *testing.T) {
	p, err := newProbe("", time.Second)
	if err != nil {
		t.Fatalf("empty probe: %v", err)
	}
	if err := p.Probe(t.Context()); err == nil {
		t.Fatal("unconfigured probe must fail closed")
	}
	if _, err := newProbe("ftp://127.0.0.1/healthz", time.Second); err == nil {
		t.Fatal("unsupported probe scheme must be refused")
	}
}

func TestSyslogTLSConfigValidAndInvalidPEM(t *testing.T) {
	cert, key, ca := writeTLSFiles(t)
	cfg, err := (serveOptions{
		syslogAddr: "tls://127.0.0.1:6514",
		syslogCert: cert,
		syslogKey:  key,
		syslogCA:   ca,
	}).syslogTLSConfig()
	if err != nil {
		t.Fatalf("valid TLS config: %v", err)
	}
	if cfg == nil || cfg.RootCAs == nil || len(cfg.Certificates) != 1 {
		t.Fatalf("TLS config missing CA/client cert: %+v", cfg)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (serveOptions{syslogAddr: "tls://127.0.0.1:6514", syslogCA: bad}).syslogTLSConfig(); err == nil {
		t.Fatal("non-PEM CA must be refused")
	}
	if cfg, err := (serveOptions{syslogAddr: "tls://127.0.0.1:6514"}).syslogTLSConfig(); err != nil || cfg == nil {
		t.Fatalf("TLS without client material = %v, %v", cfg, err)
	}
	if _, err := (serveOptions{syslogAddr: "tls://127.0.0.1:6514", syslogCert: cert, syslogKey: "/missing"}).syslogTLSConfig(); err == nil {
		t.Fatal("missing client key must be refused")
	}
}
