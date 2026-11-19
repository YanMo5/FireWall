package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type certPair struct {
	cert    tls.Certificate
	pemCert []byte
}

func makeCert(t *testing.T, ca *x509.Certificate, caKey any, isCA bool) certPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "crossguard-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	parent, signer := tpl, any(key)
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPair{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pemCert: pemBytes}
}

// TestMutualTLSRequiresAClientCertificate is the end-to-end proof: with client auth
// on, a peer without a certificate cannot finish the handshake, and a peer with one
// signed by the configured CA is served normally.
func TestMutualTLSRequiresAClientCertificate(t *testing.T) {
	ca := makeCert(t, nil, nil, true)
	caCert, err := x509.ParseCertificate(ca.cert.Certificate[0])
	if err != nil {
		t.Fatalf("ca parse: %v", err)
	}
	client := makeCert(t, caCert, ca.cert.PrivateKey, false)

	cfg, err := TLSConfigWithClientCA(ca.pemCert)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client certificate", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	// Without a client certificate the handshake must fail.
	plain := srv.Client()
	if _, err := plain.Get(srv.URL); err == nil {
		t.Fatal("a peer without a client certificate was served")
	}

	// With one, the request succeeds and the server sees the peer identity.
	tr := plain.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{client.cert}
	withCert := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := withCert.Get(srv.URL)
	if err != nil {
		t.Fatalf("mutual-TLS request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// TestClientCABundleIsValidated pins that an empty or garbage bundle is refused
// instead of silently disabling client verification.
func TestClientCABundleIsValidated(t *testing.T) {
	if _, err := TLSConfigWithClientCA([]byte("not a certificate")); err == nil {
		t.Fatal("a garbage CA bundle must be refused")
	}
	if _, err := TLSConfigWithClientCA(nil); err == nil {
		t.Fatal("an empty CA bundle must be refused")
	}
}
