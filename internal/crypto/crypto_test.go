package crypto

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestOpenNeedsTheSameAssociatedData(t *testing.T) {
	key := make([]byte, KeySize)
	sealed, err := Seal(key, []byte("token"), []byte("github\napi.github.com"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Open(key, sealed, []byte("github\napi.github.com"))
	if err != nil || !bytes.Equal(plaintext, []byte("token")) {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	if _, err := Open(key, sealed, []byte("github\nevil.example")); err == nil {
		t.Fatal("Open succeeded with different associated data")
	}
}

func TestIssuedCertificateIsTrustedThroughTheCA(t *testing.T) {
	certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := IssueCertificate(ca, "api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: roots}); err != nil {
		t.Fatal(err)
	}
	if got := cert.Leaf.Subject.Organization; !slices.Equal(got, []string{"Clavis credential proxy"}) {
		t.Errorf("organization = %q", got)
	}
}

func TestCertificateCache(t *testing.T) {
	certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(host string) *tls.Certificate {
		t.Helper()
		cert, err := IssueCertificate(ca, host)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	active := issue("active.test")
	idle := issue("idle.test")
	for i := range 1022 {
		issue(fmt.Sprintf("host-%d.test", i))
	}
	if issue("active.test") != active {
		t.Fatal("valid certificate was not reused")
	}
	issue("overflow.test")
	if ca.hosts.Len() != 1024 {
		t.Fatalf("cache size = %d; want 1024", ca.hosts.Len())
	}
	if issue("active.test") != active {
		t.Fatal("recently used certificate was evicted")
	}
	if issue("idle.test") == idle {
		t.Fatal("least recently used certificate was not evicted")
	}

	active.Leaf.NotAfter = time.Now().Add(30 * time.Minute)
	if issue("active.test") == active {
		t.Fatal("certificate near expiry was not renewed")
	}
}
