package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/purplepanther/purplepanther/internal/config"
)

func writeTestCertificate(t *testing.T, dir, name string, isCA bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey) (string, string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"runner.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
		template.ExtKeyUsage = nil
	}
	signerCert := template
	signerKey := key
	if parentCert != nil {
		signerCert = parentCert
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, cert, key
}

func TestRunnerTLSConfigHelpers(t *testing.T) {
	dir := t.TempDir()
	caCertPath, _, caCert, caKey := writeTestCertificate(t, dir, "ca", true, nil, nil)
	serverCertPath, serverKeyPath, _, _ := writeTestCertificate(t, dir, "server", false, caCert, caKey)
	clientCertPath, clientKeyPath, _, _ := writeTestCertificate(t, dir, "client", false, caCert, caKey)

	serverTLS, mtls, err := buildRunnerServerTLSConfig(config.Config{
		RunnerTLSCertFile:     serverCertPath,
		RunnerTLSKeyFile:      serverKeyPath,
		RunnerTLSClientCAFile: caCertPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !mtls || serverTLS == nil || serverTLS.ClientAuth != tls.RequireAndVerifyClientCert || len(serverTLS.Certificates) != 1 {
		t.Fatalf("unexpected server TLS config: mtls=%v tls=%+v", mtls, serverTLS)
	}
	if _, _, err := buildRunnerServerTLSConfig(config.Config{RunnerTLSCertFile: serverCertPath}); err == nil {
		t.Fatal("cert without key should fail")
	}
	if _, _, err := buildRunnerServerTLSConfig(config.Config{RunnerTLSClientCAFile: caCertPath}); err == nil {
		t.Fatal("client CA without server cert should fail")
	}
	plain, mtls, err := buildRunnerServerTLSConfig(config.Config{})
	if err != nil || plain != nil || mtls {
		t.Fatalf("plain config = %+v mtls=%v err=%v", plain, mtls, err)
	}

	clientTLS, err := buildRunnerClientTLSConfig(config.Config{
		RunnerClientCAFile:   caCertPath,
		RunnerClientCertFile: clientCertPath,
		RunnerClientKeyFile:  clientKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if clientTLS == nil || clientTLS.RootCAs == nil || len(clientTLS.Certificates) != 1 || clientTLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected client TLS config: %+v", clientTLS)
	}
	if _, err := buildRunnerClientTLSConfig(config.Config{RunnerClientCertFile: clientCertPath}); err == nil {
		t.Fatal("client cert without key should fail")
	}
	if nilTLS, err := buildRunnerClientTLSConfig(config.Config{}); err != nil || nilTLS != nil {
		t.Fatalf("empty client TLS = %+v err=%v", nilTLS, err)
	}
	client := newRunnerHTTPClient(clientTLS, 5*time.Second)
	if client.Timeout != 5*time.Second {
		t.Fatalf("client timeout = %s", client.Timeout)
	}

	// Exercise the configured listener/client pair over a real mTLS handshake.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("mTLS client request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("mTLS response = %d %q", resp.StatusCode, string(body))
	}
	// A client without a client certificate must be rejected by the mTLS listener.
	caOnly, err := buildRunnerClientTLSConfig(config.Config{RunnerClientCAFile: caCertPath})
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated := newRunnerHTTPClient(caOnly, 5*time.Second)
	if resp, err := unauthenticated.Get(server.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("mTLS listener accepted a client without a certificate")
	}
}
