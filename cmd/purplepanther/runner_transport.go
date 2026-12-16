package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/purplepanther/purplepanther/internal/config"
)

// buildRunnerServerTLSConfig configures optional TLS and mTLS for the runner
// HTTP listener. An empty configuration keeps plain HTTP for local dev/internal
// trusted networks.
func buildRunnerServerTLSConfig(cfg config.Config) (*tls.Config, bool, error) {
	certFile := cfg.RunnerTLSCertFile
	keyFile := cfg.RunnerTLSKeyFile
	clientCAFile := cfg.RunnerTLSClientCAFile
	if certFile == "" && keyFile == "" {
		if clientCAFile != "" {
			return nil, false, fmt.Errorf("PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE requires PURPLEPANTHER_RUNNER_TLS_CERT_FILE and PURPLEPANTHER_RUNNER_TLS_KEY_FILE")
		}
		return nil, false, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, false, fmt.Errorf("both PURPLEPANTHER_RUNNER_TLS_CERT_FILE and PURPLEPANTHER_RUNNER_TLS_KEY_FILE are required")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, false, fmt.Errorf("load runner TLS certificate: %w", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	mtls := clientCAFile != ""
	if mtls {
		data, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, false, fmt.Errorf("read runner TLS client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, false, fmt.Errorf("PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE contains no valid certificates")
		}
		tlsConfig.ClientCAs = pool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsConfig, mtls, nil
}

// buildRunnerClientTLSConfig configures the worker/CLI HTTP clients that talk
// to the runner when TLS or mTLS is enabled.
func buildRunnerClientTLSConfig(cfg config.Config) (*tls.Config, error) {
	caFile := cfg.RunnerClientCAFile
	certFile := cfg.RunnerClientCertFile
	keyFile := cfg.RunnerClientKeyFile
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("both PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE and PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read runner client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("PURPLEPANTHER_RUNNER_CLIENT_CA_FILE contains no valid certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load runner client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return tlsConfig, nil
}

func newRunnerHTTPClient(tlsConfig *tls.Config, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	if tlsConfig == nil {
		return &http.Client{Timeout: timeout}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig.Clone()
	return &http.Client{Timeout: timeout, Transport: transport}
}
