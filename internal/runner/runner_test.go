package runner

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerAuthAndHealth(t *testing.T) {
	runner := New(Options{Token: "secret"})
	handler := runner.Handler()

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d", health.Code)
	}

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/v1/verify", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", unauthorized.Code)
	}

	authorized := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/verify", strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer secret")
	handler.ServeHTTP(authorized, req)
	if authorized.Code != http.StatusBadRequest {
		t.Fatalf("authorized empty request status = %d", authorized.Code)
	}
}
