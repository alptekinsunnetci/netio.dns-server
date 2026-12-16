package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netio.dns-server/internal/auth"
)

// newTestServer creates a minimal Server with a JWT manager for testing.
func newTestServer() *Server {
	return &Server{
		Logger: slog.Default(),
		JWT:    auth.NewJWTManager("test-secret", time.Hour),
	}
}

func TestJsonOK(t *testing.T) {
	w := httptest.NewRecorder()

	data := map[string]string{"message": "hello"}
	jsonOK(w, data)

	resp := w.Result()
	defer resp.Body.Close()

	// Verify status code
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	// Verify Content-Type
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		t.Errorf("expected Content-Type application/json, got %q", ct)
	}

	// Verify body
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	if body["message"] != "hello" {
		t.Errorf("expected message=hello, got %q", body["message"])
	}
}

func TestJsonError(t *testing.T) {
	w := httptest.NewRecorder()

	jsonError(w, "bad request", http.StatusBadRequest)

	resp := w.Result()
	defer resp.Body.Close()

	// Verify status code
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", resp.StatusCode)
	}

	// Verify Content-Type
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		t.Errorf("expected Content-Type application/json, got %q", ct)
	}

	// Verify body contains error field
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	if body["error"] != "bad request" {
		t.Errorf("expected error=%q, got %q", "bad request", body["error"])
	}
}

func TestWithAuthMissingHeader(t *testing.T) {
	srv := newTestServer()

	// Wrap a dummy handler with withAuth
	handler := srv.withAuth(func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, map[string]string{"status": "ok"})
	})

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d", resp.StatusCode)
	}

	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	if body["error"] != "unauthorized" {
		t.Errorf("expected error=%q, got %q", "unauthorized", body["error"])
	}
}

func TestWithAuthInvalidToken(t *testing.T) {
	srv := newTestServer()

	handler := srv.withAuth(func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, map[string]string{"status": "ok"})
	})

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set("Authorization", "Bearer invalid.token.value")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d", resp.StatusCode)
	}

	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	if body["error"] == "" {
		t.Error("expected non-empty error message in response")
	}
}

func TestMaxBodySize(t *testing.T) {
	const expected = 1048576 // 1MB = 1 * 1024 * 1024
	if MaxBodySize != expected {
		t.Errorf("expected MaxBodySize=%d, got %d", expected, MaxBodySize)
	}
}
