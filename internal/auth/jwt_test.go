package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestJWTGenerate(t *testing.T) {
	mgr := NewJWTManager("test-secret", 15*time.Minute)

	token, err := mgr.Generate("user-1", "alice", "admin")
	if err != nil {
		t.Fatalf("Generate returned error: %v", err)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 dot-separated parts, got %d", len(parts))
	}

	for i, p := range parts {
		if p == "" {
			t.Errorf("part %d is empty", i)
		}
	}
}

func TestJWTValidate(t *testing.T) {
	mgr := NewJWTManager("test-secret", 15*time.Minute)

	token, err := mgr.Generate("user-42", "bob", "viewer")
	if err != nil {
		t.Fatalf("Generate returned error: %v", err)
	}

	claims, err := mgr.Validate(token)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	if claims.UserID != "user-42" {
		t.Errorf("UserID = %q, want %q", claims.UserID, "user-42")
	}
	if claims.Username != "bob" {
		t.Errorf("Username = %q, want %q", claims.Username, "bob")
	}
	if claims.Role != "viewer" {
		t.Errorf("Role = %q, want %q", claims.Role, "viewer")
	}
	if claims.Iat == 0 {
		t.Error("Iat should be non-zero")
	}
	if claims.Exp == 0 {
		t.Error("Exp should be non-zero")
	}
	if claims.Exp <= claims.Iat {
		t.Error("Exp should be greater than Iat")
	}
}

func TestJWTExpired(t *testing.T) {
	// Use a negative TTL so the token is already expired at creation time.
	mgr := NewJWTManager("test-secret", -1*time.Second)

	token, err := mgr.Generate("user-1", "alice", "admin")
	if err != nil {
		t.Fatalf("Generate returned error: %v", err)
	}

	_, err = mgr.Validate(token)
	if err == nil {
		t.Fatal("expected error for expired token, got nil")
	}
	if !errors.Is(err, ErrTokenExpired) {
		t.Errorf("expected ErrTokenExpired, got: %v", err)
	}
}

func TestJWTInvalidSignature(t *testing.T) {
	mgr := NewJWTManager("test-secret", 15*time.Minute)

	token, err := mgr.Generate("user-1", "alice", "admin")
	if err != nil {
		t.Fatalf("Generate returned error: %v", err)
	}

	// Tamper with the signature by replacing the last character.
	lastChar := token[len(token)-1]
	var replacement byte = 'A'
	if lastChar == 'A' {
		replacement = 'B'
	}
	tampered := token[:len(token)-1] + string(replacement)

	_, err = mgr.Validate(tampered)
	if err == nil {
		t.Fatal("expected error for tampered token, got nil")
	}
	if !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("expected ErrTokenInvalid, got: %v", err)
	}
}

func TestJWTInvalidFormat(t *testing.T) {
	mgr := NewJWTManager("test-secret", 15*time.Minute)

	garbage := []string{
		"",
		"not-a-token",
		"only.two",
		"....",
	}

	for _, input := range garbage {
		_, err := mgr.Validate(input)
		if err == nil {
			t.Errorf("expected error for input %q, got nil", input)
		}
	}
}
