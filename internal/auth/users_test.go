package auth

import (
	"testing"
)

func newTestStore(t *testing.T) *UserStore {
	t.Helper()
	dir := t.TempDir()
	us, err := NewUserStore(dir)
	if err != nil {
		t.Fatalf("NewUserStore: %v", err)
	}
	t.Cleanup(func() { us.Close() })
	return us
}

func TestCreateDefaultUser(t *testing.T) {
	us := newTestStore(t)

	users := us.List()
	if len(users) == 0 {
		t.Fatal("expected at least one user after initialization, got none")
	}

	found := false
	for _, u := range users {
		if u.Username == "admin" && u.Role == "admin" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("default admin user not found in user list")
	}
}

func TestAuthenticate(t *testing.T) {
	us := newTestStore(t)

	u, err := us.Authenticate("admin", "admin")
	if err != nil {
		t.Fatalf("Authenticate(admin, admin) failed: %v", err)
	}
	if u.Username != "admin" {
		t.Errorf("expected username 'admin', got %q", u.Username)
	}
	if u.Role != "admin" {
		t.Errorf("expected role 'admin', got %q", u.Role)
	}
}

func TestAuthenticateBadPassword(t *testing.T) {
	us := newTestStore(t)

	_, err := us.Authenticate("admin", "wrongpassword")
	if err == nil {
		t.Fatal("expected error for bad password, got nil")
	}
}

func TestIsDefaultPassword(t *testing.T) {
	us := newTestStore(t)

	// Get the admin user to find its ID
	u, err := us.Authenticate("admin", "admin")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	if !us.IsDefaultPassword(u.ID) {
		t.Error("expected IsDefaultPassword to return true for default admin user")
	}
}

func TestCreateUser(t *testing.T) {
	us := newTestStore(t)

	newUser, err := us.Create("testuser", "testpass123", "user", []string{"example.com."})
	if err != nil {
		t.Fatalf("Create user failed: %v", err)
	}
	if newUser.Username != "testuser" {
		t.Errorf("expected username 'testuser', got %q", newUser.Username)
	}
	if newUser.Role != "user" {
		t.Errorf("expected role 'user', got %q", newUser.Role)
	}
	if newUser.ID == "" {
		t.Error("expected non-empty user ID")
	}

	// Verify the user can be retrieved
	fetched, ok := us.GetByID(newUser.ID)
	if !ok {
		t.Fatal("GetByID returned false for newly created user")
	}
	if fetched.Username != "testuser" {
		t.Errorf("expected fetched username 'testuser', got %q", fetched.Username)
	}

	// Verify the user can authenticate
	authed, err := us.Authenticate("testuser", "testpass123")
	if err != nil {
		t.Fatalf("Authenticate for new user failed: %v", err)
	}
	if authed.ID != newUser.ID {
		t.Errorf("authenticated user ID mismatch: got %q, want %q", authed.ID, newUser.ID)
	}
}

func TestChangePassword(t *testing.T) {
	us := newTestStore(t)

	// Get admin user ID
	admin, err := us.Authenticate("admin", "admin")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	// Change the password
	err = us.ChangePassword(admin.ID, "admin", "newsecurepass")
	if err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	// Old password should no longer work
	_, err = us.Authenticate("admin", "admin")
	if err == nil {
		t.Error("expected old password to fail after ChangePassword, but it succeeded")
	}

	// New password should work
	u, err := us.Authenticate("admin", "newsecurepass")
	if err != nil {
		t.Fatalf("Authenticate with new password failed: %v", err)
	}
	if u.Username != "admin" {
		t.Errorf("expected username 'admin', got %q", u.Username)
	}

	// IsDefaultPassword should now return false
	if us.IsDefaultPassword(admin.ID) {
		t.Error("expected IsDefaultPassword to return false after password change")
	}
}
