package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/webhook"
)

// validatePassword enforces the minimum password policy.
func validatePassword(p string) error {
	if len(p) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(p) > 72 {
		return errors.New("password must be at most 72 characters") // bcrypt limit
	}
	if strings.EqualFold(p, "admin") || strings.EqualFold(p, "password") {
		return errors.New("password is too weak")
	}
	return nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	ip := clientIP(r)
	user, err := s.Users.Authenticate(req.Username, req.Password)
	if err != nil {
		loginRateLimit.record(ip)
		s.loginFailed(req.Username, "invalid credentials", ip)
		jsonError(w, "invalid credentials", 401)
		return
	}

	// Check TOTP if enabled
	if user.TOTPEnabled && user.TOTPSecret != "" {
		if req.TOTPCode == "" {
			jsonOK(w, map[string]any{
				"totp_required": true,
				"message":       "2FA code required",
			})
			return
		}
		if !auth.ValidateTOTP(user.TOTPSecret, req.TOTPCode) {
			loginRateLimit.record(ip)
			s.loginFailed(req.Username, "invalid 2FA code", ip)
			jsonError(w, "invalid 2FA code", 401)
			return
		}
	}

	loginRateLimit.reset(ip)
	if s.Audit != nil {
		s.Audit.Add(user.Username, "login", "", ip)
	}
	token, err := s.JWT.Generate(user.ID, user.Username, user.Role)
	if err != nil {
		jsonError(w, "token generation failed", 500)
		return
	}

	// Check if using default credentials (admin/admin) — force password change
	mustChange := user.Username == "admin" && s.Users.IsDefaultPassword(user.ID)

	jsonOK(w, map[string]any{
		"token": token,
		"user": map[string]any{
			"id":       user.ID,
			"username": user.Username,
			"role":     user.Role,
			"zones":    user.Zones,
		},
		"force_password_change": mustChange,
	})
}

// loginFailed records a failed login in the audit log and fires a webhook.
func (s *Server) loginFailed(username, reason, ip string) {
	if len(username) > 64 {
		username = username[:64]
	}
	if s.Audit != nil {
		s.Audit.Add(username, "login_failed", reason, ip)
	}
	if s.Webhooks != nil {
		s.Webhooks.Fire(webhook.EventLoginFailed, "Failed login for "+username,
			map[string]string{"username": username, "ip": ip, "reason": reason})
	}
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}
	token, err := s.JWT.Generate(claims.UserID, claims.Username, claims.Role)
	if err != nil {
		jsonError(w, "token generation failed", 500)
		return
	}
	jsonOK(w, map[string]string{"token": token})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}
	user, ok := s.Users.GetByID(claims.UserID)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}
	jsonOK(w, map[string]any{
		"id":       user.ID,
		"username": user.Username,
		"role":     user.Role,
		"zones":    user.Zones,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	if err := validatePassword(req.NewPassword); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if req.NewPassword == req.OldPassword {
		jsonError(w, "new password must differ from the current password", 400)
		return
	}
	if err := s.Users.ChangePassword(claims.UserID, req.OldPassword, req.NewPassword); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	s.audit(r, "password_changed", claims.Username)
	// Existing tokens were revoked by the password change: issue a fresh one.
	token, err := s.JWT.Generate(claims.UserID, claims.Username, claims.Role)
	if err != nil {
		jsonError(w, "token generation failed", 500)
		return
	}
	jsonOK(w, map[string]string{"message": "password changed", "token": token})
}
