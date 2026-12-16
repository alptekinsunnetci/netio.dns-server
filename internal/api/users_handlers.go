package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type userResponse struct {
	ID          string   `json:"id"`
	Username    string   `json:"username"`
	Role        string   `json:"role"`
	Zones       []string `json:"zones"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
	TOTPEnabled bool     `json:"totp_enabled"`
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users := s.Users.List()
	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, userResponse{
			ID: u.ID, Username: u.Username, Role: u.Role,
			Zones: u.Zones, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
			TOTPEnabled: u.TOTPEnabled,
		})
	}
	jsonOK(w, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		Role     string   `json:"role"`
		Zones    []string `json:"zones"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := validateUsername(req.Username); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := validatePassword(req.Password); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if req.Role != "admin" && req.Role != "user" {
		req.Role = "user"
	}
	user, err := s.Users.Create(req.Username, req.Password, req.Role, normalizeZoneList(req.Zones))
	if err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	s.audit(r, "user_created", user.Username)
	jsonOK(w, userResponse{
		ID: user.ID, Username: user.Username, Role: user.Role,
		Zones: user.Zones, CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt,
	})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		Role     string   `json:"role"`
		Zones    []string `json:"zones"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	if req.Role != "admin" && req.Role != "user" {
		req.Role = "user"
	}
	existing, ok := s.Users.GetByID(id)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		req.Username = existing.Username
	}
	if err := validateUsername(req.Username); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if req.Password != "" {
		if err := validatePassword(req.Password); err != nil {
			jsonError(w, err.Error(), 400)
			return
		}
	}
	if existing.Role == "admin" && req.Role != "admin" && s.Users.CountAdmins() <= 1 {
		jsonError(w, "cannot demote the last administrator", 400)
		return
	}
	user, err := s.Users.Update(id, req.Username, req.Password, req.Role, normalizeZoneList(req.Zones))
	if err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	s.audit(r, "user_updated", user.Username)
	jsonOK(w, userResponse{
		ID: user.ID, Username: user.Username, Role: user.Role,
		Zones: user.Zones, CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt,
	})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if c := getClaims(r); c != nil && c.UserID == id {
		jsonError(w, "you cannot delete your own account", 400)
		return
	}
	existing, ok := s.Users.GetByID(id)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}
	if existing.Role == "admin" && s.Users.CountAdmins() <= 1 {
		jsonError(w, "cannot delete the last administrator", 400)
		return
	}
	if err := s.Users.Delete(id); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	s.audit(r, "user_deleted", existing.Username)
	jsonOK(w, map[string]string{"message": "user deleted"})
}

func validateUsername(u string) error {
	if len(u) < 2 || len(u) > 64 {
		return errors.New("username must be 2-64 characters")
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '@') {
			return errors.New("username may only contain letters, digits and . _ - @")
		}
	}
	return nil
}

func normalizeZoneList(zones []string) []string {
	out := make([]string, 0, len(zones))
	seen := map[string]bool{}
	for _, z := range zones {
		z = strings.TrimSpace(z)
		if z == "" {
			continue
		}
		z = normalizeZoneParam(z)
		if !seen[z] {
			seen[z] = true
			out = append(out, z)
		}
	}
	return out
}
