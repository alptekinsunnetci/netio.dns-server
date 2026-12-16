package api

import (
	"encoding/json"
	"net/http"

	"netio.dns-server/internal/blocklist"
)

func (s *Server) handleGetProfiles(w http.ResponseWriter, r *http.Request) {
	cfg := s.Profiles.GetConfig()
	if cfg.Profiles == nil {
		jsonOK(w, []any{})
		return
	}
	jsonOK(w, cfg.Profiles)
}

func (s *Server) handleAddProfile(w http.ResponseWriter, r *http.Request) {
	var p blocklist.Profile
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		jsonError(w, "invalid body", 400)
		return
	}
	if p.Name == "" {
		jsonError(w, "name required", 400)
		return
	}
	if err := s.Profiles.AddProfile(p); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	jsonOK(w, map[string]string{"status": "ok"})
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var p blocklist.Profile
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		jsonError(w, "invalid body", 400)
		return
	}
	if err := s.Profiles.UpdateProfile(id, p); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	jsonOK(w, map[string]string{"status": "ok"})
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Profiles.RemoveProfile(id); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	jsonOK(w, map[string]string{"status": "ok"})
}

func (s *Server) handleGetProfileCategories(w http.ResponseWriter, r *http.Request) {
	cats := make([]string, 0)
	if s.Blocklist != nil {
		for cat := range s.Blocklist.GetCategories() {
			cats = append(cats, cat)
		}
	}
	jsonOK(w, cats)
}
