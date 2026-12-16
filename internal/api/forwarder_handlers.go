package api

import (
	"encoding/json"
	"net/http"

	"netio.dns-server/internal/forwarder"
)

func (s *Server) handleGetForwarder(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.Forwarder.GetConfig())
}

func (s *Server) handlePutForwarder(w http.ResponseWriter, r *http.Request) {
	var cfg forwarder.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if err := forwarder.ValidateConfig(cfg); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	s.Forwarder.SetConfig(cfg)
	if err := s.Forwarder.SaveConfig(); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.Cache.Flush()
	s.audit(r, "forwarder_update", "")
	jsonOK(w, s.Forwarder.GetConfig())
}
