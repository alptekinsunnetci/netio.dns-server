package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	templates, err := zone.LoadTemplates(s.DataDir)
	if err != nil {
		jsonError(w, "failed to load templates: "+err.Error(), 500)
		return
	}
	if templates == nil {
		templates = []zone.ZoneTemplate{}
	}
	jsonOK(w, templates)
}

func (s *Server) handleGetTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tpl, err := zone.GetTemplate(s.DataDir, id)
	if err != nil {
		jsonError(w, "template not found", 404)
		return
	}
	jsonOK(w, tpl)
}

func (s *Server) handleCreateTemplate(w http.ResponseWriter, r *http.Request) {
	var tpl zone.ZoneTemplate
	if err := json.NewDecoder(r.Body).Decode(&tpl); err != nil {
		jsonError(w, "invalid JSON: "+err.Error(), 400)
		return
	}
	if err := validateTemplate(&tpl); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	now := time.Now()
	tpl.ID = fmt.Sprintf("%d", now.UnixNano())
	tpl.CreatedAt = now
	tpl.UpdatedAt = now
	if tpl.TTLDefault == 0 {
		tpl.TTLDefault = 300
	}
	if tpl.Records == nil {
		tpl.Records = []zone.RawRecord{}
	}
	if err := zone.SaveTemplate(s.DataDir, &tpl); err != nil {
		jsonError(w, "failed to save template: "+err.Error(), 500)
		return
	}
	jsonOK(w, tpl)
}

func (s *Server) handleUpdateTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := zone.GetTemplate(s.DataDir, id)
	if err != nil {
		jsonError(w, "template not found", 404)
		return
	}
	var tpl zone.ZoneTemplate
	if err := json.NewDecoder(r.Body).Decode(&tpl); err != nil {
		jsonError(w, "invalid JSON: "+err.Error(), 400)
		return
	}
	if err := validateTemplate(&tpl); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	tpl.ID = id
	tpl.CreatedAt = existing.CreatedAt
	tpl.UpdatedAt = time.Now()
	if tpl.TTLDefault == 0 {
		tpl.TTLDefault = 300
	}
	if tpl.Records == nil {
		tpl.Records = []zone.RawRecord{}
	}
	if err := zone.SaveTemplate(s.DataDir, &tpl); err != nil {
		jsonError(w, "failed to save template: "+err.Error(), 500)
		return
	}
	jsonOK(w, tpl)
}

func (s *Server) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !zone.ValidTemplateID(id) {
		jsonError(w, "template not found", 404)
		return
	}
	if err := zone.DeleteTemplate(s.DataDir, id); err != nil {
		if os.IsNotExist(err) {
			jsonError(w, "template not found", 404)
			return
		}
		jsonError(w, "failed to delete template: "+err.Error(), 500)
		return
	}
	s.audit(r, "template_delete", id)
	jsonOK(w, map[string]string{"status": "deleted"})
}

// validateTemplate checks the template name and that every record would be
// accepted once the template is applied to a zone.
func validateTemplate(tpl *zone.ZoneTemplate) error {
	tpl.Name = strings.TrimSpace(tpl.Name)
	if tpl.Name == "" {
		return errors.New("name is required")
	}
	if len(tpl.Name) > 100 || len(tpl.Description) > 500 {
		return errors.New("name or description too long")
	}
	if len(tpl.Records) > 1000 {
		return errors.New("too many records")
	}
	for i, rec := range tpl.Records {
		if strings.TrimSpace(rec.Type) == "" {
			return fmt.Errorf("record %d: type is required", i+1)
		}
		if _, ok := dns.StringToType[strings.ToUpper(rec.Type)]; !ok {
			return fmt.Errorf("record %d: unknown type %q", i+1, rec.Type)
		}
	}
	return nil
}
