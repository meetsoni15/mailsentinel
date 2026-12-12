package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/meetsoni15/mailsentinel/internal/dmarc"
	"github.com/meetsoni15/mailsentinel/internal/storage"
)

func (s *Server) handleListMonitoringEvents(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	domainID := r.URL.Query().Get("domain_id")
	events, err := s.store.ListMonitoringEvents(r.Context(), p.OrgID, domainID, 50)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list monitoring events.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	alerts, err := s.store.ListAlerts(r.Context(), p.OrgID, 50)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list alerts.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (s *Server) handleAcknowledgeAlert(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	if err := s.store.AcknowledgeAlert(r.Context(), p.OrgID, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Alert not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to acknowledge alert.")
		return
	}
	s.audit(r, p.OrgID, p.UserID, "alert.acknowledge", "alert", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "acknowledged"})
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	channels, err := s.store.ListAlertChannels(r.Context(), p.OrgID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list alert channels.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		Name   string          `json:"name"`
		Type   string          `json:"type"` // webhook, slack, email
		Config json.RawMessage `json:"config"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	if req.Name == "" {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Channel name is required.", ErrorDetail{Field: "name", Reason: "must not be empty"})
		return
	}
	switch req.Type {
	case "webhook", "slack", "email":
	default:
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Unsupported channel type.", ErrorDetail{Field: "type", Reason: "must be webhook, slack, or email"})
		return
	}
	if len(req.Config) == 0 {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Channel config is required.")
		return
	}

	ch := &storage.AlertChannel{
		OrgID:   p.OrgID,
		Name:    req.Name,
		Type:    req.Type,
		Config:  req.Config,
		Enabled: true,
	}
	if err := s.store.CreateAlertChannel(r.Context(), ch); err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to create alert channel.")
		return
	}
	s.audit(r, p.OrgID, p.UserID, "alert_channel.create", "alert_channel", ch.ID, map[string]string{"name": ch.Name, "type": ch.Type})
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteAlertChannel(r.Context(), p.OrgID, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Alert channel not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to delete alert channel.")
		return
	}
	s.audit(r, p.OrgID, p.UserID, "alert_channel.delete", "alert_channel", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUploadDMARCReport(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	raw, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Failed to read report payload.")
		return
	}
	rep, err := dmarc.ParseAggregateReport(raw)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_DMARC_XML", err.Error())
		return
	}

	sendersRaw, _ := json.Marshal(rep.Senders)
	stored := &storage.StoredDMARCReport{
		OrgID:         p.OrgID,
		Domain:        rep.Domain,
		Reporter:      rep.Reporter,
		ReportID:      rep.ReportID,
		DateBegin:     rep.DateBegin,
		DateEnd:       rep.DateEnd,
		Policy:        rep.Policy,
		TotalMessages: rep.TotalMessages,
		PassedCount:   rep.PassedCount,
		FailedCount:   rep.FailedCount,
		Senders:       sendersRaw,
	}
	if err := s.store.SaveDMARCReport(r.Context(), stored); err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to save DMARC report.")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":     stored.ID,
		"report": rep,
	})
}

func (s *Server) handleListDMARCReports(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	reports, err := s.store.ListDMARCReports(r.Context(), p.OrgID, 50)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list DMARC reports.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}
