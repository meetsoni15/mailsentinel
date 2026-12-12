package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// ErrorDetail describes a field-level validation issue.
type ErrorDetail struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// ErrorBody matches the standard MailSentinel API error schema.
type ErrorBody struct {
	Code      string        `json:"code"`
	Message   string        `json:"message"`
	Details   []ErrorDetail `json:"details,omitempty"`
	RequestID string        `json:"request_id,omitempty"`
}

// ErrorResponse wraps ErrorBody under "error".
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string, details ...ErrorDetail) {
	writeJSON(w, status, ErrorResponse{
		Error: ErrorBody{
			Code:      code,
			Message:   msg,
			Details:   details,
			RequestID: RequestIDFromContext(r.Context()),
		},
	})
}

func parsePagination(r *http.Request) (page, perPage int) {
	page = 1
	perPage = 20
	if p := r.URL.Query().Get("page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v >= 1 {
			page = v
		}
	}
	if pp := r.URL.Query().Get("per_page"); pp != "" {
		if v, err := strconv.Atoi(pp); err == nil && v >= 1 && v <= 100 {
			perPage = v
		}
	}
	return page, perPage
}

func writePaginationHeaders(w http.ResponseWriter, r *http.Request, page, perPage, total int) {
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	lastPage := (total + perPage - 1) / perPage
	if lastPage < 1 {
		lastPage = 1
	}

	var links []string
	base := r.URL.Path
	if page < lastPage {
		links = append(links, fmt.Sprintf(`<%s?page=%d&per_page=%d>; rel="next"`, base, page+1, perPage))
	}
	if page > 1 {
		links = append(links, fmt.Sprintf(`<%s?page=%d&per_page=%d>; rel="prev"`, base, page-1, perPage))
	}
	if len(links) > 0 {
		w.Header().Set("Link", strings.Join(links, ", "))
	}
}

// RedactEmail masks local parts of email addresses in logs (e.g., u***@example.com).
func RedactEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 {
		return "***"
	}
	return email[:1] + "***" + email[at:]
}
