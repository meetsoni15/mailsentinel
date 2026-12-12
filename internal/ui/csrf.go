// Package ui implements the MailSentinel HTMX web interface with CSRF
// protection, HttpOnly session cookies, and embedded Go HTML templates.
package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
)

const (
	csrfCookieName = "ms_csrf"
	sessionCookie  = "ms_session"
	csrfHeaderName = "X-CSRF-Token"
	csrfFormField  = "_csrf"
)

func ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 16 {
		return c.Value
	}
	buf := make([]byte, 24)
	_, _ = rand.Read(buf)
	tok := base64.RawURLEncoding.EncodeToString(buf)

	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: false, // Readable by HTMX JS helper to attach X-CSRF-Token header
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
	return tok
}

func csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			ensureCSRFCookie(w, r)
			next.ServeHTTP(w, r)
			return
		}

		c, err := r.Cookie(csrfCookieName)
		if err != nil || c.Value == "" {
			http.Error(w, "CSRF cookie missing", http.StatusForbidden)
			return
		}

		submitted := r.Header.Get(csrfHeaderName)
		if submitted == "" {
			// Support multipart/form-data or urlencoded form _csrf field
			_ = r.ParseMultipartForm(4 << 20)
			submitted = r.FormValue(csrfFormField)
		}
		if submitted == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(submitted)) != 1 {
			http.Error(w, "CSRF token mismatch", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}
