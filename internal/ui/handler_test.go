package ui

import (
	"bytes"
	"context"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type stubDNS struct{}

func (s *stubDNS) LookupA(_ context.Context, d string) ([]string, error) {
	if d == "example.com" || d == "mail.example.com" {
		return []string{"93.184.216.34"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupMX(_ context.Context, d string) ([]*net.MX, error) {
	if d == "example.com" {
		return []*net.MX{{Host: "mail.example.com", Pref: 10}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupNS(_ context.Context, d string) ([]*net.NS, error) {
	if d == "example.com" {
		return []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupTXT(_ context.Context, d string) ([]string, error) {
	switch d {
	case "example.com":
		return []string{"v=spf1 -all"}, nil
	case "_dmarc.example.com":
		return []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupPTR(_ context.Context, ip string) ([]string, error) {
	if ip == "93.184.216.34" {
		return []string{"mail.example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubDNS) LookupCNAME(_ context.Context, _ string) (string, error) { return "", ms.ErrNoRecord }
func (s *stubDNS) HasDNSSEC(_ context.Context, _ string) (bool, error)     { return true, nil }

func setupUI(t *testing.T) http.Handler {
	t.Helper()
	cfg := config.Default()
	cfg.Auth.JWTSecret = "ui-test-jwt-secret-minimum-32-chars"
	scanner, err := ms.New(
		ms.WithTimeout(2*time.Second),
		ms.WithCustomResolver(&stubDNS{}),
		ms.WithDNSBLs(nil),
	)
	if err != nil {
		t.Fatalf("ms.New: %v", err)
	}
	t.Cleanup(func() { _ = scanner.Close() })

	store := memory.NewStore()
	jwtMgr, err := auth.NewJWTManager(cfg.Auth.JWTSecret, cfg.Auth.JWTIssuer, 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewJWTManager: %v", err)
	}

	h, err := NewHandler(cfg, scanner, store, jwtMgr)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	r := chi.NewRouter()
	h.Mount(r)
	return r
}

func TestUI_FullFlowCSRFAndXSS(t *testing.T) {
	router := setupUI(t)

	// 1. Unauthenticated /dashboard redirects to /login
	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login, got %d %s", rec.Code, rec.Header().Get("Location"))
	}

	// 2. Fetch /register to get CSRF cookie
	req = httptest.NewRequest(http.MethodGet, "/register", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /register failed: %d", rec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatalf("expected ms_csrf cookie on GET /register")
	}

	// 3. POST /register without CSRF must fail with 403
	form := url.Values{"name": {"Alice"}, "email": {"alice@example.com"}, "password": {"password1234"}}
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", rec.Code)
	}

	// 4. POST /register with valid CSRF succeeds and sets session cookie
	form.Set("_csrf", csrfCookie.Value)
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("expected redirect to /dashboard after register, got %d body=%s", rec.Code, rec.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("expected HttpOnly ms_session cookie")
	}

	addAuth := func(r *http.Request) {
		r.AddCookie(csrfCookie)
		r.AddCookie(sessCookie)
		r.Header.Set(csrfHeaderName, csrfCookie.Value)
	}

	// 5. Render all main pages
	for _, path := range []string{"/dashboard", "/email", "/domain", "/ip", "/monitoring", "/dmarc", "/threats", "/settings", "/static/css/app.css", "/static/js/app.js"} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		addAuth(req)
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s failed: %d", path, rec.Code)
		}
	}

	// 6. HTMX Email Check + XSS escaping test
	xssForm := url.Values{"email": {"<script>alert(1)</script>@example.com"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/email/check", strings.NewReader(xssForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
		t.Fatalf("XSS payload was not escaped or check failed: code=%d", rec.Code)
	}

	// 7. HTMX Domain Analyze
	domForm := url.Values{"domain": {"example.com"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/domain/analyze", strings.NewReader(domForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v=spf1 -all") {
		t.Fatalf("domain analyze partial failed: %d", rec.Code)
	}

	// 8. HTMX IP Check
	ipForm := url.Values{"ip": {"93.184.216.34"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/ip/check", strings.NewReader(ipForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "mail.example.com") {
		t.Fatalf("ip check partial failed: %d", rec.Code)
	}

	// 9. HTMX Monitoring Add
	monForm := url.Values{"domain": {"example.com"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/monitoring/domains", strings.NewReader(monForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "example.com") {
		t.Fatalf("monitoring add failed: %d", rec.Code)
	}

	// 10. HTMX DMARC XML Upload
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	fw, _ := mw.CreateFormFile("report", "report.xml")
	_, _ = fw.Write([]byte(`<feedback><report_metadata><org_name>TestOrg</org_name><report_id>1</report_id><date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>reject</p><pct>100</pct></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>10</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record></feedback>`))
	_ = mw.Close()
	req = httptest.NewRequest(http.MethodPost, "/ui/dmarc/parse", &mp)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "TestOrg") {
		t.Fatalf("dmarc parse partial failed: %d %s", rec.Code, rec.Body.String())
	}

	// 11. HTMX Lookalike Generator
	lkForm := url.Values{"domain": {"example.com"}, "check_dns": {"true"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/threats/lookalike", strings.NewReader(lkForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "exmple.com") {
		t.Fatalf("lookalike partial failed: %d", rec.Code)
	}

	// 12. HTMX Settings Create API Key
	keyForm := url.Values{"name": {"ui-key"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/settings/apikeys", strings.NewReader(keyForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ms_live_") {
		t.Fatalf("settings apikey create failed: %d %s", rec.Code, rec.Body.String())
	}

	// 13. Verify uploaded DMARC report is persisted in /dmarc history
	req = httptest.NewRequest(http.MethodGet, "/dmarc", nil)
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "TestOrg") {
		t.Fatalf("dmarc history page missing uploaded report: %d", rec.Code)
	}
}

func TestUI_AlertChannelsAndAlertAck(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.JWTSecret = "ui-test-jwt-secret-minimum-32-chars"
	scanner, err := ms.New(ms.WithTimeout(2*time.Second), ms.WithCustomResolver(&stubDNS{}), ms.WithDNSBLs(nil))
	if err != nil {
		t.Fatalf("ms.New: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	store := memory.NewStore()
	jwtMgr, err := auth.NewJWTManager(cfg.Auth.JWTSecret, cfg.Auth.JWTIssuer, 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewJWTManager: %v", err)
	}
	h, err := NewHandler(cfg, scanner, store, jwtMgr)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	router := chi.NewRouter()
	h.Mount(router)

	// Fetch /register to get CSRF cookie
	req := httptest.NewRequest(http.MethodGet, "/register", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}

	// Register
	form := url.Values{
		"name":     {"OpsUser"},
		"email":    {"ops@example.com"},
		"password": {"password1234"},
		"_csrf":    {csrfCookie.Value},
	}
	req = httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			sessCookie = c
		}
	}
	claims, err := jwtMgr.Parse(sessCookie.Value)
	if err != nil {
		t.Fatalf("verify session jwt: %v", err)
	}

	addAuth := func(r *http.Request) {
		r.AddCookie(csrfCookie)
		r.AddCookie(sessCookie)
		r.Header.Set(csrfHeaderName, csrfCookie.Value)
	}

	// 1. Create alert channel via HTMX
	chForm := url.Values{"name": {"Slack Ops"}, "type": {"slack"}, "url": {"https://hooks.slack.com/services/T/B/X"}}
	req = httptest.NewRequest(http.MethodPost, "/ui/settings/channels", strings.NewReader(chForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Slack Ops") {
		t.Fatalf("create channel failed: %d %s", rec.Code, rec.Body.String())
	}

	channels, err := store.ListAlertChannels(context.Background(), claims.OrgID)
	if err != nil || len(channels) != 1 {
		t.Fatalf("expected 1 stored channel, got %d err=%v", len(channels), err)
	}

	// 2. Delete alert channel via HTMX
	req = httptest.NewRequest(http.MethodDelete, "/ui/settings/channels/"+channels[0].ID, nil)
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Slack Ops") {
		t.Fatalf("delete channel failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Seed an alert and acknowledge it via HTMX
	alert := &storage.Alert{
		OrgID:    claims.OrgID,
		Severity: "high",
		Message:  "DMARC policy downgraded on example.com",
		Status:   "sent",
	}
	if err := store.SaveAlert(context.Background(), alert); err != nil {
		t.Fatalf("SaveAlert failed: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/ui/monitoring/alerts/"+alert.ID+"/ack", nil)
	addAuth(req)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acknowledged") {
		t.Fatalf("alert ack failed: %d %s", rec.Code, rec.Body.String())
	}
}
