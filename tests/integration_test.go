package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/meetsoni15/mailsentinel/adapters/rdap"
	"github.com/meetsoni15/mailsentinel/internal/api"
	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/notifications"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	"github.com/meetsoni15/mailsentinel/internal/storage/postgres"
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
		return []*net.NS{{Host: "ns1.example.com"}}, nil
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
func (s *stubDNS) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", ms.ErrNoRecord
}
func (s *stubDNS) HasDNSSEC(_ context.Context, _ string) (bool, error) { return true, nil }

func TestStandaloneLibraryConcurrency(t *testing.T) {
	scanner, err := ms.New(
		ms.WithTimeout(2*time.Second),
		ms.WithConcurrency(8),
		ms.WithCustomResolver(&stubDNS{}),
		ms.WithDNSBLs(nil),
	)
	if err != nil {
		t.Fatalf("ms.New: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := scanner.CheckEmail(context.Background(), "security@example.com")
			if err != nil {
				errs <- err
				return
			}
			if !res.SyntaxValid || res.Score.Value == 0 {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent CheckEmail failed: %v", err)
		}
	}
}

func doAPI(t *testing.T, h http.Handler, method, path string, body []byte, contentType string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSecurityAndIntegration(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.JWTSecret = "integration-jwt-secret-minimum-32-chars"
	cfg.Auth.HMACHashSecret = "integration-hmac-secret-minimum-32-chars"
	cfg.RateLimit.ChecksPerMin = 200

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
	srv := api.NewServer(cfg, scanner, store, jwtMgr, api.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	h := srv.Router()

	register := func(email, org string) (string, string) {
		payload, _ := json.Marshal(map[string]string{
			"email":    email,
			"password": "strong-password-1234",
			"name":     "User",
			"org_name": org,
		})
		rec := doAPI(t, h, http.MethodPost, "/api/v1/auth/register", payload, "application/json", nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", email, rec.Code, rec.Body.String())
		}
		var out struct {
			AccessToken  string `json:"access_token"`
			Organization struct {
				ID string `json:"id"`
			} `json:"organization"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.AccessToken, out.Organization.ID
	}

	tokenA, orgA := register("a@example.com", "Org A")
	tokenB, _ := register("b@example.com", "Org B")
	hdrA := map[string]string{"Authorization": "Bearer " + tokenA}
	hdrB := map[string]string{"Authorization": "Bearer " + tokenB}

	// 1. Multi-tenant isolation: Org A registers domain, Org B cannot delete it or read its findings
	domPayload, _ := json.Marshal(map[string]string{"domain": "example.com"})
	rec := doAPI(t, h, http.MethodPost, "/api/v1/domains", domPayload, "application/json", hdrA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create domain failed: %d", rec.Code)
	}
	var dom struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dom)

	rec = doAPI(t, h, http.MethodDelete, "/api/v1/domains/"+dom.ID, nil, "", hdrB)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant domain delete, got %d", rec.Code)
	}

	// 2. Scoped API key RBAC enforcement: read-only key cannot write alert channels
	keyPayload, _ := json.Marshal(map[string]any{
		"name":        "readonly",
		"permissions": []string{"domains:read", "results:read"},
	})
	rec = doAPI(t, h, http.MethodPost, "/api/v1/orgs/"+orgA+"/apikeys", keyPayload, "application/json", hdrA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scoped apikey failed: %d", rec.Code)
	}
	var keyResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)

	chPayload, _ := json.Marshal(map[string]any{
		"name":   "Unauthorized Hook",
		"type":   "webhook",
		"config": map[string]string{"url": "https://hooks.example.com/1"},
	})
	rec = doAPI(t, h, http.MethodPost, "/api/v1/alert-channels", chPayload, "application/json", map[string]string{"X-API-Key": keyResp.Token})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for scoped API key creating alert channel, got %d", rec.Code)
	}

	// 3. Body size limit enforcement (>1 MiB JSON rejected)
	oversized := append([]byte(`{"email":"`), bytes.Repeat([]byte("a"), 1<<20+64)...)
	oversized = append(oversized, []byte(`@example.com"}`)...)
	rec = doAPI(t, h, http.MethodPost, "/api/v1/email/check", oversized, "application/json", hdrA)
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 413/400 for oversized JSON body, got %d", rec.Code)
	}

	// 4. XXE entity expansion DMARC XML rejection
	xxe := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><feedback><report_metadata><org_name>&xxe;</org_name></report_metadata></feedback>`)
	rec = doAPI(t, h, http.MethodPost, "/api/v1/dmarc/reports", xxe, "application/xml", hdrA)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for XXE payload, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. SSRF private IP rejection in RDAP client and Notification Dispatcher
	rdapClient := rdap.NewClient()
	if _, err := rdapClient.LookupIP(context.Background(), "127.0.0.1"); err == nil {
		t.Fatalf("expected SSRF/private IP error from RDAP client for 127.0.0.1")
	}

	_ = store.CreateAlertChannel(context.Background(), &storage.AlertChannel{
		OrgID:   orgA,
		Name:    "Private Metadata SSRF",
		Type:    "webhook",
		Config:  json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`),
		Enabled: true,
	})
	disp := notifications.NewDispatcher(store, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)
	disp.Dispatch(context.Background(), &storage.MonitoringEvent{
		ID:        "evt-ssrf",
		OrgID:     orgA,
		DomainID:  dom.ID,
		Domain:    "example.com",
		EventType: "spf_changed",
		Severity:  "high",
	}, "SPF changed")
	alerts, err := store.ListAlerts(context.Background(), orgA, 10)
	if err != nil || len(alerts) != 1 || alerts[0].Status != "failed" {
		t.Fatalf("expected SSRF webhook alert to be recorded as failed, got alerts=%+v err=%v", alerts, err)
	}

	// 6. Privacy: default email check result does not leak raw email in stored check IDs/results if history disabled
	checkBody, _ := json.Marshal(map[string]string{"email": "private-person@example.com"})
	rec = doAPI(t, h, http.MethodPost, "/api/v1/email/check", checkBody, "application/json", hdrA)
	if rec.Code != http.StatusOK {
		t.Fatalf("email check failed: %d", rec.Code)
	}
	var checkOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &checkOut)
	if checkOut.ID != "" {
		resRec := doAPI(t, h, http.MethodGet, "/api/v1/results/"+checkOut.ID, nil, "", hdrA)
		if resRec.Code != http.StatusNotFound {
			t.Fatalf("expected email result not persisted when store_history omitted, got %d", resRec.Code)
		}
	}
}

func TestPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("MAILSENTINEL_TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("MAILSENTINEL_TEST_DATABASE_DSN not set; skipping live PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, err := postgres.NewPool(ctx, dsn, 5, 1, 5*time.Minute)
	if err != nil {
		t.Fatalf("postgres.NewPool: %v", err)
	}
	defer pool.Close()

	if err := postgres.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	store := postgres.NewStore(pool)
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("store.Ping: %v", err)
	}
}

func TestLiveDNSIntegration(t *testing.T) {
	if os.Getenv("MAILSENTINEL_TEST_LIVE_DNS") != "1" {
		t.Skip("MAILSENTINEL_TEST_LIVE_DNS != 1; skipping live DNS integration test")
	}
	scanner, err := ms.New(ms.WithTimeout(8 * time.Second))
	if err != nil {
		t.Fatalf("ms.New: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	res, err := scanner.CheckDomain(context.Background(), "iana.org")
	if err != nil {
		t.Fatalf("CheckDomain(iana.org): %v", err)
	}
	if len(res.DNS.A) == 0 && len(res.DNS.AAAA) == 0 {
		t.Fatalf("expected live A/AAAA records for iana.org")
	}
}
