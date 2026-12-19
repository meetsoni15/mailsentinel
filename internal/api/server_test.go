package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type testResolver struct{}

func (r *testResolver) LookupA(_ context.Context, d string) ([]string, error) {
	if d == "example.com" || d == "mail.example.com" {
		return []string{"93.184.216.34"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupMX(_ context.Context, d string) ([]*net.MX, error) {
	if d == "example.com" {
		return []*net.MX{{Host: "mail.example.com", Pref: 10}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupNS(_ context.Context, d string) ([]*net.NS, error) {
	if d == "example.com" {
		return []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupTXT(_ context.Context, d string) ([]string, error) {
	switch d {
	case "example.com":
		return []string{"v=spf1 -all"}, nil
	case "_dmarc.example.com":
		return []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupPTR(_ context.Context, ip string) ([]string, error) {
	if ip == "93.184.216.34" {
		return []string{"mail.example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *testResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", ms.ErrNoRecord
}
func (r *testResolver) HasDNSSEC(_ context.Context, _ string) (bool, error) { return true, nil }

func newTestServer(t *testing.T, checksRate int) (*Server, *memory.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Auth.JWTSecret = "test-jwt-secret-minimum-32-chars-ok"
	cfg.Auth.HMACHashSecret = "test-hmac-secret-minimum-32-chars!"
	if checksRate > 0 {
		cfg.RateLimit.ChecksPerMin = checksRate
	}

	scanner, err := ms.New(
		ms.WithTimeout(2*time.Second),
		ms.WithCustomResolver(&testResolver{}),
		ms.WithDNSBLs(nil),
	)
	if err != nil {
		t.Fatalf("ms.New failed: %v", err)
	}
	t.Cleanup(func() { _ = scanner.Close() })

	store := memory.NewStore()
	jwtMgr, err := auth.NewJWTManager(cfg.Auth.JWTSecret, cfg.Auth.JWTIssuer, 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewJWTManager failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(cfg, scanner, store, jwtMgr, WithLogger(logger))
	return srv, store
}

func doReq(t *testing.T, h http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPI_EndToEndFlow(t *testing.T) {
	srv, _ := newTestServer(t, 100)
	h := srv.Router()

	// 1. Health & security headers
	rec := doReq(t, h, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Request-ID") == "" {
		t.Fatalf("health/headers check failed: code=%d headers=%v", rec.Code, rec.Header())
	}

	// 2. Ready probe
	rec = doReq(t, h, http.MethodGet, "/api/v1/ready", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ready probe failed: %d", rec.Code)
	}

	// 3. Unauthenticated request rejected
	rec = doReq(t, h, http.MethodPost, "/api/v1/email/check", map[string]string{"email": "a@example.com"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 4. Register user & org
	rec = doReq(t, h, http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "strong-password-123",
		"name":     "Alice",
		"org_name": "Acme Sec",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		AccessToken  string `json:"access_token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)
	jwtHeaders := map[string]string{"Authorization": "Bearer " + regResp.AccessToken}

	// 5. Login
	rec = doReq(t, h, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "strong-password-123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", rec.Code)
	}

	// 6. Create API Key
	rec = doReq(t, h, http.MethodPost, "/api/v1/orgs/"+regResp.Organization.ID+"/apikeys", map[string]any{
		"name": "ci-runner",
	}, jwtHeaders)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		Token  string `json:"token"`
		APIKey struct {
			ID string `json:"id"`
		} `json:"api_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	apiHeaders := map[string]string{"X-API-Key": keyResp.Token}

	// 7. Email check privacy: default does not persist; save_history stores HMAC hash only
	rec = doReq(t, h, http.MethodPost, "/api/v1/email/check", map[string]any{
		"email":        "user@example.com",
		"save_history": true,
	}, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("email check failed: %d %s", rec.Code, rec.Body.String())
	}
	var emailCheckResp struct {
		ResultID string              `json:"result_id"`
		Result   ms.EmailCheckResult `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &emailCheckResp)
	if emailCheckResp.ResultID == "" || !emailCheckResp.Result.Valid {
		t.Fatalf("expected stored result_id and valid email, got %+v", emailCheckResp)
	}

	// Verify stored result target is hashed (never plaintext email)
	rec = doReq(t, h, http.MethodGet, "/api/v1/results/"+emailCheckResp.ResultID, nil, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("get result failed: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"target":"user@example.com"`) {
		t.Fatalf("privacy violation: stored target contains raw email address")
	}

	// 8. Domain analyze, authentication, reputation, IP reputation
	rec = doReq(t, h, http.MethodPost, "/api/v1/domain/analyze", map[string]string{"domain": "example.com"}, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain analyze failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodPost, "/api/v1/domain/authentication", map[string]string{"domain": "example.com"}, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain auth failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/api/v1/domain/reputation", map[string]string{"domain": "example.com"}, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain reputation failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/api/v1/ip/reputation", map[string]string{"ip": "93.184.216.34"}, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("ip reputation failed: %d", rec.Code)
	}

	// 9. Monitored domains lifecycle + pagination + dashboard
	rec = doReq(t, h, http.MethodPost, "/api/v1/domains", map[string]string{"domain": "example.com"}, jwtHeaders)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create domain failed: %d %s", rec.Code, rec.Body.String())
	}
	var domCreated struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &domCreated)

	rec = doReq(t, h, http.MethodPost, "/api/v1/domains/"+domCreated.ID+"/monitor", map[string]any{
		"interval_seconds": 3600,
		"checks":           []string{"dns", "spf", "dmarc"},
	}, jwtHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable monitor failed: %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/domains?page=1&per_page=10", nil, apiHeaders)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list domains failed: code=%d total=%s", rec.Code, rec.Header().Get("X-Total-Count"))
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/domains/"+domCreated.ID+"/history", nil, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain history failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/api/v1/domains/"+domCreated.ID+"/findings", nil, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain findings failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/api/v1/dashboard/overview", nil, apiHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard overview failed: %d", rec.Code)
	}

	// 10. Org isolation: register second user/org and verify cannot read org1 domain or results
	rec = doReq(t, h, http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email":    "bob@example.org",
		"password": "strong-password-456",
		"name":     "Bob",
		"org_name": "Other Org",
	}, nil)
	var bobReg struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bobReg)
	bobHeaders := map[string]string{"Authorization": "Bearer " + bobReg.AccessToken}

	rec = doReq(t, h, http.MethodGet, "/api/v1/results/"+emailCheckResp.ResultID, nil, bobHeaders)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-org result access, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, "/api/v1/domains/"+domCreated.ID, nil, bobHeaders)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-org domain delete, got %d", rec.Code)
	}

	// 11. Idempotency replay
	idemHeaders := map[string]string{
		"Authorization":   "Bearer " + regResp.AccessToken,
		"Idempotency-Key": "idem-12345",
	}
	r1 := doReq(t, h, http.MethodPost, "/api/v1/ip/reputation", map[string]string{"ip": "93.184.216.34"}, idemHeaders)
	r2 := doReq(t, h, http.MethodPost, "/api/v1/ip/reputation", map[string]string{"ip": "93.184.216.34"}, idemHeaders)
	if r1.Code != http.StatusOK || r2.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected idempotent replay header on second call")
	}

	// 12. Revoke API key -> subsequent call must fail with 401
	rec = doReq(t, h, http.MethodDelete, "/api/v1/orgs/"+regResp.Organization.ID+"/apikeys/"+keyResp.APIKey.ID, nil, jwtHeaders)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("revoke api key failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/api/v1/domains", nil, apiHeaders)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after API key revocation, got %d", rec.Code)
	}

	// 13. Prometheus metrics endpoint
	rec = doReq(t, h, http.MethodGet, "/metrics", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "mailsentinel_http_requests_total") {
		t.Fatalf("metrics endpoint missing expected counters: %d", rec.Code)
	}
}

func TestAPI_RateLimiting(t *testing.T) {
	srv, _ := newTestServer(t, 2)
	fixed := time.Date(2026, 12, 19, 12, 0, 30, 0, time.UTC)
	srv.rateLimiter = &memoryRateLimiter{
		buckets: make(map[string]rlBucket),
		nowFn:   func() time.Time { return fixed },
	}
	h := srv.Router()

	rec := doReq(t, h, http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email":    "rl@example.com",
		"password": "strong-password-123",
		"name":     "RL",
	}, nil)
	var reg struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &reg)
	hdrs := map[string]string{"Authorization": "Bearer " + reg.AccessToken}

	r1 := doReq(t, h, http.MethodGet, "/api/v1/domains", nil, hdrs)
	r2 := doReq(t, h, http.MethodGet, "/api/v1/domains", nil, hdrs)
	r3 := doReq(t, h, http.MethodGet, "/api/v1/domains", nil, hdrs)
	if r1.Code != http.StatusOK || r2.Code != http.StatusOK || r3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 200, 200, 429; got %d, %d, %d", r1.Code, r2.Code, r3.Code)
	}
}

func TestAPI_MonitoringAlertChannelsAndDMARC(t *testing.T) {
	srv, store := newTestServer(t, 100)
	h := srv.Router()

	// Register user & org
	rec := doReq(t, h, http.MethodPost, "/api/v1/auth/register", map[string]string{
		"email":    "ops@example.com",
		"password": "strong-password-123",
		"name":     "Ops",
		"org_name": "Ops Org",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		AccessToken  string `json:"access_token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)
	hdrs := map[string]string{"Authorization": "Bearer " + regResp.AccessToken}

	// 1. Create, list, and delete alert channel
	rec = doReq(t, h, http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":   "Security Webhook",
		"type":   "webhook",
		"config": map[string]string{"url": "https://hooks.example.com/sec"},
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create alert channel failed: %d %s", rec.Code, rec.Body.String())
	}
	var ch storage.AlertChannel
	_ = json.Unmarshal(rec.Body.Bytes(), &ch)
	if ch.ID == "" {
		t.Fatalf("expected channel ID")
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/alert-channels", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Security Webhook") {
		t.Fatalf("list alert channels failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Upload and list DMARC aggregate XML report
	xmlPayload := `<feedback><report_metadata><org_name>ExampleReceiver</org_name><report_id>rpt-99</report_id><date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>reject</p><pct>100</pct></policy_published><record><row><source_ip>93.184.216.34</source_ip><count>5</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record></feedback>`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dmarc/reports", strings.NewReader(xmlPayload))
	req.Header.Set("Authorization", "Bearer "+regResp.AccessToken)
	req.Header.Set("Content-Type", "application/xml")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "ExampleReceiver") {
		t.Fatalf("upload dmarc report failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/dmarc/reports", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ExampleReceiver") {
		t.Fatalf("list dmarc reports failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Seed monitoring event & alert, list and acknowledge
	ctx := context.Background()
	_ = store.SaveMonitoringEvent(ctx, &storage.MonitoringEvent{
		OrgID:     regResp.Organization.ID,
		DomainID:  "dom-1",
		Domain:    "example.com",
		EventType: "spf_changed",
		Severity:  "high",
	})
	alert := &storage.Alert{
		OrgID:    regResp.Organization.ID,
		Severity: "high",
		Message:  "SPF record changed on example.com",
		Status:   "sent",
	}
	if err := store.SaveAlert(ctx, alert); err != nil {
		t.Fatalf("SaveAlert failed: %v", err)
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/monitoring/events", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "spf_changed") {
		t.Fatalf("list monitoring events failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/api/v1/alerts", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPF record changed") {
		t.Fatalf("list alerts failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "/api/v1/alerts/"+alert.ID+"/acknowledge", nil, hdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acknowledged") {
		t.Fatalf("acknowledge alert failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Delete alert channel
	rec = doReq(t, h, http.MethodDelete, "/api/v1/alert-channels/"+ch.ID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete alert channel failed: %d %s", rec.Code, rec.Body.String())
	}
}
