package notifications

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDispatcher_WebhookDeliveryAndDedupe(t *testing.T) {
	store := memory.NewStore()
	chCfg, _ := json.Marshal(WebhookConfig{URL: "https://hooks.mock.test/alert", Secret: "topsecret"})
	_ = store.CreateAlertChannel(context.Background(), &storage.AlertChannel{
		OrgID:   "org-1",
		Name:    "Primary Webhook",
		Type:    "webhook",
		Config:  chCfg,
		Enabled: true,
	})

	var calls atomic.Int32
	var gotSig string
	d := NewDispatcher(store, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)
	d.httpClient = &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			gotSig = req.Header.Get("X-MailSentinel-Signature")
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		}),
	}

	ev := &storage.MonitoringEvent{
		ID:         "ev-1",
		OrgID:      "org-1",
		DomainID:   "dom-1",
		Domain:     "example.com",
		EventType:  "dmarc_changed",
		Severity:   "high",
		DetectedAt: time.Now().UTC(),
	}

	d.Dispatch(context.Background(), ev, "DMARC changed to p=none")
	// Second identical event within dedupe window should be skipped
	d.Dispatch(context.Background(), ev, "DMARC changed to p=none")

	if calls.Load() != 1 {
		t.Fatalf("expected 1 webhook call due to deduplication, got %d", calls.Load())
	}
	if gotSig == "" {
		t.Errorf("expected HMAC signature header X-MailSentinel-Signature")
	}

	alerts, _ := store.ListAlerts(context.Background(), "org-1", 10)
	if len(alerts) != 1 || alerts[0].Status != "sent" {
		t.Fatalf("expected 1 sent alert stored, got %+v", alerts)
	}
}

func TestDispatcher_SSRFBlocksLoopback(t *testing.T) {
	d := NewDispatcher(memory.NewStore(), nil, time.Minute)
	if err := d.postJSON(context.Background(), "http://127.0.0.1:1/hook", "", []byte(`{}`)); err == nil {
		t.Fatalf("expected SSRF guard to block loopback webhook target")
	}
}
