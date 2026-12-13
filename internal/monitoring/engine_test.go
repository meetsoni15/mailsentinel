package monitoring

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/meetsoni15/mailsentinel/internal/notifications"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type mutableDNS struct {
	mu    sync.RWMutex
	spf   string
	dmarc string
	ns    []*net.NS
}

func (m *mutableDNS) LookupA(_ context.Context, _ string) ([]string, error) {
	return []string{"93.184.216.34"}, nil
}
func (m *mutableDNS) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (m *mutableDNS) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com", Pref: 10}}, nil
}
func (m *mutableDNS) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ns, nil
}
func (m *mutableDNS) LookupTXT(_ context.Context, domain string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if domain == "_dmarc.example.com" {
		if m.dmarc == "" {
			return nil, ms.ErrNoRecord
		}
		return []string{m.dmarc}, nil
	}
	if m.spf == "" {
		return nil, ms.ErrNoRecord
	}
	return []string{m.spf}, nil
}
func (m *mutableDNS) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (m *mutableDNS) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (m *mutableDNS) LookupPTR(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (m *mutableDNS) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", ms.ErrNoRecord
}
func (m *mutableDNS) HasDNSSEC(_ context.Context, _ string) (bool, error) { return true, nil }

func TestEngine_DetectsDNSAndAuthDrift(t *testing.T) {
	dns := &mutableDNS{
		spf:   "v=spf1 -all",
		dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
		ns:    []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}},
	}

	scanner, err := ms.New(ms.WithTimeout(2*time.Second), ms.WithCustomResolver(dns))
	if err != nil {
		t.Fatalf("ms.New: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	store := memory.NewStore()
	ctx := context.Background()

	dom := &storage.MonitoredDomain{OrgID: "org-1", Domain: "example.com"}
	_ = store.CreateDomain(ctx, dom)
	_ = store.EnableMonitoring(ctx, "org-1", dom.ID, 60, []string{"dns", "spf", "dmarc"})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	disp := notifications.NewDispatcher(store, logger, time.Minute)
	eng := NewEngine(scanner, store, disp, logger, 2)

	// Run 1: captures initial baseline snapshot
	processed, err := eng.ProcessDueJobs(ctx, 10)
	if err != nil || processed != 1 {
		t.Fatalf("first ProcessDueJobs: processed=%d err=%v", processed, err)
	}

	// Mutate DNS: weaken DMARC and change nameservers, then make job due again
	dns.mu.Lock()
	dns.dmarc = "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
	dns.ns = []*net.NS{{Host: "ns-rogue.example.net"}, {Host: "ns2.example.com"}}
	dns.mu.Unlock()

	_ = store.EnableMonitoring(ctx, "org-1", dom.ID, 60, []string{"dns", "spf", "dmarc"})
	jobs, _ := store.ListDueMonitoringJobs(ctx, time.Now().Add(time.Hour), 10)
	if len(jobs) == 0 {
		t.Fatalf("expected monitoring job")
	}
	if err := eng.RunJob(ctx, jobs[0]); err != nil {
		t.Fatalf("second RunJob failed: %v", err)
	}

	events, err := store.ListMonitoringEvents(ctx, "org-1", dom.ID, 10)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected dmarc_changed and ns_changed events, got %+v (err=%v)", events, err)
	}

	alerts, _ := store.ListAlerts(ctx, "org-1", 10)
	if len(alerts) < 2 {
		t.Fatalf("expected alerts queued for drift events, got %+v", alerts)
	}
}
