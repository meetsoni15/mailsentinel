package reputation

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func handlerClient(h http.HandlerFunc) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h(rec, req)
			return rec.Result(), nil
		}),
	}
}

type stubProvider struct {
	name      string
	available bool
	calls     atomic.Int32
	failUntil int32
	findings  []ms.Finding
}

func (p *stubProvider) Name() string    { return p.name }
func (p *stubProvider) Available() bool { return p.available }
func (p *stubProvider) RateLimit() ms.RateLimit {
	return ms.RateLimit{RequestsPerSecond: 100, BurstSize: 10}
}
func (p *stubProvider) CheckDomain(_ context.Context, _ string) ([]ms.Finding, error) {
	c := p.calls.Add(1)
	if c <= p.failUntil {
		return nil, errors.New("upstream 503")
	}
	return p.findings, nil
}
func (p *stubProvider) CheckIP(_ context.Context, _ string) ([]ms.Finding, error) {
	return p.CheckDomain(context.Background(), "")
}

func TestResilientProvider_CacheAndCircuitBreaker(t *testing.T) {
	stub := &stubProvider{
		name:      "stub",
		available: true,
		findings:  []ms.Finding{{ID: "test", Severity: ms.SeverityMedium}},
	}
	rp := WrapResilient(stub, ResilientConfig{
		CacheTTL:         time.Minute,
		MaxRetries:       0,
		FailureThreshold: 2,
		Cooldown:         50 * time.Millisecond,
	})

	ctx := context.Background()
	f1, err := rp.CheckDomain(ctx, "example.com")
	if err != nil || len(f1) != 1 {
		t.Fatalf("first CheckDomain failed: %v", err)
	}
	f2, err := rp.CheckDomain(ctx, "example.com")
	if err != nil || len(f2) != 1 {
		t.Fatalf("cached CheckDomain failed: %v", err)
	}
	if stub.calls.Load() != 1 {
		t.Errorf("expected 1 upstream call due to caching, got %d", stub.calls.Load())
	}

	stub.failUntil = 10
	_, _ = rp.CheckDomain(ctx, "fail1.example.com")
	_, _ = rp.CheckDomain(ctx, "fail2.example.com")
	if rp.Available() {
		t.Fatalf("expected circuit breaker to open after 2 failures")
	}

	time.Sleep(60 * time.Millisecond)
	if !rp.Available() {
		t.Fatalf("expected circuit breaker to become half-open after cooldown")
	}
}

func TestHTTPAdapters_MockHandlers(t *testing.T) {
	ctx := context.Background()

	t.Run("abuseipdb", func(t *testing.T) {
		p := NewAbuseIPDB("secret-key", 2*time.Second)
		p.baseURL = "https://abuseipdb.mock.test"
		p.httpClient = handlerClient(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Key") != "secret-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":85,"totalReports":12,"isp":"Example ISP","isTor":true}}`))
		})

		findings, err := p.CheckIP(ctx, "192.0.2.5")
		if err != nil || len(findings) != 2 {
			t.Fatalf("expected 2 findings (tor + abuse), got %v, err=%v", findings, err)
		}
	})

	t.Run("virustotal", func(t *testing.T) {
		p := NewVirusTotal("vt-key", 2*time.Second)
		p.baseURL = "https://vt.mock.test"
		p.httpClient = handlerClient(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("x-apikey") != "vt-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":4,"suspicious":1,"harmless":70}}}}`))
		})

		findings, err := p.CheckDomain(ctx, "bad.example.com")
		if err != nil || len(findings) != 1 || findings[0].Severity != ms.SeverityCritical {
			t.Fatalf("expected critical VirusTotal finding, got %+v, err=%v", findings, err)
		}
	})

	t.Run("google safebrowsing", func(t *testing.T) {
		p := NewSafeBrowsing("gsb-key", 2*time.Second)
		p.baseURL = "https://gsb.mock.test"
		p.httpClient = handlerClient(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"matches":[{"threatType":"SOCIAL_ENGINEERING"}]}`))
		})

		findings, err := p.CheckDomain(ctx, "phish.example.com")
		if err != nil || len(findings) != 1 || findings[0].Severity != ms.SeverityCritical {
			t.Fatalf("expected Safe Browsing finding, got %+v, err=%v", findings, err)
		}
	})

	t.Run("urlhaus", func(t *testing.T) {
		p := NewURLhaus("", 2*time.Second)
		p.baseURL = "https://urlhaus.mock.test"
		p.httpClient = handlerClient(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"query_status":"ok","url_count":3}`))
		})

		findings, err := p.CheckDomain(ctx, "malware.example.com")
		if err != nil || len(findings) != 1 {
			t.Fatalf("expected URLhaus finding, got %+v, err=%v", findings, err)
		}
	})

	t.Run("openphish", func(t *testing.T) {
		p := NewOpenPhish("https://openphish.mock.test/feed.txt", 2*time.Second)
		p.httpClient = handlerClient(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("https://phish.example.com/login\nhttps://other.example.org/\n"))
		})

		findings, err := p.CheckDomain(ctx, "phish.example.com")
		if err != nil || len(findings) != 1 {
			t.Fatalf("expected OpenPhish finding, got %+v, err=%v", findings, err)
		}
	})

	t.Run("unconfigured provider returns unavailable", func(t *testing.T) {
		p := NewVirusTotal("", 2*time.Second)
		if p.Available() {
			t.Fatalf("expected Available() == false when API key is empty")
		}
		_, err := p.CheckDomain(ctx, "example.com")
		if !errors.Is(err, ms.ErrProviderUnavailable) {
			t.Fatalf("expected ErrProviderUnavailable, got %v", err)
		}
	})
}

type mockDNS struct{}

func (m *mockDNS) LookupA(_ context.Context, domain string) ([]string, error) {
	if domain == "listed.example.com.mykey.dbl.dq.spamhaus.net" {
		return []string{"127.0.1.2"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupPTR(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (m *mockDNS) LookupCNAME(_ context.Context, _ string) (string, error) { return "", ms.ErrNoRecord }
func (m *mockDNS) HasDNSSEC(_ context.Context, _ string) (bool, error)     { return false, nil }

func TestSpamhausDQS(t *testing.T) {
	p := NewSpamhausDQS("mykey", &mockDNS{})
	findings, err := p.CheckDomain(context.Background(), "listed.example.com")
	if err != nil || len(findings) != 1 {
		t.Fatalf("expected Spamhaus DQS finding, got %+v, err=%v", findings, err)
	}
}
