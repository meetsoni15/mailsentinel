package mailsentinel

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestScannerLifecycleAndConcurrency(t *testing.T) {
	res := newMockDNSResolver()
	res.mx["example.com"] = []*net.MX{{Host: "mail.example.com", Pref: 10}}
	res.a["example.com"] = []string{"93.184.216.34"}
	res.a["mail.example.com"] = []string{"93.184.216.34"}
	res.ns["example.com"] = []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}}
	res.txt["example.com"] = []string{"v=spf1 -all"}
	res.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"}

	cache := newMockCache()
	storage := &mockStorage{}
	provider := &mockProvider{name: "test-intel", available: true}

	scanner, err := New(
		WithTimeout(5*time.Second),
		WithCustomResolver(res),
		WithCache(cache),
		WithStorage(storage),
		WithProviders(provider),
		WithReputationChecks(true),
		WithConcurrency(5),
	)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	// Concurrent checks to verify thread safety under -race
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := scanner.CheckEmail(ctx, "user@example.com"); err != nil {
				t.Errorf("CheckEmail error: %v", err)
			}
			if _, err := scanner.AnalyzeDomain(ctx, "example.com"); err != nil {
				t.Errorf("AnalyzeDomain error: %v", err)
			}
		}()
	}
	wg.Wait()

	if cache.sets == 0 || cache.gets == 0 {
		t.Errorf("expected cache backend to be exercised, gets=%d sets=%d", cache.gets, cache.sets)
	}
	if len(storage.emails) == 0 || len(storage.domains) == 0 {
		t.Errorf("expected storage backend to record checks, emails=%d domains=%d", len(storage.emails), len(storage.domains))
	}

	if err := scanner.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if _, err := scanner.CheckEmail(ctx, "user@example.com"); err != ErrScannerClosed {
		t.Errorf("expected ErrScannerClosed after Close(), got %v", err)
	}
}

func TestScanner_CheckIPAndMX(t *testing.T) {
	res := newMockDNSResolver()
	res.ptr["192.0.2.10"] = []string{"mail.example.com"}
	res.a["mail.example.com"] = []string{"192.0.2.10"}

	res.ptr["198.51.100.5"] = []string{"mismatch.example.com"}
	res.a["mismatch.example.com"] = []string{"198.51.100.99"}

	res.mx["example.com"] = []*net.MX{{Host: "mail.example.com", Pref: 10}}

	scanner, err := New(WithTimeout(2*time.Second), WithCustomResolver(res))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()
	ctx := context.Background()

	t.Run("valid fcrdns", func(t *testing.T) {
		out, err := scanner.CheckIP(ctx, "192.0.2.10")
		if err != nil {
			t.Fatalf("CheckIP failed: %v", err)
		}
		if !out.FCrDNS || out.Version != 4 || out.Score.Value != 100 {
			t.Errorf("expected FCrDNS pass, got %+v", out)
		}
	})

	t.Run("fcrdns mismatch", func(t *testing.T) {
		out, err := scanner.CheckIP(ctx, "198.51.100.5")
		if err != nil {
			t.Fatalf("CheckIP failed: %v", err)
		}
		if out.FCrDNS || out.Score.Value >= 100 {
			t.Errorf("expected FCrDNS failure penalty, got %+v", out)
		}
	})

	t.Run("invalid ip", func(t *testing.T) {
		_, err := scanner.CheckIP(ctx, "not-an-ip")
		if err != ErrInvalidIP {
			t.Errorf("expected ErrInvalidIP, got %v", err)
		}
	})

	t.Run("mx check", func(t *testing.T) {
		out, err := scanner.CheckMX(ctx, "example.com")
		if err != nil {
			t.Fatalf("CheckMX failed: %v", err)
		}
		if !out.HasMX || len(out.Records) != 1 || len(out.Records[0].IPs) != 1 {
			t.Errorf("unexpected MX result: %+v", out)
		}
	})
}
