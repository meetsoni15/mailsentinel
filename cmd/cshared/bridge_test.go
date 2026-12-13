package main

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"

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

func TestBridgeLifecycleAndConcurrency(t *testing.T) {
	reg := &registry{}

	if _, err := reg.newScanner("{bad json"); err == nil {
		t.Fatal("expected error for malformed config json")
	}

	id, err := reg.newScanner(`{"timeout_ms":2000,"concurrency":4,"dnsbl_zones":[]}`, ms.WithCustomResolver(&stubDNS{}))
	if err != nil || id == 0 {
		t.Fatalf("newScanner failed: id=%d err=%v", id, err)
	}

	// Verify concurrent checks on the same handle
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := reg.runCheck(id, func(ctx context.Context, s *ms.Scanner) (any, error) {
				return s.CheckEmail(ctx, "hello@example.com")
			})
			var env struct {
				OK   bool `json:"ok"`
				Data struct {
					SyntaxValid bool `json:"syntax_valid"`
					Valid       bool `json:"valid"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || !env.Data.SyntaxValid || !env.Data.Valid {
				t.Errorf("unexpected check output: %s err=%v", out, err)
			}
		}()
	}
	wg.Wait()

	// Free handle and ensure subsequent calls return INVALID_HANDLE JSON error
	reg.freeScanner(id)
	out := reg.runCheck(id, func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckDomain(ctx, "example.com")
	})
	var errEnv envelope
	if err := json.Unmarshal([]byte(out), &errEnv); err != nil || errEnv.OK || errEnv.Error == nil || errEnv.Error.Code != "INVALID_HANDLE" {
		t.Fatalf("expected INVALID_HANDLE envelope after free, got: %s", out)
	}
}
