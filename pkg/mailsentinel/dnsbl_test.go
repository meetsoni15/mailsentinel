package mailsentinel

import (
	"context"
	"net"
	"testing"
	"time"
)

type mockRDAPClient struct {
	dom map[string]*RDAPInfo
	ip  map[string]*IPNetworkInfo
}

func (m *mockRDAPClient) LookupDomain(_ context.Context, domain string) (*RDAPInfo, error) {
	if v, ok := m.dom[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockRDAPClient) LookupIP(_ context.Context, ip string) (*IPNetworkInfo, error) {
	if v, ok := m.ip[ip]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func TestReverseIPForDNSBL(t *testing.T) {
	v4, err := reverseIPForDNSBL("192.0.2.45")
	if err != nil || v4 != "45.2.0.192" {
		t.Errorf("v4 reverse = %q, err=%v", v4, err)
	}

	v6, err := reverseIPForDNSBL("2001:db8::1")
	wantV6 := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
	if err != nil || v6 != wantV6 {
		t.Errorf("v6 reverse = %q, want %q, err=%v", v6, wantV6, err)
	}
}

func TestCheckIP_DNSBLClassificationAndRDAP(t *testing.T) {
	res := newMockDNSResolver()
	// 192.0.2.50 -> 50.2.0.192
	res.ptr["192.0.2.50"] = []string{"mail.example.com"}
	res.a["mail.example.com"] = []string{"192.0.2.50"}
	// Listed on zen.spamhaus.org (real listing) and spamcop (policy block code should be ignored!)
	res.a["50.2.0.192.zen.spamhaus.org"] = []string{"127.0.0.2"}
	res.a["50.2.0.192.bl.spamcop.net"] = []string{"127.255.255.254"}

	// 198.51.100.77 -> 77.100.51.198 (listed on two DNSBLs + provider finding -> confirmed malicious)
	res.ptr["198.51.100.77"] = []string{"bad.example.com"}
	res.a["bad.example.com"] = []string{"198.51.100.77"}
	res.a["77.100.51.198.zen.spamhaus.org"] = []string{"127.0.0.2"}
	res.a["77.100.51.198.bl.spamcop.net"] = []string{"127.0.0.2"}

	rdap := &mockRDAPClient{
		ip: map[string]*IPNetworkInfo{
			"192.0.2.50": {
				IP:          "192.0.2.50",
				Country:     "US",
				NetworkCIDR: "192.0.2.0/24",
				ASN:         &ASNInfo{Number: 64512, Name: "Example ASN"},
			},
		},
	}

	prov := &mockProvider{
		name:      "abuse-mock",
		available: true,
		findings: []Finding{{
			ID:         "high_abuse",
			Severity:   SeverityHigh,
			Confidence: 0.9,
			Title:      "Confirmed abuse",
		}},
	}

	scanner, err := New(
		WithTimeout(2*time.Second),
		WithCustomResolver(res),
		WithRDAPClient(rdap),
		WithDNSBLs([]DNSBLConfig{
			{Name: "Spamhaus ZEN", Zone: "zen.spamhaus.org"},
			{Name: "SpamCop", Zone: "bl.spamcop.net"},
		}),
		WithProviders(prov),
		WithReputationChecks(true),
	)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()
	ctx := context.Background()

	t.Run("single listing with policy error ignored", func(t *testing.T) {
		// Without provider finding for clean classification check, use a scanner without provider
		sNoProv, _ := New(
			WithCustomResolver(res),
			WithRDAPClient(rdap),
			WithDNSBLs([]DNSBLConfig{
				{Name: "Spamhaus ZEN", Zone: "zen.spamhaus.org"},
				{Name: "SpamCop", Zone: "bl.spamcop.net"},
			}),
		)
		defer func() { _ = sNoProv.Close() }()

		out, err := sNoProv.CheckIP(ctx, "192.0.2.50")
		if err != nil {
			t.Fatalf("CheckIP failed: %v", err)
		}
		if out.BlacklistCount != 1 {
			t.Errorf("expected BlacklistCount=1 (ignoring 127.255.255.254), got %d", out.BlacklistCount)
		}
		if out.Classification != IPClassListed {
			t.Errorf("expected IPClassListed for single DNSBL hit, got %s", out.Classification)
		}
		if out.ASN == nil || out.ASN.Number != 64512 {
			t.Errorf("expected ASN 64512 from RDAP, got %+v", out.ASN)
		}
	})

	t.Run("multi dnsbl and provider finding yields confirmed_malicious", func(t *testing.T) {
		out, err := scanner.CheckIP(ctx, "198.51.100.77")
		if err != nil {
			t.Fatalf("CheckIP failed: %v", err)
		}
		if out.BlacklistCount != 2 || out.Classification != IPClassConfirmedMalicious {
			t.Errorf("expected confirmed_malicious with 2 DNSBL hits, got class=%s count=%d", out.Classification, out.BlacklistCount)
		}
	})
}

func TestCheckDomain_NewlyRegisteredRDAP(t *testing.T) {
	res := newMockDNSResolver()
	res.a["fresh.example.com"] = []string{"192.0.2.20"}
	res.ns["fresh.example.com"] = []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}}

	regDate := time.Now().UTC().Add(-10 * 24 * time.Hour)
	rdap := &mockRDAPClient{
		dom: map[string]*RDAPInfo{
			"fresh.example.com": {
				DomainName:       "fresh.example.com",
				RegistrarName:    "Fresh Registrar",
				RegistrationDate: &regDate,
				DomainAgeDays:    10,
			},
		},
	}

	scanner, err := New(WithCustomResolver(res), WithRDAPClient(rdap))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	out, err := scanner.CheckDomain(context.Background(), "fresh.example.com")
	if err != nil {
		t.Fatalf("CheckDomain failed: %v", err)
	}
	if out.RDAP == nil || out.RDAP.DomainAgeDays != 10 {
		t.Fatalf("expected RDAP age 10, got %+v", out.RDAP)
	}
	foundNew := false
	for _, f := range out.Findings {
		if f.ID == "domain_newly_registered_critical" {
			foundNew = true
		}
	}
	if !foundNew {
		t.Errorf("expected newly registered domain finding, got %+v", out.Findings)
	}
}
