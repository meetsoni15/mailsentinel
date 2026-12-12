package rdap

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type handlerTransport struct {
	handler http.Handler
}

func (t *handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.Body == nil {
		resp.Body = io.NopCloser(nil)
	}
	return resp, nil
}

func TestRDAPClient_LookupDomainAndIP(t *testing.T) {
	const baseURL = "https://rdap.mock.test"

	mux := http.NewServeMux()
	mux.HandleFunc("/dns.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"services": [[["com"], ["` + baseURL + `"]]]}`))
	})
	mux.HandleFunc("/ipv4.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"services": [[["192.0.2.0/24"], ["` + baseURL + `"]]]}`))
	})
	mux.HandleFunc("/domain/example.com", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"ldhName": "EXAMPLE.COM",
			"status": ["client transfer prohibited"],
			"nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}, {"ldhName": "NS2.EXAMPLE.COM"}],
			"secureDNS": {"delegationSigned": true},
			"events": [
				{"eventAction": "registration", "eventDate": "2020-01-15T12:00:00Z"},
				{"eventAction": "expiration", "eventDate": "2030-01-15T12:00:00Z"}
			],
			"entities": [
				{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}
			]
		}`))
	})
	mux.HandleFunc("/ip/192.0.2.10", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"name": "TEST-NET-1",
			"country": "US",
			"cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
			"arin_originas0_originautnums": [64512],
			"entities": [
				{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting LLC"]]]}
			]
		}`))
	})

	hc := &http.Client{Transport: &handlerTransport{handler: mux}}
	client := NewClient(
		WithBootstrapURLs(baseURL+"/dns.json", baseURL+"/ipv4.json", baseURL+"/ipv6.json"),
		WithRateLimit(0),
		withHTTPClient(hc),
	)

	ctx := context.Background()

	domInfo, err := client.LookupDomain(ctx, "example.com")
	if err != nil {
		t.Fatalf("LookupDomain failed: %v", err)
	}
	if domInfo.DomainName != "example.com" || domInfo.RegistrarName != "Example Registrar Inc." || !domInfo.DNSSEC || domInfo.DomainAgeDays < 365 {
		t.Errorf("unexpected RDAP domain info: %+v", domInfo)
	}

	ipInfo, err := client.LookupIP(ctx, "192.0.2.10")
	if err != nil {
		t.Fatalf("LookupIP failed: %v", err)
	}
	if ipInfo.NetworkCIDR != "192.0.2.0/24" || ipInfo.Country != "US" || ipInfo.ASN == nil || ipInfo.ASN.Number != 64512 {
		t.Errorf("unexpected RDAP IP info: %+v", ipInfo)
	}
}

func TestSSRFGuard_BlocksPrivateIPs(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"192.168.1.10", true},
		{"169.254.169.254", true},
		{"::1", true},
		{"fe80::1", true},
		{"93.184.216.34", false},
	}

	for _, tc := range cases {
		got := isPrivateOrReservedIP(net.ParseIP(tc.ip))
		if got != tc.blocked {
			t.Errorf("isPrivateOrReservedIP(%s) = %v, want %v", tc.ip, got, tc.blocked)
		}
	}

	safeClient := newSafeHTTPClient(2*time.Second, false)
	if _, err := safeClient.Get("http://127.0.0.1:1/test"); err == nil {
		t.Fatalf("expected SSRF guard to block request to loopback address")
	}
}
