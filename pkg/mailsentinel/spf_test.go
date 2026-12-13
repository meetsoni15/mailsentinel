package mailsentinel

import (
	"context"
	"testing"
	"time"
)

func TestParseSPFRecord(t *testing.T) {
	record := "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.com a:mail.example.com/24 ~all"
	mechs, redirect, exp, findings := parseSPFRecord(record)

	if redirect != "" || exp != "" {
		t.Errorf("unexpected modifier: redirect=%q exp=%q", redirect, exp)
	}
	if len(findings) > 0 {
		t.Errorf("unexpected findings: %v", findings)
	}
	if len(mechs) != 5 {
		t.Fatalf("expected 5 mechanisms, got %d", len(mechs))
	}

	if mechs[0].Type != SPFMechIP4 || mechs[0].Value != "192.0.2.0" || mechs[0].PrefixLen != 24 {
		t.Errorf("mech 0 mismatch: %+v", mechs[0])
	}
	if mechs[1].Type != SPFMechIP6 || mechs[1].Value != "2001:db8::" || mechs[1].PrefixLen != 32 {
		t.Errorf("mech 1 mismatch: %+v", mechs[1])
	}
	if mechs[2].Type != SPFMechInclude || mechs[2].Value != "_spf.example.com" {
		t.Errorf("mech 2 mismatch: %+v", mechs[2])
	}
	if mechs[3].Type != SPFMechA || mechs[3].Value != "mail.example.com" || mechs[3].PrefixLen != 24 {
		t.Errorf("mech 3 mismatch: %+v", mechs[3])
	}
	if mechs[4].Type != SPFMechAll || mechs[4].Qualifier != SPFSoftFail {
		t.Errorf("mech 4 mismatch: %+v", mechs[4])
	}
}

func TestAnalyzeSPF_RecursiveAndEdgeCases(t *testing.T) {
	res := newMockDNSResolver()
	res.txt["good.example.com"] = []string{"v=spf1 ip4:198.51.100.0/24 include:inc1.example.com -all"}
	res.txt["inc1.example.com"] = []string{"v=spf1 include:inc2.example.com a -all"}
	res.txt["inc2.example.com"] = []string{"v=spf1 mx -all"}

	res.txt["loop.example.com"] = []string{"v=spf1 include:loop2.example.com -all"}
	res.txt["loop2.example.com"] = []string{"v=spf1 include:loop.example.com -all"}

	res.txt["permissive.example.com"] = []string{"v=spf1 ptr +all"}
	res.txt["duplicate.example.com"] = []string{
		"v=spf1 ip4:192.0.2.1 -all",
		"v=spf1 ip4:198.51.100.1 -all",
	}

	scanner, err := New(WithTimeout(2*time.Second), WithCustomResolver(res))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()
	ctx := context.Background()

	t.Run("recursive include chain", func(t *testing.T) {
		out, err := scanner.CheckSPF(ctx, "good.example.com")
		if err != nil {
			t.Fatalf("CheckSPF failed: %v", err)
		}
		if !out.Valid || out.DNSLookups != 4 {
			t.Errorf("expected valid with 4 recursive lookups (inc1+inc2+a+mx), got valid=%v lookups=%d", out.Valid, out.DNSLookups)
		}
		if len(out.Includes) != 2 {
			t.Errorf("expected 2 resolved includes, got %d", len(out.Includes))
		}
	})

	t.Run("include loop detection", func(t *testing.T) {
		out, err := scanner.CheckSPF(ctx, "loop.example.com")
		if err != nil {
			t.Fatalf("CheckSPF failed: %v", err)
		}
		foundLoop := false
		for _, f := range out.Findings {
			if f.ID == "spf_include_loop" {
				foundLoop = true
			}
		}
		if !foundLoop {
			t.Errorf("expected spf_include_loop finding, got %+v", out.Findings)
		}
	})

	t.Run("pass all and deprecated ptr", func(t *testing.T) {
		out, err := scanner.CheckSPF(ctx, "permissive.example.com")
		if err != nil {
			t.Fatalf("CheckSPF failed: %v", err)
		}
		if out.Score.Value > 50 {
			t.Errorf("expected low score for +all and ptr, got %.0f", out.Score.Value)
		}
	})

	t.Run("duplicate spf records", func(t *testing.T) {
		out, err := scanner.CheckSPF(ctx, "duplicate.example.com")
		if err != nil {
			t.Fatalf("CheckSPF failed: %v", err)
		}
		foundDup := false
		for _, f := range out.Findings {
			if f.ID == "spf_multiple_records" {
				foundDup = true
			}
		}
		if !foundDup {
			t.Errorf("expected spf_multiple_records finding")
		}
	})
}

func FuzzParseSPFRecord(f *testing.F) {
	f.Add("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com ~all")
	f.Add("v=spf1 redirect=_spf.example.org")
	f.Add("v=spf1 +all")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		_, _, _, _ = parseSPFRecord(input)
	})
}
