package mailsentinel

import (
	"context"
	"testing"
	"time"
)

func TestAnalyzeDMARC(t *testing.T) {
	res := newMockDNSResolver()
	res.txt["_dmarc.strict.example.com"] = []string{"v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; rua=mailto:dmarc@example.com"}
	res.txt["_dmarc.monitor.example.com"] = []string{"v=DMARC1; p=none; pct=50; rua=https://invalid.example.com"}
	res.txt["_dmarc.dup.example.com"] = []string{
		"v=DMARC1; p=none; rua=mailto:a@example.com",
		"v=DMARC1; p=reject; rua=mailto:b@example.com",
	}

	scanner, err := New(WithTimeout(2*time.Second), WithCustomResolver(res))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()
	ctx := context.Background()

	t.Run("strict reject policy", func(t *testing.T) {
		out, err := scanner.CheckDMARC(ctx, "strict.example.com")
		if err != nil {
			t.Fatalf("CheckDMARC failed: %v", err)
		}
		if !out.Valid || out.Policy != DMARCPolicyReject || out.DKIMAlignment != DMARCAlignmentStrict || out.Score.Value != 100 {
			t.Errorf("unexpected strict DMARC result: %+v", out)
		}
	})

	t.Run("monitoring policy with partial pct and bad rua", func(t *testing.T) {
		out, err := scanner.CheckDMARC(ctx, "monitor.example.com")
		if err != nil {
			t.Fatalf("CheckDMARC failed: %v", err)
		}
		if out.Policy != DMARCPolicyNone || out.Percentage != 50 {
			t.Errorf("unexpected monitor DMARC values: policy=%s pct=%d", out.Policy, out.Percentage)
		}
		if out.Score.Value >= 80 {
			t.Errorf("expected deductions for p=none, pct<100, invalid rua, got %.0f", out.Score.Value)
		}
	})

	t.Run("duplicate dmarc records", func(t *testing.T) {
		out, err := scanner.CheckDMARC(ctx, "dup.example.com")
		if err != nil {
			t.Fatalf("CheckDMARC failed: %v", err)
		}
		foundDup := false
		for _, f := range out.Findings {
			if f.ID == "dmarc_multiple_records" {
				foundDup = true
			}
		}
		if !foundDup {
			t.Errorf("expected dmarc_multiple_records finding")
		}
	})
}

func FuzzParseDMARCTags(f *testing.F) {
	f.Add("v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com")
	f.Add("v=DMARC1; p=none")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		_ = parseDMARCTags(input)
	})
}
