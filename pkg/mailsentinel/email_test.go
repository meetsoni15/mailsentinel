package mailsentinel

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseEmail(t *testing.T) {
	tests := []struct {
		name      string
		email     string
		wantLocal string
		wantDom   string
		wantErr   bool
	}{
		{"valid standard", "user@example.com", "user", "example.com", false},
		{"valid plus tag", "user+tag@domain.co.uk", "user+tag", "domain.co.uk", false},
		{"valid subdomains", "firstname.lastname@corp.sub.domain.org", "firstname.lastname", "corp.sub.domain.org", false},
		{"quoted local", `"user name"@example.com`, `"user name"`, "example.com", false},
		{"uppercase domain normalized", "User@Example.COM", "User", "example.com", false},
		{"empty string", "", "", "", true},
		{"missing at", "userexample.com", "", "", true},
		{"empty local part", "@example.com", "", "", true},
		{"empty domain part", "user@", "", "", true},
		{"starts with dot", ".user@example.com", "", "", true},
		{"ends with dot", "user.@example.com", "", "", true},
		{"consecutive dots", "user..name@example.com", "", "", true},
		{"single label domain", "user@localhost", "", "", true},
		{"numeric tld", "user@example.123", "", "", true},
		{"too long local", strings.Repeat("a", 65) + "@example.com", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local, dom, err := ParseEmail(tt.email)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseEmail(%q) err = %v, wantErr = %v", tt.email, err, tt.wantErr)
			}
			if !tt.wantErr {
				if local != tt.wantLocal {
					t.Errorf("local = %q, want %q", local, tt.wantLocal)
				}
				if dom != tt.wantDom {
					t.Errorf("dom = %q, want %q", dom, tt.wantDom)
				}
			}
		})
	}
}

func TestCheckEmail_Comprehensive(t *testing.T) {
	res := newMockDNSResolver()
	res.mx["example.com"] = []*net.MX{{Host: "mail.example.com", Pref: 10}}
	res.mx["mailinator.com"] = []*net.MX{{Host: "mail.mailinator.com", Pref: 10}}
	res.mx["gmail.com"] = []*net.MX{{Host: "gmail-smtp-in.l.google.com", Pref: 5}}
	res.mx["gamil.com"] = []*net.MX{{Host: "mail.gamil.com", Pref: 10}}
	res.a["aonly.example.org"] = []string{"192.0.2.10"}

	scanner, err := New(
		WithTimeout(2*time.Second),
		WithCustomResolver(res),
	)
	if err != nil {
		t.Fatalf("New() err: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	ctx := context.Background()

	t.Run("invalid syntax", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "invalid-email")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if out.Valid || out.SyntaxValid {
			t.Errorf("expected invalid syntax, got %+v", out)
		}
		if out.Score.Value != 0 {
			t.Errorf("expected 0 score, got %v", out.Score.Value)
		}
	})

	t.Run("role based and plus addressing", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "admin+alerts@example.com")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if !out.Valid || !out.HasMX || !out.IsRoleBased || !out.HasPlusAddress || out.PlusTag != "alerts" {
			t.Errorf("unexpected result: %+v", out)
		}
	})

	t.Run("disposable provider", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "temp@mailinator.com")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if !out.IsDisposable {
			t.Errorf("expected mailinator.com to be flagged disposable")
		}
		if out.Score.Value >= 80 {
			t.Errorf("expected disposable penalty, got score %.0f", out.Score.Value)
		}
	})

	t.Run("free provider", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "person@gmail.com")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if !out.IsFreeProvider || !out.Valid || out.Score.Value < 95 {
			t.Errorf("unexpected free provider check result: %+v", out)
		}
	})

	t.Run("a fallback without mx", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "user@aonly.example.org")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if !out.DomainExists || out.HasMX || !out.HasAFallback {
			t.Errorf("expected A fallback, got %+v", out)
		}
	})

	t.Run("typo similarity", func(t *testing.T) {
		out, err := scanner.CheckEmail(ctx, "user@gamil.com")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if len(out.SimilarDomains) == 0 || out.SimilarDomains[0].Domain != "gmail.com" {
			t.Errorf("expected gmail.com typo match, got %+v", out.SimilarDomains)
		}
	})

	t.Run("homoglyph detection", func(t *testing.T) {
		// Cyrillic 'а' (\u0430) in example
		out, err := scanner.CheckEmail(ctx, "user@ex\u0430mple.com")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if !out.IsIDN || len(out.Homoglyphs) == 0 {
			t.Errorf("expected IDN and homoglyph match, got %+v", out)
		}
	})

	t.Run("dns unavailable does not penalize score", func(t *testing.T) {
		res.errs["MX:timeout.example.net"] = ErrDNSTimeout
		res.errs["A:timeout.example.net"] = ErrDNSTimeout
		res.errs["AAAA:timeout.example.net"] = ErrDNSTimeout

		out, err := scanner.CheckEmail(ctx, "user@timeout.example.net")
		if err != nil {
			t.Fatalf("CheckEmail err: %v", err)
		}
		if out.Score.Value != 100 {
			t.Errorf("expected unpenalized score 100 on DNS timeout, got %.0f", out.Score.Value)
		}
		if out.Score.Confidence >= 0.5 {
			t.Errorf("expected reduced confidence on DNS timeout, got %.2f", out.Score.Confidence)
		}
	})
}

func FuzzParseEmail(f *testing.F) {
	seeds := []string{
		"user@example.com",
		"first.last+tag@sub.domain.co.uk",
		"",
		"@",
		"invalid",
		`"quoted"@example.com`,
		"user@[192.0.2.1]",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		_, _, _ = ParseEmail(input)
	})
}
