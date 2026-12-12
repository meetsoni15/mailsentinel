package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type stubResolver struct{}

func (s *stubResolver) LookupA(_ context.Context, domain string) ([]string, error) {
	if domain == "example.com" || domain == "mail.example.com" {
		return []string{"93.184.216.34"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupMX(_ context.Context, domain string) ([]*net.MX, error) {
	if domain == "example.com" {
		return []*net.MX{{Host: "mail.example.com", Pref: 10}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupNS(_ context.Context, domain string) ([]*net.NS, error) {
	if domain == "example.com" {
		return []*net.NS{{Host: "ns1.example.com"}, {Host: "ns2.example.com"}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupTXT(_ context.Context, domain string) ([]string, error) {
	switch domain {
	case "example.com":
		return []string{"v=spf1 -all"}, nil
	case "_dmarc.example.com":
		return []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupPTR(_ context.Context, ip string) ([]string, error) {
	if ip == "93.184.216.34" {
		return []string{"mail.example.com"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (s *stubResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", ms.ErrNoRecord
}
func (s *stubResolver) HasDNSSEC(_ context.Context, _ string) (bool, error) {
	return true, nil
}

func newTestApp() *app {
	return &app{
		enableRDAP:  false,
		enableDNSBL: true,
		newScanner: func(opts []ms.Option) (*ms.Scanner, error) {
			opts = append(opts, ms.WithCustomResolver(&stubResolver{}))
			return ms.New(opts...)
		},
	}
}

func TestCLI_FormatsAndCommands(t *testing.T) {
	t.Run("email check json", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"email", "check", "user@example.com", "--format", "json"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}

		var decoded ms.EmailCheckResult
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid json output: %v\n%s", err, out.String())
		}
		if !decoded.Valid || decoded.Domain != "example.com" {
			t.Errorf("unexpected decoded result: %+v", decoded)
		}
	})

	t.Run("domain spf yaml", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"domain", "spf", "example.com", "-f", "yaml"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}

		var decoded ms.SPFResult
		if err := yaml.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid yaml output: %v", err)
		}
		if !decoded.Valid || decoded.Record != "v=spf1 -all" {
			t.Errorf("unexpected SPF yaml: %+v", decoded)
		}
	})

	t.Run("domain analyze csv", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"domain", "analyze", "example.com", "-f", "csv"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if !strings.Contains(out.String(), "target,finding_id,category") {
			t.Errorf("expected CSV header, got:\n%s", out.String())
		}
	})

	t.Run("ip reputation text", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"ip", "reputation", "93.184.216.34"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if !strings.Contains(out.String(), "FCrDNS Valid:   true") || !strings.Contains(out.String(), "Classification: clean") {
			t.Errorf("expected FCrDNS and Classification in output, got:\n%s", out.String())
		}
	})

	t.Run("report text shows category scores", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"report", "example.com"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if !strings.Contains(out.String(), "Category Scores:") {
			t.Errorf("expected Category Scores in report output, got:\n%s", out.String())
		}
	})

	t.Run("fail-on-risk exit code 2", func(t *testing.T) {
		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"email", "check", "bad-email", "--fail-on-risk"})

		err := cmd.Execute()
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 2 {
			t.Errorf("expected ExitError code 2, got %v", err)
		}
	})

	t.Run("config file loading", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("format: json\ntimeout: 5\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		a := newTestApp()
		cmd := a.newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--config", cfgPath, "domain", "dmarc", "example.com"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		var res ms.DMARCResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("expected json from config file, got error: %v", err)
		}
	})
}
