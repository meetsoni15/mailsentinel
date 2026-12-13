package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/meetsoni15/mailsentinel/adapters/rdap"
	"github.com/meetsoni15/mailsentinel/adapters/reputation"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

var version = "0.1.0"

// ExitError signals a specific process exit code without printing duplicate error lines.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

type cliConfig struct {
	DNSResolver string `yaml:"dns_resolver"`
	Timeout     int    `yaml:"timeout"`
	Format      string `yaml:"format"`
	FailOnRisk  bool   `yaml:"fail_on_risk"`
	RDAP        *bool  `yaml:"rdap"`
	DNSBL       *bool  `yaml:"dnsbl"`
}

type app struct {
	cfgPath     string
	outputFmt   string
	dnsServer   string
	timeoutSec  int
	failOnRisk  bool
	enableRDAP  bool
	enableDNSBL bool
	newScanner  func([]ms.Option) (*ms.Scanner, error)
}

func main() {
	a := &app{
		enableRDAP:  true,
		enableDNSBL: true,
		newScanner: func(opts []ms.Option) (*ms.Scanner, error) {
			return ms.New(opts...)
		},
	}
	rootCmd := a.newRootCmd()
	if err := rootCmd.Execute(); err != nil {
		var exitErr *ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}

func (a *app) newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "mailsentinel",
		Short: "MailSentinel - Email Reputation & Security Intelligence CLI",
		Long: `MailSentinel evaluates email addresses, domain DNS posture, and sender
authentication (SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT).`,
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: false,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return a.loadConfig(cmd)
		},
	}

	rootCmd.PersistentFlags().StringVar(&a.cfgPath, "config", "", "Path to YAML configuration file")
	rootCmd.PersistentFlags().StringVarP(&a.outputFmt, "format", "f", "text", "Output format: text, json, yaml, csv")
	rootCmd.PersistentFlags().StringVar(&a.dnsServer, "dns-resolver", "", "Custom DNS resolver address (e.g., 1.1.1.1:53)")
	rootCmd.PersistentFlags().IntVar(&a.timeoutSec, "timeout", 15, "Lookup timeout in seconds")
	rootCmd.PersistentFlags().BoolVar(&a.failOnRisk, "fail-on-risk", false, "Exit with code 2 when high/critical findings or invalid targets are observed")
	rootCmd.PersistentFlags().BoolVar(&a.enableRDAP, "rdap", a.enableRDAP, "Enable RDAP registration and ASN lookups")
	rootCmd.PersistentFlags().BoolVar(&a.enableDNSBL, "dnsbl", a.enableDNSBL, "Enable DNSBL lookups for IP checks")

	rootCmd.AddCommand(
		a.newEmailCmd(),
		a.newDomainCmd(),
		a.newIPCmd(),
		a.newReportCmd(),
	)
	return rootCmd
}

func (a *app) loadConfig(cmd *cobra.Command) error {
	var fileCfg cliConfig
	cfgFile := a.cfgPath
	if cfgFile == "" {
		if home, err := os.UserHomeDir(); err == nil {
			candidate := filepath.Join(home, ".mailsentinel.yaml")
			if _, statErr := os.Stat(candidate); statErr == nil {
				cfgFile = candidate
			}
		}
	}
	if cfgFile != "" {
		raw, err := os.ReadFile(cfgFile)
		if err != nil {
			return fmt.Errorf("read config %s: %w", cfgFile, err)
		}
		if err := yaml.Unmarshal(raw, &fileCfg); err != nil {
			return fmt.Errorf("parse config %s: %w", cfgFile, err)
		}
	}

	flags := cmd.Flags()
	if !flags.Changed("format") {
		if env := os.Getenv("MAILSENTINEL_FORMAT"); env != "" {
			a.outputFmt = env
		} else if fileCfg.Format != "" {
			a.outputFmt = fileCfg.Format
		}
	}
	if !flags.Changed("dns-resolver") {
		if env := os.Getenv("MAILSENTINEL_DNS_RESOLVER"); env != "" {
			a.dnsServer = env
		} else if fileCfg.DNSResolver != "" {
			a.dnsServer = fileCfg.DNSResolver
		}
	}
	if !flags.Changed("timeout") {
		if env := os.Getenv("MAILSENTINEL_TIMEOUT"); env != "" {
			if v, err := strconv.Atoi(env); err == nil && v > 0 {
				a.timeoutSec = v
			}
		} else if fileCfg.Timeout > 0 {
			a.timeoutSec = fileCfg.Timeout
		}
	}
	if !flags.Changed("fail-on-risk") && fileCfg.FailOnRisk {
		a.failOnRisk = true
	}
	if !flags.Changed("rdap") && fileCfg.RDAP != nil {
		a.enableRDAP = *fileCfg.RDAP
	}
	if !flags.Changed("dnsbl") && fileCfg.DNSBL != nil {
		a.enableDNSBL = *fileCfg.DNSBL
	}

	switch strings.ToLower(a.outputFmt) {
	case "text", "json", "yaml", "csv":
	default:
		return fmt.Errorf("unsupported format %q (expected text, json, yaml, or csv)", a.outputFmt)
	}
	return nil
}

func (a *app) getScanner() (*ms.Scanner, error) {
	timeout := time.Duration(a.timeoutSec) * time.Second
	opts := []ms.Option{
		ms.WithTimeout(timeout),
	}
	if a.dnsServer != "" {
		opts = append(opts, ms.WithDNSResolver(a.dnsServer))
	}
	if a.enableRDAP {
		opts = append(opts, ms.WithRDAPClient(rdap.NewClient(rdap.WithTimeout(timeout))))
	}
	if !a.enableDNSBL {
		opts = append(opts, ms.WithDNSBLs(nil))
	}

	if providers := loadConfiguredProviders(timeout, a.dnsServer); len(providers) > 0 {
		opts = append(opts, ms.WithProviders(providers...), ms.WithReputationChecks(true))
	}

	return a.newScanner(opts)
}

func loadConfiguredProviders(timeout time.Duration, dnsServer string) []ms.ReputationProvider {
	var providers []ms.ReputationProvider
	wrap := func(p ms.ReputationProvider) ms.ReputationProvider {
		return reputation.WrapResilient(p, reputation.ResilientConfig{
			CacheTTL: 15 * time.Minute,
		})
	}

	if k := os.Getenv("MAILSENTINEL_ABUSEIPDB_KEY"); k != "" {
		providers = append(providers, wrap(reputation.NewAbuseIPDB(k, timeout)))
	}
	if k := os.Getenv("MAILSENTINEL_VIRUSTOTAL_KEY"); k != "" {
		providers = append(providers, wrap(reputation.NewVirusTotal(k, timeout)))
	}
	if k := os.Getenv("MAILSENTINEL_SAFEBROWSING_KEY"); k != "" {
		providers = append(providers, wrap(reputation.NewSafeBrowsing(k, timeout)))
	}
	if k := os.Getenv("MAILSENTINEL_URLHAUS_KEY"); k != "" {
		providers = append(providers, wrap(reputation.NewURLhaus(k, timeout)))
	}
	if k := os.Getenv("MAILSENTINEL_SPAMHAUS_DQS_KEY"); k != "" {
		var rOpts []ms.ResolverOption
		if dnsServer != "" {
			rOpts = append(rOpts, ms.WithServerAddr(dnsServer))
		}
		providers = append(providers, wrap(reputation.NewSpamhausDQS(k, ms.NewDefaultResolver(rOpts...))))
	}
	return providers
}

func (a *app) writeOutput(w io.Writer, data any, csvRows [][]string, textFn func(io.Writer)) error {
	switch strings.ToLower(a.outputFmt) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(data)
	case "yaml":
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		defer func() { _ = enc.Close() }()
		return enc.Encode(data)
	case "csv":
		cw := csv.NewWriter(w)
		if err := cw.WriteAll(csvRows); err != nil {
			return err
		}
		cw.Flush()
		return cw.Error()
	default:
		textFn(w)
		return nil
	}
}

func (a *app) evaluateRiskExit(findings []ms.Finding, invalid bool) error {
	if !a.failOnRisk {
		return nil
	}
	if invalid {
		return &ExitError{Code: 2, Err: fmt.Errorf("target validation failed")}
	}
	for _, f := range findings {
		if f.Severity == ms.SeverityCritical || f.Severity == ms.SeverityHigh {
			return &ExitError{Code: 2, Err: fmt.Errorf("high/critical risk finding: %s", f.Title)}
		}
	}
	return nil
}

func findingsToCSV(target string, findings []ms.Finding) [][]string {
	rows := [][]string{{"target", "finding_id", "category", "severity", "title", "confidence", "recommendation"}}
	if len(findings) == 0 {
		rows = append(rows, []string{target, "", "", "info", "No findings observed", "1.00", ""})
		return rows
	}
	for _, f := range findings {
		rows = append(rows, []string{
			target,
			f.ID,
			string(f.Category),
			string(f.Severity),
			f.Title,
			fmt.Sprintf("%.2f", f.Confidence),
			f.Recommendation,
		})
	}
	return rows
}

func (a *app) newEmailCmd() *cobra.Command {
	emailCmd := &cobra.Command{
		Use:   "email",
		Short: "Email intelligence and validation commands",
	}

	checkCmd := &cobra.Command{
		Use:   "check <email>",
		Short: "Check email syntax, domain existence, MX routing, and disposable indicators",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckEmail(context.Background(), args[0])
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Email, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== MailSentinel Email Intelligence: %s ===\n", res.Email)
				fmt.Fprintf(w, "Status:           %s\n", formatValid(res.Valid))
				fmt.Fprintf(w, "Syntax Valid:     %v\n", res.SyntaxValid)
				fmt.Fprintf(w, "Domain Exists:    %v\n", res.DomainExists)
				fmt.Fprintf(w, "MX Configured:    %v\n", res.HasMX)
				fmt.Fprintf(w, "Disposable:       %v\n", res.IsDisposable)
				fmt.Fprintf(w, "Free Provider:    %v\n", res.IsFreeProvider)
				fmt.Fprintf(w, "Role-Based:       %v\n", res.IsRoleBased)
				fmt.Fprintf(w, "Plus Addressing:  %v\n", res.HasPlusAddress)
				fmt.Fprintf(w, "Quality Score:    %.0f/100 (Confidence: %.0f%%)\n", res.Score.Value, res.Score.Confidence*100)
				fmt.Fprintf(w, "Assessment:       %s\n", res.Score.Explanation)
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}

			return a.evaluateRiskExit(res.Findings, !res.SyntaxValid)
		},
	}

	analyzeCmd := &cobra.Command{
		Use:   "analyze <email>",
		Short: "Perform combined email and domain authentication analysis",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.AnalyzeEmail(context.Background(), args[0])
			if err != nil {
				return err
			}

			allFindings := append([]ms.Finding(nil), res.Findings...)
			if res.DomainAnalysis != nil {
				allFindings = append(allFindings, res.DomainAnalysis.Findings...)
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Email, allFindings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== MailSentinel Email Analysis: %s ===\n", res.Email)
				fmt.Fprintf(w, "Email Score:      %.0f/100\n", res.Score.Value)
				if res.DomainAnalysis != nil {
					fmt.Fprintf(w, "Domain Score:     %.0f/100\n", res.DomainAnalysis.Score.Value)
				}
				printFindingsText(w, allFindings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}

			return a.evaluateRiskExit(allFindings, !res.SyntaxValid)
		},
	}

	emailCmd.AddCommand(checkCmd, analyzeCmd)
	return emailCmd
}

func (a *app) newDomainCmd() *cobra.Command {
	domainCmd := &cobra.Command{
		Use:   "domain",
		Short: "Domain intelligence and email authentication checks",
	}

	checkCmd := &cobra.Command{
		Use:   "check <domain>",
		Short: "Check domain DNS reachability, DNSSEC, and core security indicators",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckDomain(context.Background(), args[0])
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== MailSentinel Domain Check: %s ===\n", res.Domain)
				fmt.Fprintf(w, "Exists:       %v\n", res.Exists)
				fmt.Fprintf(w, "DNSSEC:       %v\n", res.DNSSEC)
				fmt.Fprintf(w, "IPv4 (A):     %s\n", strings.Join(res.DNS.A, ", "))
				fmt.Fprintf(w, "IPv6 (AAAA):  %s\n", strings.Join(res.DNS.AAAA, ", "))
				fmt.Fprintf(w, "Nameservers:  %s\n", strings.Join(res.DNS.NS, ", "))
				fmt.Fprintf(w, "Score:        %.0f/100\n", res.Score.Value)
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}

			return a.evaluateRiskExit(res.Findings, !res.Exists)
		},
	}

	analyzeCmd := &cobra.Command{
		Use:   "analyze <domain>",
		Short: "Run comprehensive DNS and email authentication analysis for a domain",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runDomainReport(cmd, args[0])
		},
	}

	dnsCmd := &cobra.Command{
		Use:   "dns <domain>",
		Short: "Inspect all DNS records (A, AAAA, MX, NS, TXT, CAA, SOA)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckDomain(context.Background(), args[0])
			if err != nil {
				return err
			}

			rows := [][]string{{"type", "value"}}
			for _, ip := range res.DNS.A {
				rows = append(rows, []string{"A", ip})
			}
			for _, ip := range res.DNS.AAAA {
				rows = append(rows, []string{"AAAA", ip})
			}
			for _, mx := range res.DNS.MX {
				rows = append(rows, []string{"MX", fmt.Sprintf("%d %s", mx.Priority, mx.Host)})
			}
			for _, ns := range res.DNS.NS {
				rows = append(rows, []string{"NS", ns})
			}
			for _, txt := range res.DNS.TXT {
				rows = append(rows, []string{"TXT", txt})
			}

			return a.writeOutput(cmd.OutOrStdout(), res.DNS, rows, func(w io.Writer) {
				fmt.Fprintf(w, "\n=== DNS Records: %s ===\n", res.Domain)
				fmt.Fprintf(w, "A:      %s\n", strings.Join(res.DNS.A, ", "))
				fmt.Fprintf(w, "AAAA:   %s\n", strings.Join(res.DNS.AAAA, ", "))
				fmt.Fprintf(w, "NS:     %s\n", strings.Join(res.DNS.NS, ", "))
				for _, mx := range res.DNS.MX {
					fmt.Fprintf(w, "MX:     %d %s\n", mx.Priority, mx.Host)
				}
				for _, caa := range res.DNS.CAA {
					fmt.Fprintf(w, "CAA:    %d %s %s\n", caa.Flag, caa.Tag, caa.Value)
				}
				for _, txt := range res.DNS.TXT {
					fmt.Fprintf(w, "TXT:    %s\n", txt)
				}
				fmt.Fprintln(w)
			})
		},
	}

	mxCmd := &cobra.Command{
		Use:   "mx <domain>",
		Short: "Analyze domain MX records and mail routing redundancy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckMX(context.Background(), args[0])
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== MX Analysis: %s ===\n", res.Domain)
				fmt.Fprintf(w, "Has MX:       %v\n", res.HasMX)
				fmt.Fprintf(w, "Has Fallback: %v\n", res.HasFallback)
				for _, r := range res.Records {
					fmt.Fprintf(w, "  %3d  %s (%s)\n", r.Priority, r.Host, strings.Join(r.IPs, ", "))
				}
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}
			return a.evaluateRiskExit(res.Findings, false)
		},
	}

	spfCmd := &cobra.Command{
		Use:   "spf <domain>",
		Short: "Analyze domain SPF authorization record and lookup chain",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckSPF(context.Background(), args[0])
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== SPF Analysis: %s ===\n", res.Domain)
				fmt.Fprintf(w, "Record:       %s\n", res.Record)
				fmt.Fprintf(w, "Valid:        %v\n", res.Valid)
				fmt.Fprintf(w, "DNS Lookups:  %d/%d\n", res.DNSLookups, res.MaxLookups)
				fmt.Fprintf(w, "Score:        %.0f/100\n", res.Score.Value)
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}
			return a.evaluateRiskExit(res.Findings, !res.Valid)
		},
	}

	var dkimSelector string
	dkimCmd := &cobra.Command{
		Use:   "dkim <domain>",
		Short: "Analyze DKIM selector record and public key strength",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckDKIM(context.Background(), args[0], dkimSelector)
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== DKIM Analysis: %s (selector: %s) ===\n", res.Domain, res.Selector)
				fmt.Fprintf(w, "Record:       %s\n", res.Record)
				fmt.Fprintf(w, "Algorithm:    %s\n", res.KeyType)
				fmt.Fprintf(w, "Key Length:   %d bits\n", res.KeyLength)
				fmt.Fprintf(w, "Test Mode:    %v\n", res.Testing)
				fmt.Fprintf(w, "Score:        %.0f/100\n", res.Score.Value)
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}
			return a.evaluateRiskExit(res.Findings, !res.Valid)
		},
	}
	dkimCmd.Flags().StringVarP(&dkimSelector, "selector", "s", "default", "DKIM selector name")

	dmarcCmd := &cobra.Command{
		Use:   "dmarc <domain>",
		Short: "Analyze DMARC policy, alignment, and reporting configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanner, err := a.getScanner()
			if err != nil {
				return err
			}
			defer func() { _ = scanner.Close() }()

			res, err := scanner.CheckDMARC(context.Background(), args[0])
			if err != nil {
				return err
			}

			if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
				fmt.Fprintf(w, "\n=== DMARC Analysis: %s ===\n", res.Domain)
				fmt.Fprintf(w, "Record:         %s\n", res.Record)
				fmt.Fprintf(w, "Policy:         %s\n", res.Policy)
				fmt.Fprintf(w, "Subdomain Pol:  %s\n", res.SubdomainPolicy)
				fmt.Fprintf(w, "Percentage:     %d%%\n", res.Percentage)
				fmt.Fprintf(w, "Aggregate URIs: %s\n", strings.Join(res.AggregateURIs, ", "))
				fmt.Fprintf(w, "Score:          %.0f/100\n", res.Score.Value)
				printFindingsText(w, res.Findings)
				fmt.Fprintln(w)
			}); err != nil {
				return err
			}
			return a.evaluateRiskExit(res.Findings, !res.Valid)
		},
	}

	domainCmd.AddCommand(checkCmd, analyzeCmd, dnsCmd, mxCmd, spfCmd, dkimCmd, dmarcCmd)
	return domainCmd
}

func (a *app) newIPCmd() *cobra.Command {
	ipCmd := &cobra.Command{
		Use:   "ip",
		Short: "Sender IP reputation and reverse DNS checks",
	}

	runIP := func(cmd *cobra.Command, args []string) error {
		scanner, err := a.getScanner()
		if err != nil {
			return err
		}
		defer func() { _ = scanner.Close() }()

		res, err := scanner.CheckIP(context.Background(), args[0])
		if err != nil {
			return err
		}

		if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.IP, res.Findings), func(w io.Writer) {
			fmt.Fprintf(w, "\n=== IP Intelligence: %s ===\n", res.IP)
			fmt.Fprintf(w, "Version:        IPv%d\n", res.Version)
			fmt.Fprintf(w, "Classification: %s\n", res.Classification)
			fmt.Fprintf(w, "Reverse DNS:    %s\n", strings.Join(res.ReverseDNS, ", "))
			fmt.Fprintf(w, "FCrDNS Valid:   %v\n", res.FCrDNS)
			if res.ASN != nil {
				fmt.Fprintf(w, "ASN:            AS%d %s (%s)\n", res.ASN.Number, res.ASN.Name, res.ASN.Country)
			}
			if res.Network != nil && res.Network.NetworkCIDR != "" {
				fmt.Fprintf(w, "Network CIDR:   %s\n", res.Network.NetworkCIDR)
			}
			fmt.Fprintf(w, "DNSBLs Listed:  %d/%d\n", res.BlacklistCount, res.TotalChecked)
			for _, bl := range res.Blacklists {
				if bl.Listed {
					fmt.Fprintf(w, "  - [LISTED] %s (%s): %s\n", bl.Provider, bl.ReturnCode, bl.Reason)
				}
			}
			fmt.Fprintf(w, "Score:          %.0f/100 (Confidence: %.0f%%)\n", res.Score.Value, res.Score.Confidence*100)
			printFindingsText(w, res.Findings)
			fmt.Fprintln(w)
		}); err != nil {
			return err
		}
		return a.evaluateRiskExit(res.Findings, false)
	}

	checkCmd := &cobra.Command{
		Use:   "check <ip>",
		Short: "Inspect rDNS and FCrDNS alignment for a sending IP",
		Args:  cobra.ExactArgs(1),
		RunE:  runIP,
	}

	repCmd := &cobra.Command{
		Use:   "reputation <ip>",
		Short: "Inspect IP reputation and reverse DNS posture",
		Args:  cobra.ExactArgs(1),
		RunE:  runIP,
	}

	ipCmd.AddCommand(checkCmd, repCmd)
	return ipCmd
}

func (a *app) newReportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "report <domain>",
		Short: "Generate complete domain security and authentication posture report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runDomainReport(cmd, args[0])
		},
	}
}

func (a *app) runDomainReport(cmd *cobra.Command, domain string) error {
	scanner, err := a.getScanner()
	if err != nil {
		return err
	}
	defer func() { _ = scanner.Close() }()

	res, err := scanner.AnalyzeDomain(context.Background(), domain)
	if err != nil {
		return err
	}

	if err := a.writeOutput(cmd.OutOrStdout(), res, findingsToCSV(res.Domain, res.Findings), func(w io.Writer) {
		fmt.Fprintf(w, "\n=== MailSentinel Security Report: %s ===\n", res.Domain)
		fmt.Fprintf(w, "Overall Posture Score: %.0f/100 (Confidence: %.0f%%)\n", res.Score.Value, res.Score.Confidence*100)
		fmt.Fprintf(w, "Disposable Domain:     %v\n", res.IsDisposable)
		fmt.Fprintf(w, "Free Provider:         %v\n", res.IsFreeProvider)
		fmt.Fprintf(w, "DNSSEC:                %v\n", res.DNSSEC)
		if res.RDAP != nil {
			fmt.Fprintf(w, "Registrar:             %s\n", res.RDAP.RegistrarName)
			if res.RDAP.RegistrationDate != nil {
				fmt.Fprintf(w, "Domain Age:            %d days (registered %s)\n", res.RDAP.DomainAgeDays, res.RDAP.RegistrationDate.Format("2006-01-02"))
			}
		}

		if len(res.CategoryScores) > 0 {
			fmt.Fprintln(w, "\nCategory Scores:")
			for _, cat := range []ms.ScoreCategory{ms.ScoreDomainSecurity, ms.ScoreAuthentication, ms.ScoreThreatIntelligence, ms.ScoreOverall} {
				if sc, ok := res.CategoryScores[cat]; ok {
					fmt.Fprintf(w, "  - %-20s %.0f/100 (conf: %.0f%%)\n", string(cat)+":", sc.Value, sc.Confidence*100)
				}
			}
		}

		if res.Authentication != nil {
			fmt.Fprintln(w, "\nAuthentication Summary:")
			if res.Authentication.SPF != nil && res.Authentication.SPF.Valid {
				fmt.Fprintf(w, "  - SPF:     PASS (%s)\n", res.Authentication.SPF.Record)
			} else {
				fmt.Fprintln(w, "  - SPF:     FAIL / MISSING")
			}
			if res.Authentication.DMARC != nil && res.Authentication.DMARC.Valid {
				fmt.Fprintf(w, "  - DMARC:   PASS (p=%s)\n", res.Authentication.DMARC.Policy)
			} else {
				fmt.Fprintln(w, "  - DMARC:   FAIL / MISSING")
			}
			if res.Authentication.BIMI != nil && res.Authentication.BIMI.Valid {
				fmt.Fprintln(w, "  - BIMI:    CONFIGURED")
			}
			if res.Authentication.MTASTS != nil && res.Authentication.MTASTS.Valid {
				fmt.Fprintln(w, "  - MTA-STS: CONFIGURED")
			}
			if res.Authentication.TLSRPT != nil && res.Authentication.TLSRPT.Valid {
				fmt.Fprintln(w, "  - TLS-RPT: CONFIGURED")
			}
		}

		printFindingsText(w, res.Findings)
		fmt.Fprintln(w)
	}); err != nil {
		return err
	}

	return a.evaluateRiskExit(res.Findings, false)
}

func printFindingsText(w io.Writer, findings []ms.Finding) {
	if len(findings) == 0 {
		return
	}
	fmt.Fprintln(w, "\nFindings:")
	for _, f := range findings {
		fmt.Fprintf(w, "  - [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Title, f.Description)
		if f.Recommendation != "" {
			fmt.Fprintf(w, "      Recommendation: %s\n", f.Recommendation)
		}
	}
}

func formatValid(v bool) string {
	if v {
		return "PASS (Structurally Valid)"
	}
	return "FAIL (Invalid / Unreachable)"
}
