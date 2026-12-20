// Command benchmark generates 10,000 synthetic test email addresses across
// corporate, disposable, role-based, free-provider, plus-addressed, IDN,
// homoglyph, typo-lookalike, and invalid-syntax categories, evaluates every
// address concurrently through MailSentinel's standalone Scanner, and writes
// the full 10,000-row CSV results plus aggregate JSON statistics.
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

// deterministicResolver simulates realistic DNS answers for synthetic benchmark
// domains so 10,000 checks run cleanly offline without sending external DNS traffic.
type deterministicResolver struct{}

func (r *deterministicResolver) LookupA(_ context.Context, d string) ([]string, error) {
	if strings.HasSuffix(d, ".example") || strings.HasSuffix(d, ".example.com") ||
		d == "gmail.com" || d == "outlook.com" || d == "yahoo.com" || d == "proton.me" ||
		d == "mailinator.com" || d == "guerrillamail.com" || d == "yopmail.com" ||
		d == "10minutemail.com" || d == "tempmail.com" || d == "trashmail.com" ||
		d == "maildrop.cc" || d == "throwawaymail.com" {
		return []string{"93.184.216.34"}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupAAAA(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupMX(_ context.Context, d string) ([]*net.MX, error) {
	if strings.HasSuffix(d, ".example") || strings.HasSuffix(d, ".example.com") ||
		d == "gmail.com" || d == "outlook.com" || d == "yahoo.com" || d == "proton.me" ||
		d == "mailinator.com" || d == "yopmail.com" {
		return []*net.MX{{Host: "mx." + d, Pref: 10}}, nil
	}
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupNS(_ context.Context, d string) ([]*net.NS, error) {
	return []*net.NS{{Host: "ns1." + d}}, nil
}
func (r *deterministicResolver) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupCAA(_ context.Context, _ string) ([]ms.CAARecord, error) {
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupSOA(_ context.Context, _ string) (*ms.SOARecord, error) {
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupPTR(_ context.Context, _ string) ([]string, error) {
	return nil, ms.ErrNoRecord
}
func (r *deterministicResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", ms.ErrNoRecord
}
func (r *deterministicResolver) HasDNSSEC(_ context.Context, _ string) (bool, error) {
	return false, nil
}

type summaryStats struct {
	TotalEmails       int            `json:"total_emails"`
	DurationMs        int64          `json:"duration_ms"`
	ThroughputPerSec  float64        `json:"throughput_emails_per_sec"`
	Workers           int            `json:"workers"`
	ValidCount        int            `json:"valid_count"`
	SyntaxValidCount  int            `json:"syntax_valid_count"`
	SyntaxInvalid     int            `json:"syntax_invalid_count"`
	DisposableCount   int            `json:"disposable_count"`
	RoleBasedCount    int            `json:"role_based_count"`
	FreeProviderCount int            `json:"free_provider_count"`
	PlusAddressed     int            `json:"plus_addressed_count"`
	IDNCount          int            `json:"idn_count"`
	SuspiciousCount   int            `json:"suspicious_count"`
	HomoglyphCount    int            `json:"homoglyph_count"`
	TypoSimilarCount  int            `json:"typo_similar_count"`
	AverageScore      float64        `json:"average_score"`
	ScoreBuckets      map[string]int `json:"score_buckets"`
	Samples           []sampleItem   `json:"samples"`
}

type sampleItem struct {
	Category string               `json:"category"`
	Result   *ms.EmailCheckResult `json:"result"`
}

func generateDataset(n int) []string {
	disposable := []string{
		"mailinator.com", "guerrillamail.com", "yopmail.com", "10minutemail.com",
		"tempmail.com", "trashmail.com", "maildrop.cc", "throwawaymail.com",
	}
	free := []string{"gmail.com", "outlook.com", "yahoo.com", "proton.me"}
	roles := []string{"admin", "support", "info", "billing", "security", "sales", "noreply", "postmaster"}
	corpDomains := []string{
		"acme.example.com", "globex.example.com", "initech.example.com",
		"umbrella.example.com", "stark.example.com", "wayne.example.com",
	}
	typos := []string{"gmai1.com", "gmaill.com", "yah00.com", "outl00k.com", "micros0ft.com", "paypa1.com"}
	homoglyphs := []string{"gmaіl.com", "paypаl.com", "аpple.example.com", "mіcrosoft.com"}
	idns := []string{"münchen.example", "büro.example", "café.example"}
	invalids := []string{"plainaddress", "@missinglocal.example.com", "user@", "bad..dots@example.com", "space user@example.com"}

	corpNames := []string{
		"alice.smith", "bob.patel", "claire.chen", "david.kim",
		"elena.rossi", "farid.khan", "grace.miller", "hiro.tanaka",
	}
	emails := make([]string, 0, n)
	for i := 0; i < n; i++ {
		bucket := i % 20
		switch {
		case bucket < 9: // 45% clean corporate addresses
			emails = append(emails, fmt.Sprintf("%s.t%x@%s", corpNames[i%len(corpNames)], i+17, corpDomains[i%len(corpDomains)]))
		case bucket < 12: // 15% disposable emails
			emails = append(emails, fmt.Sprintf("temp-%x@%s", i+17, disposable[i%len(disposable)]))
		case bucket < 14: // 10% role-based corporate addresses
			emails = append(emails, fmt.Sprintf("%s@%s", roles[i%len(roles)], corpDomains[i%len(corpDomains)]))
		case bucket < 16: // 10% free webmail (half with plus tags)
			if i%2 == 0 {
				emails = append(emails, fmt.Sprintf("dev.%x+ci@%s", i+17, free[i%len(free)]))
			} else {
				emails = append(emails, fmt.Sprintf("dev.%x@%s", i+17, free[i%len(free)]))
			}
		case bucket == 16: // 5% typo lookalikes
			emails = append(emails, fmt.Sprintf("billing.%x@%s", i+17, typos[i%len(typos)]))
		case bucket == 17: // 5% Unicode homoglyph lookalikes
			emails = append(emails, fmt.Sprintf("login.%x@%s", i+17, homoglyphs[i%len(homoglyphs)]))
		case bucket == 18: // 5% IDN Unicode domains
			emails = append(emails, fmt.Sprintf("kontakt.%x@%s", i+17, idns[i%len(idns)]))
		default: // 5% invalid RFC syntax
			emails = append(emails, invalids[i%len(invalids)])
		}
	}
	return emails
}

func runBenchmark(outDir string, count, workers int) (*summaryStats, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	emails := generateDataset(count)

	datasetPath := filepath.Join(outDir, "emails_10k.txt")
	df, err := os.Create(datasetPath)
	if err != nil {
		return nil, err
	}
	dw := bufio.NewWriter(df)
	for _, e := range emails {
		_, _ = dw.WriteString(e + "\n")
	}
	_ = dw.Flush()
	_ = df.Close()

	scanner, err := ms.New(
		ms.WithTimeout(5*time.Second),
		ms.WithConcurrency(workers),
		ms.WithCustomResolver(&deterministicResolver{}),
		ms.WithDNSBLs(nil),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = scanner.Close() }()

	results := make([]*ms.EmailCheckResult, len(emails))
	jobs := make(chan int, len(emails))
	for i := range emails {
		jobs <- i
	}
	close(jobs)

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := context.Background()
			for idx := range jobs {
				res, err := scanner.CheckEmail(ctx, emails[idx])
				if err == nil {
					results[idx] = res
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	csvPath := filepath.Join(outDir, "results_10k.csv")
	cf, err := os.Create(csvPath)
	if err != nil {
		return nil, err
	}
	cw := csv.NewWriter(cf)
	_ = cw.Write([]string{
		"index", "email", "valid", "syntax_valid", "domain_exists", "has_mx",
		"is_disposable", "is_role_based", "is_free_provider", "has_plus_address",
		"is_idn", "suspicious", "score", "confidence", "explanation",
	})

	stats := &summaryStats{
		TotalEmails:  len(emails),
		DurationMs:   elapsed.Milliseconds(),
		Workers:      workers,
		ScoreBuckets: map[string]int{"80_100": 0, "50_79": 0, "0_49": 0},
	}
	if elapsed.Seconds() > 0 {
		stats.ThroughputPerSec = float64(len(emails)) / elapsed.Seconds()
	}

	seenSample := map[string]bool{}
	var scoreSum float64
	for i, res := range results {
		if res == nil {
			continue
		}
		scoreSum += res.Score.Value
		if res.Valid {
			stats.ValidCount++
		}
		if res.SyntaxValid {
			stats.SyntaxValidCount++
		} else {
			stats.SyntaxInvalid++
		}
		if res.IsDisposable {
			stats.DisposableCount++
		}
		if res.IsRoleBased {
			stats.RoleBasedCount++
		}
		if res.IsFreeProvider {
			stats.FreeProviderCount++
		}
		if res.HasPlusAddress {
			stats.PlusAddressed++
		}
		if res.IsIDN {
			stats.IDNCount++
		}
		if res.Suspicious {
			stats.SuspiciousCount++
		}
		if len(res.Homoglyphs) > 0 {
			stats.HomoglyphCount++
		}
		if len(res.SimilarDomains) > 0 {
			stats.TypoSimilarCount++
		}

		switch {
		case res.Score.Value >= 80:
			stats.ScoreBuckets["80_100"]++
		case res.Score.Value >= 50:
			stats.ScoreBuckets["50_79"]++
		default:
			stats.ScoreBuckets["0_49"]++
		}

		// Capture one clean representative JSON example per category
		cat := ""
		switch {
		case !res.SyntaxValid && !seenSample["invalid_syntax"]:
			cat = "invalid_syntax"
		case len(res.Homoglyphs) > 0 && !seenSample["homoglyph"]:
			cat = "homoglyph"
		case len(res.SimilarDomains) > 0 && !seenSample["typo_lookalike"]:
			cat = "typo_lookalike"
		case res.IsDisposable && !seenSample["disposable"]:
			cat = "disposable"
		case res.IsRoleBased && !seenSample["role_based"]:
			cat = "role_based"
		case res.HasPlusAddress && res.IsFreeProvider && !seenSample["free_plus"]:
			cat = "free_plus"
		case res.IsIDN && !seenSample["idn_unicode"]:
			cat = "idn_unicode"
		case res.Valid && !res.IsDisposable && !res.IsRoleBased && !res.IsFreeProvider && !res.Suspicious && !seenSample["corporate_valid"]:
			cat = "corporate_valid"
		}
		if cat != "" {
			seenSample[cat] = true
			stats.Samples = append(stats.Samples, sampleItem{Category: cat, Result: res})
		}

		_ = cw.Write([]string{
			fmt.Sprintf("%d", i+1),
			res.Email,
			fmt.Sprintf("%v", res.Valid),
			fmt.Sprintf("%v", res.SyntaxValid),
			fmt.Sprintf("%v", res.DomainExists),
			fmt.Sprintf("%v", res.HasMX),
			fmt.Sprintf("%v", res.IsDisposable),
			fmt.Sprintf("%v", res.IsRoleBased),
			fmt.Sprintf("%v", res.IsFreeProvider),
			fmt.Sprintf("%v", res.HasPlusAddress),
			fmt.Sprintf("%v", res.IsIDN),
			fmt.Sprintf("%v", res.Suspicious),
			fmt.Sprintf("%.1f", res.Score.Value),
			fmt.Sprintf("%.2f", res.Score.Confidence),
			res.Score.Explanation,
		})
	}
	cw.Flush()
	_ = cf.Close()
	if err := cw.Error(); err != nil {
		return nil, err
	}

	if len(emails) > 0 {
		stats.AverageScore = scoreSum / float64(len(emails))
	}

	summaryBytes, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(outDir, "summary_10k.json"), summaryBytes, 0o644); err != nil {
		return nil, err
	}
	return stats, nil
}

func main() {
	outDir := flag.String("out", "examples/benchmark", "Output directory for 10k dataset and results")
	count := flag.Int("count", 10000, "Number of emails to generate and scan")
	workers := flag.Int("workers", runtime.NumCPU(), "Concurrent worker goroutines")
	flag.Parse()

	stats, err := runBenchmark(*outDir, *count, *workers)
	if err != nil {
		log.Fatalf("benchmark failed: %v", err)
	}
	fmt.Printf("Scanned %d emails in %dms (%.0f emails/sec) | Valid=%d Disposable=%d Role=%d Free=%d Plus=%d Homoglyph=%d Typo=%d IDN=%d InvalidSyntax=%d AvgScore=%.1f\n",
		stats.TotalEmails, stats.DurationMs, stats.ThroughputPerSec,
		stats.ValidCount, stats.DisposableCount, stats.RoleBasedCount,
		stats.FreeProviderCount, stats.PlusAddressed, stats.HomoglyphCount,
		stats.TypoSimilarCount, stats.IDNCount, stats.SyntaxInvalid, stats.AverageScore)
}
