// Package monitoring implements periodic domain scanning, DNS & authentication
// snapshot diffing, drift event creation, and alert dispatching.
package monitoring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/meetsoni15/mailsentinel/internal/notifications"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type snapshotPayload struct {
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	MX    []string `json:"mx"`
	NS    []string `json:"ns"`
	SPF   string   `json:"spf"`
	DMARC string   `json:"dmarc"`
	Score float64  `json:"score"`
}

// Engine executes monitoring jobs, detects DNS/auth configuration drift,
// and forwards events to the notification dispatcher.
type Engine struct {
	scanner     *ms.Scanner
	store       storage.Store
	dispatcher  *notifications.Dispatcher
	logger      *slog.Logger
	concurrency int
}

// NewEngine initializes a monitoring Engine.
func NewEngine(scanner *ms.Scanner, store storage.Store, dispatcher *notifications.Dispatcher, logger *slog.Logger, concurrency int) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	if concurrency < 1 {
		concurrency = 4
	}
	return &Engine{
		scanner:     scanner,
		store:       store,
		dispatcher:  dispatcher,
		logger:      logger,
		concurrency: concurrency,
	}
}

// ProcessDueJobs fetches due active jobs and executes them with bounded concurrency.
func (e *Engine) ProcessDueJobs(ctx context.Context, limit int) (int, error) {
	jobs, err := e.store.ListDueMonitoringJobs(ctx, time.Now().UTC(), limit)
	if err != nil {
		return 0, err
	}
	if len(jobs) == 0 {
		return 0, nil
	}

	sem := make(chan struct{}, e.concurrency)
	var wg sync.WaitGroup
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(j storage.MonitoringJob) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if err := e.RunJob(ctx, j); err != nil {
				e.logger.Warn("monitoring job failed", "domain", j.Domain, "err", err)
			}
		}(job)
	}
	wg.Wait()
	return len(jobs), nil
}

// RunJob runs a full domain analysis, compares snapshots, stores findings/events,
// dispatches alerts on drift, and advances the job schedule.
func (e *Engine) RunJob(ctx context.Context, job storage.MonitoringJob) error {
	now := time.Now().UTC()
	analysis, err := e.scanner.AnalyzeDomain(ctx, job.Domain)
	if err != nil {
		return err
	}

	payload, _ := json.Marshal(analysis)
	_ = e.store.SaveCheckResult(ctx, &storage.StoredCheckResult{
		OrgID:   job.OrgID,
		Type:    "domain",
		Target:  analysis.Domain,
		Domain:  analysis.Domain,
		Score:   analysis.Score.Value,
		Payload: payload,
	})

	if len(analysis.Findings) > 0 {
		storedFindings := make([]storage.StoredFinding, 0, len(analysis.Findings))
		for _, f := range analysis.Findings {
			evRaw, _ := json.Marshal(f.Evidence)
			storedFindings = append(storedFindings, storage.StoredFinding{
				OrgID:      job.OrgID,
				DomainID:   job.DomainID,
				Category:   string(f.Category),
				Severity:   string(f.Severity),
				Title:      f.Title,
				Confidence: f.Confidence,
				Evidence:   evRaw,
				FoundAt:    now,
			})
		}
		_ = e.store.SaveDomainFindings(ctx, job.OrgID, job.DomainID, storedFindings)
	}

	currSnap := buildSnapshotPayload(analysis)
	currBytes, _ := json.Marshal(currSnap)
	currHash := hashBytes(currBytes)

	prev, prevErr := e.store.GetLatestDNSSnapshot(ctx, job.DomainID)
	_ = e.store.SaveDNSSnapshot(ctx, &storage.DNSSnapshot{
		DomainID:   job.DomainID,
		Records:    currBytes,
		RecordHash: currHash,
	})

	if prevErr == nil && prev != nil && prev.RecordHash != currHash {
		var prevSnap snapshotPayload
		if json.Unmarshal(prev.Records, &prevSnap) == nil {
			e.detectAndAlert(ctx, job, prevSnap, currSnap, now)
		}
	}

	interval := time.Duration(job.IntervalSeconds) * time.Second
	if interval < time.Minute {
		interval = time.Hour
	}
	return e.store.UpdateMonitoringJobRun(ctx, job.ID, now, now.Add(interval))
}

func (e *Engine) detectAndAlert(ctx context.Context, job storage.MonitoringJob, prev, curr snapshotPayload, now time.Time) {
	emit := func(evType, severity, msg string, oldV, newV any) {
		oldRaw, _ := json.Marshal(oldV)
		newRaw, _ := json.Marshal(newV)
		ev := &storage.MonitoringEvent{
			JobID:      job.ID,
			OrgID:      job.OrgID,
			DomainID:   job.DomainID,
			Domain:     job.Domain,
			EventType:  evType,
			Severity:   severity,
			OldValue:   oldRaw,
			NewValue:   newRaw,
			DetectedAt: now,
		}
		_ = e.store.SaveMonitoringEvent(ctx, ev)
		if e.dispatcher != nil {
			e.dispatcher.Dispatch(ctx, ev, msg)
		}
	}

	if prev.SPF != curr.SPF {
		sev := "medium"
		if curr.SPF == "" || strings.Contains(curr.SPF, "+all") {
			sev = "high"
		}
		emit("spf_changed", sev, fmt.Sprintf("SPF record changed for %s", job.Domain), prev.SPF, curr.SPF)
	}

	if prev.DMARC != curr.DMARC {
		sev := "medium"
		if curr.DMARC == "" || strings.Contains(strings.ToLower(curr.DMARC), "p=none") {
			sev = "high"
		}
		emit("dmarc_changed", sev, fmt.Sprintf("DMARC record changed for %s", job.Domain), prev.DMARC, curr.DMARC)
	}

	if !slices.Equal(prev.MX, curr.MX) {
		emit("mx_changed", "medium", fmt.Sprintf("MX records changed for %s", job.Domain), prev.MX, curr.MX)
	}

	if !slices.Equal(prev.NS, curr.NS) {
		emit("ns_changed", "high", fmt.Sprintf("Authoritative nameservers changed for %s", job.Domain), prev.NS, curr.NS)
	}

	if prev.Score-curr.Score >= 15 {
		emit("score_dropped", "high", fmt.Sprintf("Domain posture score dropped from %.0f to %.0f for %s", prev.Score, curr.Score, job.Domain), prev.Score, curr.Score)
	}
}

func buildSnapshotPayload(a *ms.DomainAnalysis) snapshotPayload {
	p := snapshotPayload{
		A:     append([]string(nil), a.DNS.A...),
		AAAA:  append([]string(nil), a.DNS.AAAA...),
		NS:    append([]string(nil), a.DNS.NS...),
		Score: a.Score.Value,
	}
	for _, mx := range a.DNS.MX {
		p.MX = append(p.MX, fmt.Sprintf("%d:%s", mx.Priority, mx.Host))
	}
	slices.Sort(p.A)
	slices.Sort(p.AAAA)
	slices.Sort(p.NS)
	slices.Sort(p.MX)

	if a.Authentication != nil {
		if a.Authentication.SPF != nil {
			p.SPF = a.Authentication.SPF.Record
		}
		if a.Authentication.DMARC != nil {
			p.DMARC = a.Authentication.DMARC.Record
		}
	}
	return p
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
