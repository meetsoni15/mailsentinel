package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/meetsoni15/mailsentinel/adapters/rdap"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0"

// ScannerConfig mirrors JSON options passed into ms_scanner_new.
type ScannerConfig struct {
	TimeoutMs        int              `json:"timeout_ms,omitempty"`
	Concurrency      int              `json:"concurrency,omitempty"`
	DNSResolver      string           `json:"dns_resolver,omitempty"`
	EnableDNSSEC     *bool            `json:"enable_dnssec,omitempty"`
	EnableRDAP       bool             `json:"enable_rdap,omitempty"`
	EnableReputation bool             `json:"enable_reputation,omitempty"`
	ExtraDisposable  []string         `json:"extra_disposable,omitempty"`
	DNSBLZones       []ms.DNSBLConfig `json:"dnsbl_zones,omitempty"` // non-nil empty slice disables DNSBLs
}

type envelope struct {
	OK    bool       `json:"ok"`
	Data  any        `json:"data,omitempty"`
	Error *errDetail `json:"error,omitempty"`
}

type errDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type scannerEntry struct {
	scanner *ms.Scanner
	timeout time.Duration
}

type registry struct {
	nextID  atomic.Uint64
	entries sync.Map // uint64 -> *scannerEntry
}

var defaultRegistry = &registry{}

func (r *registry) newScanner(configJSON string, extraOpts ...ms.Option) (uint64, error) {
	var cfg ScannerConfig
	trimmed := strings.TrimSpace(configJSON)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			return 0, fmt.Errorf("invalid config json: %w", err)
		}
	}

	timeout := 30 * time.Second
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	opts := []ms.Option{
		ms.WithTimeout(timeout),
		ms.WithReputationChecks(cfg.EnableReputation),
	}
	if cfg.Concurrency > 0 {
		opts = append(opts, ms.WithConcurrency(cfg.Concurrency))
	}
	if strings.TrimSpace(cfg.DNSResolver) != "" {
		opts = append(opts, ms.WithDNSResolver(strings.TrimSpace(cfg.DNSResolver)))
	}
	if cfg.EnableDNSSEC != nil {
		opts = append(opts, ms.WithDNSSEC(*cfg.EnableDNSSEC))
	}
	if cfg.EnableRDAP {
		opts = append(opts, ms.WithRDAPClient(rdap.NewClient(rdap.WithTimeout(timeout))))
	}
	if len(cfg.ExtraDisposable) > 0 {
		opts = append(opts, ms.WithExtraDisposableDomains(cfg.ExtraDisposable...))
	}
	if cfg.DNSBLZones != nil {
		opts = append(opts, ms.WithDNSBLs(cfg.DNSBLZones))
	}
	opts = append(opts, extraOpts...)

	scanner, err := ms.New(opts...)
	if err != nil {
		return 0, err
	}

	id := r.nextID.Add(1)
	r.entries.Store(id, &scannerEntry{
		scanner: scanner,
		timeout: timeout,
	})
	return id, nil
}

func (r *registry) freeScanner(id uint64) {
	if v, ok := r.entries.LoadAndDelete(id); ok {
		entry := v.(*scannerEntry)
		_ = entry.scanner.Close()
	}
}

func (r *registry) withEntry(id uint64) (*scannerEntry, string) {
	v, ok := r.entries.Load(id)
	if !ok {
		return nil, marshalError("INVALID_HANDLE", fmt.Sprintf("scanner handle %d is invalid or closed", id))
	}
	return v.(*scannerEntry), ""
}

func (r *registry) runCheck(id uint64, fn func(context.Context, *ms.Scanner) (any, error)) string {
	entry, errJSON := r.withEntry(id)
	if errJSON != "" {
		return errJSON
	}
	ctx, cancel := context.WithTimeout(context.Background(), entry.timeout)
	defer cancel()

	res, err := fn(ctx, entry.scanner)
	if err != nil {
		return marshalError("CHECK_FAILED", err.Error())
	}
	return marshalSuccess(res)
}

func marshalSuccess(data any) string {
	b, err := json.Marshal(envelope{OK: true, Data: data})
	if err != nil {
		return marshalError("ENCODE_ERROR", err.Error())
	}
	return string(b)
}

func marshalError(code, msg string) string {
	b, err := json.Marshal(envelope{
		OK: false,
		Error: &errDetail{
			Code:    code,
			Message: msg,
		},
	})
	if err != nil {
		return `{"ok":false,"error":{"code":"INTERNAL","message":"failed to encode error"}}`
	}
	return string(b)
}
