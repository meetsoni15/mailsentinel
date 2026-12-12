package mailsentinel

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"
)

// DisposableList implements DisposableChecker with thread-safe lookup,
// parent-domain matching, and support for loading community blocklists.
type DisposableList struct {
	mu      sync.RWMutex
	domains map[string]bool
}

// NewDisposableList creates a DisposableList seeded with the built-in dataset
// plus any extra domains provided.
func NewDisposableList(extra ...string) *DisposableList {
	m := make(map[string]bool, len(defaultDisposableDomains)+len(extra))
	for d := range defaultDisposableDomains {
		m[d] = true
	}
	for _, d := range extra {
		norm := strings.ToLower(strings.TrimSpace(d))
		if norm != "" {
			m[norm] = true
		}
	}
	return &DisposableList{domains: m}
}

// IsDisposable reports whether the domain or any parent domain is listed.
func (l *DisposableList) IsDisposable(_ context.Context, domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return false
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	if l.domains[d] {
		return true
	}
	parts := strings.Split(d, ".")
	for i := 1; i < len(parts)-1; i++ {
		if l.domains[strings.Join(parts[i:], ".")] {
			return true
		}
	}
	return false
}

// LoadReader merges newline-delimited domains (ignoring blank lines and # comments).
func (l *DisposableList) LoadReader(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	var added []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		added = append(added, strings.ToLower(line))
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range added {
		l.domains[d] = true
	}
	return nil
}

// Count returns the total number of registered disposable domains.
func (l *DisposableList) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.domains)
}
