package main

import (
	"testing"
)

func TestBenchmark10kSample(t *testing.T) {
	dir := t.TempDir()
	stats, err := runBenchmark(dir, 500, 4)
	if err != nil {
		t.Fatalf("runBenchmark failed: %v", err)
	}
	if stats.TotalEmails != 500 {
		t.Fatalf("expected 500 evaluated emails, got %d", stats.TotalEmails)
	}
	if stats.DisposableCount == 0 || stats.RoleBasedCount == 0 || stats.SyntaxInvalid == 0 {
		t.Fatalf("expected non-zero category counts, got %+v", stats)
	}
}
