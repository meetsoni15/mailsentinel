package postgres

import (
	"strings"
	"testing"
)

func TestLoadMigrations(t *testing.T) {
	migs, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations failed: %v", err)
	}
	if len(migs) == 0 {
		t.Fatalf("expected at least 1 embedded migration")
	}
	if migs[0].version != 1 || !strings.Contains(migs[0].upSQL, "CREATE TABLE users") || !strings.Contains(migs[0].downSQL, "DROP TABLE IF EXISTS users") {
		t.Errorf("unexpected migration[0]: %+v", migs[0])
	}
}
