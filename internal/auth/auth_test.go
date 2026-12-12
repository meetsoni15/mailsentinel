package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordArgon2id(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("expected PHC argon2id prefix, got %q", hash)
	}
	if err := VerifyPassword("correct-horse-battery-staple", hash); err != nil {
		t.Errorf("VerifyPassword valid failed: %v", err)
	}
	if err := VerifyPassword("wrong-password", hash); err != ErrInvalidPassword {
		t.Errorf("expected ErrInvalidPassword, got %v", err)
	}
}

func TestJWTManager(t *testing.T) {
	mgr, err := NewJWTManager("super-secret-signing-key-32-chars!!", "mailsentinel", 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewJWTManager failed: %v", err)
	}
	tok, err := mgr.IssueAccessToken("user-1", "org-1", "owner")
	if err != nil {
		t.Fatalf("IssueAccessToken failed: %v", err)
	}
	claims, err := mgr.Parse(tok)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if claims.UserID != "user-1" || claims.OrgID != "org-1" || claims.Role != "owner" {
		t.Errorf("unexpected claims: %+v", claims)
	}
	if _, err := mgr.Parse(tok + "tamper"); err == nil {
		t.Errorf("expected tampered token to fail verification")
	}
}

func TestAPIKeyAndRBAC(t *testing.T) {
	plain, prefix, hash, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	if !strings.HasPrefix(plain, "ms_live_") || prefix == "" || HashAPIKey(plain) != hash {
		t.Errorf("unexpected API key output: plain=%s prefix=%s hash=%s", plain, prefix, hash)
	}
	if !HasRolePermission("owner", PermAPIKeysManage) || HasRolePermission("viewer", PermDomainsWrite) {
		t.Errorf("RBAC role permission check failed")
	}
	if !HasScope([]string{"checks:run"}, PermChecksRun) || HasScope([]string{"checks:run"}, PermDomainsWrite) {
		t.Errorf("RBAC scope check failed")
	}
}
