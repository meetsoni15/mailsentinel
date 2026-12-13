package mailsentinel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"
)

func TestAnalyzeDKIM(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate 2048 rsa key: %v", err)
	}
	der2048, err := x509.MarshalPKIXPublicKey(&rsa2048.PublicKey)
	if err != nil {
		t.Fatalf("marshal 2048 rsa key: %v", err)
	}
	b64_2048 := base64.StdEncoding.EncodeToString(der2048)

	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024 rsa key: %v", err)
	}
	der1024, err := x509.MarshalPKIXPublicKey(&rsa1024.PublicKey)
	if err != nil {
		t.Fatalf("marshal 1024 rsa key: %v", err)
	}
	b64_1024 := base64.StdEncoding.EncodeToString(der1024)

	// Synthetic 768-bit RSA public key to test <1024-bit detection without triggering rsa.GenerateKey minimum size check.
	weakModulus := new(big.Int).SetBit(new(big.Int), 767, 1)
	weakModulus.SetBit(weakModulus, 0, 1)
	der768, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: weakModulus, E: 65537})
	if err != nil {
		t.Fatalf("marshal 768 rsa key: %v", err)
	}
	b64_768 := base64.StdEncoding.EncodeToString(der768)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	b64_ed := base64.StdEncoding.EncodeToString(edPub)

	res := newMockDNSResolver()
	res.txt["sel1._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + b64_2048}
	res.txt["sub._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + b64_1024}
	res.txt["weak._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; h=sha1; t=y; p=" + b64_768}
	res.txt["revoked._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}
	res.txt["ed._domainkey.example.com"] = []string{"v=DKIM1; k=ed25519; p=" + b64_ed}

	scanner, err := New(WithTimeout(2*time.Second), WithCustomResolver(res))
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = scanner.Close() }()
	ctx := context.Background()

	t.Run("strong 2048-bit rsa", func(t *testing.T) {
		out, err := scanner.CheckDKIM(ctx, "example.com", "sel1")
		if err != nil {
			t.Fatalf("CheckDKIM failed: %v", err)
		}
		if !out.Valid || out.KeyLength != 2048 || out.Score.Value != 100 {
			t.Errorf("unexpected DKIM 2048 result: valid=%v bits=%d score=%.0f", out.Valid, out.KeyLength, out.Score.Value)
		}
	})

	t.Run("suboptimal 1024-bit rsa", func(t *testing.T) {
		out, err := scanner.CheckDKIM(ctx, "example.com", "sub")
		if err != nil {
			t.Fatalf("CheckDKIM failed: %v", err)
		}
		if !out.Valid || out.KeyLength != 1024 || out.Score.Value >= 100 {
			t.Errorf("expected suboptimal 1024-bit deduction, got valid=%v bits=%d score=%.0f", out.Valid, out.KeyLength, out.Score.Value)
		}
	})

	t.Run("weak 768-bit rsa with sha1 and testing mode", func(t *testing.T) {
		out, err := scanner.CheckDKIM(ctx, "example.com", "weak")
		if err != nil {
			t.Fatalf("CheckDKIM failed: %v", err)
		}
		if !out.Testing || out.KeyLength != 768 || out.Score.Value > 50 {
			t.Errorf("expected weak/testing warnings and low score, got testing=%v bits=%d score=%.0f", out.Testing, out.KeyLength, out.Score.Value)
		}
	})

	t.Run("revoked key", func(t *testing.T) {
		out, err := scanner.CheckDKIM(ctx, "example.com", "revoked")
		if err != nil {
			t.Fatalf("CheckDKIM failed: %v", err)
		}
		if !out.Revoked {
			t.Errorf("expected Revoked=true for empty p=")
		}
	})

	t.Run("ed25519 key", func(t *testing.T) {
		out, err := scanner.CheckDKIM(ctx, "example.com", "ed")
		if err != nil {
			t.Fatalf("CheckDKIM failed: %v", err)
		}
		if !out.Valid || out.KeyType != "ed25519" || out.KeyLength != 256 {
			t.Errorf("unexpected ed25519 result: %+v", out)
		}
	})

	t.Run("empty selector error", func(t *testing.T) {
		_, err := scanner.CheckDKIM(ctx, "example.com", "")
		if err != ErrInvalidSelector {
			t.Errorf("expected ErrInvalidSelector, got %v", err)
		}
	})
}
