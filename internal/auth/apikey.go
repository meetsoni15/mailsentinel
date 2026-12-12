package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const apiKeyPrefix = "ms_live_"

// GenerateAPIKey creates a new CSPRNG API key, returning the plaintext key
// (shown once to the caller), its display prefix, and its SHA-256 hex hash for storage.
func GenerateAPIKey() (plaintext, prefix, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate api key: %w", err)
	}
	plaintext = apiKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = plaintext[:14] + "..."
	hash = HashAPIKey(plaintext)
	return plaintext, prefix, hash, nil
}

// HashAPIKey computes the SHA-256 hex digest of a plaintext API key.
func HashAPIKey(plaintext string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plaintext)))
	return hex.EncodeToString(sum[:])
}

// PseudonymizeEmail computes a deterministic HMAC-SHA256 hex digest for privacy-safe
// email check indexing without storing raw email addresses.
func PseudonymizeEmail(secret, email string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(mac.Sum(nil))
}
