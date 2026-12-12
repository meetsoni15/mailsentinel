package mailsentinel

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

func (s *Scanner) analyzeDKIM(ctx context.Context, domain, selector string) (*DKIMResult, error) {
	start := time.Now()
	result := &DKIMResult{
		Domain:   domain,
		Selector: selector,
		Metadata: CheckMetadata{
			CheckedAt: time.Now(),
		},
	}

	if selector == "" {
		return nil, ErrInvalidSelector
	}

	queryDomain := fmt.Sprintf("%s._domainkey.%s", selector, domain)
	txtRecords, err := s.resolver.LookupTXT(ctx, queryDomain)
	if err != nil {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "dkim_lookup_error",
			Category:    CategoryDKIM,
			Severity:    SeverityHigh,
			Title:       "DKIM selector record not found",
			Description: fmt.Sprintf("Could not retrieve TXT record at %s: %s", queryDomain, err.Error()),
			Evidence: []Evidence{{
				Source:    "dns",
				Key:       "query",
				Value:     queryDomain,
				Timestamp: time.Now(),
			}},
			Confidence:     0.9,
			Recommendation: "Verify selector name and DNS publishing status.",
			Limitations: []string{
				"DKIM selectors must be provided; MailSentinel does not brute-force or guess selectors.",
			},
			Timestamp: time.Now(),
		})
		result.Score = Score{Value: 0, Category: ScoreAuthentication, Confidence: 0.5, Explanation: "DKIM record not found.", Timestamp: time.Now()}
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	var dkimRecord string
	for _, txt := range txtRecords {
		if strings.Contains(txt, "p=") {
			dkimRecord = txt
			break
		}
	}

	if dkimRecord == "" {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:             "dkim_missing_record",
			Category:       CategoryDKIM,
			Severity:       SeverityHigh,
			Title:          "No DKIM record with public key",
			Description:    fmt.Sprintf("No DKIM record found at %s containing a public key (p=).", queryDomain),
			Confidence:     0.9,
			Recommendation: "Publish the DKIM public key record.",
			Timestamp:      time.Now(),
		})
		result.Score = Score{Value: 0, Category: ScoreAuthentication, Confidence: 0.7, Explanation: "No valid DKIM record found.", Timestamp: time.Now()}
		result.Metadata.DurationMs = time.Since(start).Milliseconds()
		return result, nil
	}

	result.Record = dkimRecord
	result.Valid = true

	tags := parseDKIMTags(dkimRecord)

	if v, ok := tags["v"]; ok {
		result.Version = v
		if v != "DKIM1" {
			result.Findings = append(result.Findings, Finding{
				ID:          "dkim_unknown_version",
				Category:    CategoryDKIM,
				Severity:    SeverityMedium,
				Title:       "Unexpected DKIM version tag",
				Description: fmt.Sprintf("Expected 'DKIM1', found '%s'.", v),
				Confidence:  0.9,
				Timestamp:   time.Now(),
			})
		}
	}

	result.KeyType = "rsa"
	if k, ok := tags["k"]; ok {
		result.KeyType = strings.ToLower(k)
	}

	if h, ok := tags["h"]; ok {
		result.HashAlgos = strings.Split(h, ":")
		for _, algo := range result.HashAlgos {
			if strings.TrimSpace(strings.ToLower(algo)) == "sha1" {
				result.Findings = append(result.Findings, Finding{
					ID:             "dkim_weak_sha1",
					Category:       CategoryDKIM,
					Severity:       SeverityHigh,
					Title:          "DKIM permits weak SHA-1 hash",
					Description:    "SHA-1 is deprecated and vulnerable to collision attacks.",
					Confidence:     1.0,
					Recommendation: "Configure DKIM to use sha256 exclusively.",
					Timestamp:      time.Now(),
				})
			}
		}
	}

	if sTag, ok := tags["s"]; ok {
		result.Services = strings.Split(sTag, ":")
	}

	if t, ok := tags["t"]; ok {
		result.Flags = strings.Split(t, ":")
		for _, flag := range result.Flags {
			if strings.TrimSpace(flag) == "y" {
				result.Testing = true
				result.Findings = append(result.Findings, Finding{
					ID:             "dkim_testing_mode",
					Category:       CategoryDKIM,
					Severity:       SeverityMedium,
					Title:          "DKIM is in test mode (t=y)",
					Description:    "Receiving mail servers will not enforce DKIM failures while testing flag is active.",
					Confidence:     1.0,
					Recommendation: "Remove t=y when deploying to production.",
					Timestamp:      time.Now(),
				})
			}
		}
	}

	if p, ok := tags["p"]; ok {
		result.PublicKey = p
		if p == "" {
			result.Revoked = true
			result.Findings = append(result.Findings, Finding{
				ID:          "dkim_revoked_key",
				Category:    CategoryDKIM,
				Severity:    SeverityHigh,
				Title:       "DKIM key is revoked",
				Description: "Empty p= tag indicates the public key has been revoked.",
				Confidence:  1.0,
				Timestamp:   time.Now(),
			})
		} else {
			analyzeDKIMKey(result, p)
		}
	} else {
		result.Valid = false
		result.Findings = append(result.Findings, Finding{
			ID:          "dkim_missing_public_key",
			Category:    CategoryDKIM,
			Severity:    SeverityHigh,
			Title:       "DKIM record lacks p= tag",
			Description: "Public key material was not found in the record.",
			Confidence:  1.0,
			Timestamp:   time.Now(),
		})
	}

	result.Score = scoreDKIM(result)
	result.Metadata.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}

func analyzeDKIMKey(result *DKIMResult, pubKeyB64 string) {
	cleaned := strings.ReplaceAll(pubKeyB64, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "\t", "")
	keyBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		result.Findings = append(result.Findings, Finding{
			ID:          "dkim_invalid_base64",
			Category:    CategoryDKIM,
			Severity:    SeverityHigh,
			Title:       "Public key base64 decode failure",
			Description: "Could not decode key bytes from base64.",
			Confidence:  0.95,
			Timestamp:   time.Now(),
		})
		return
	}

	if result.KeyType == "rsa" {
		pub, err := x509.ParsePKIXPublicKey(keyBytes)
		if err != nil {
			pub2, err2 := x509.ParsePKCS1PublicKey(keyBytes)
			if err2 != nil {
				result.Findings = append(result.Findings, Finding{
					ID:          "dkim_key_parse_failed",
					Category:    CategoryDKIM,
					Severity:    SeverityMedium,
					Title:       "Could not parse RSA public key",
					Description: fmt.Sprintf("ASN.1 structure error: %s", err.Error()),
					Confidence:  0.75,
					Timestamp:   time.Now(),
				})
				return
			}
			result.KeyLength = pub2.N.BitLen()
		} else {
			if rsaPub, ok := pub.(*rsa.PublicKey); ok {
				result.KeyLength = rsaPub.N.BitLen()
			}
		}

		if result.KeyLength > 0 {
			if result.KeyLength < 1024 {
				result.Findings = append(result.Findings, Finding{
					ID:             "dkim_insecure_key_length",
					Category:       CategoryDKIM,
					Severity:       SeverityCritical,
					Title:          "Insecure RSA key length (<1024 bits)",
					Description:    fmt.Sprintf("Key length is %d bits. Vulnerable to factorization.", result.KeyLength),
					Confidence:     1.0,
					Recommendation: "Rotate to at least a 2048-bit key.",
					Timestamp:      time.Now(),
				})
			} else if result.KeyLength < 2048 {
				result.Findings = append(result.Findings, Finding{
					ID:             "dkim_suboptimal_key_length",
					Category:       CategoryDKIM,
					Severity:       SeverityMedium,
					Title:          "RSA key length below recommended 2048 bits",
					Description:    fmt.Sprintf("Key length is %d bits. NIST recommends >= 2048 bits.", result.KeyLength),
					Confidence:     1.0,
					Recommendation: "Upgrade to 2048-bit key.",
					Timestamp:      time.Now(),
				})
			} else {
				result.Findings = append(result.Findings, Finding{
					ID:          "dkim_strong_key_length",
					Category:    CategoryDKIM,
					Severity:    SeverityInfo,
					Title:       "Strong RSA key length (>=2048 bits)",
					Description: fmt.Sprintf("Key length is %d bits.", result.KeyLength),
					Confidence:  1.0,
					Timestamp:   time.Now(),
				})
			}
		}
	} else if result.KeyType == "ed25519" {
		result.KeyLength = 256
		result.Findings = append(result.Findings, Finding{
			ID:          "dkim_ed25519_key",
			Category:    CategoryDKIM,
			Severity:    SeverityInfo,
			Title:       "DKIM utilizes Ed25519 curve",
			Description: "Ed25519 provides compact, high-performance cryptographic signatures.",
			Confidence:  1.0,
			Timestamp:   time.Now(),
		})
	}
}

func parseDKIMTags(record string) map[string]string {
	tags := make(map[string]string)
	for _, part := range strings.Split(record, ";") {
		part = strings.TrimSpace(part)
		if eqIdx := strings.Index(part, "="); eqIdx >= 0 {
			key := strings.TrimSpace(part[:eqIdx])
			value := strings.TrimSpace(part[eqIdx+1:])
			tags[strings.ToLower(key)] = value
		}
	}
	return tags
}

func scoreDKIM(result *DKIMResult) Score {
	score := 100.0
	if result.Record == "" || !result.Valid {
		return Score{
			Value:       0,
			Category:    ScoreAuthentication,
			Confidence:  0.7,
			Explanation: "DKIM record was not found or failed validation.",
			Timestamp:   time.Now(),
		}
	}

	for _, f := range result.Findings {
		score -= f.Severity.Weight()
	}
	if score < 0 {
		score = 0
	}

	return Score{
		Value:       score,
		Category:    ScoreAuthentication,
		Confidence:  0.85,
		Explanation: fmt.Sprintf("DKIM score: %.0f/100 (key: %s, bits: %d).", score, result.KeyType, result.KeyLength),
		Timestamp:   time.Now(),
	}
}
