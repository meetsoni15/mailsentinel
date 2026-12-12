// Package lookalike generates typosquatting and Unicode homoglyph domain
// permutations for brand impersonation risk analysis.
package lookalike

import (
	"context"
	"sort"
	"strings"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

type Variant struct {
	Domain    string `json:"domain"`
	Technique string `json:"technique"`
	Resolves  bool   `json:"resolves"`
}

var homoglyphReplacements = map[rune]rune{
	'a': '\u0430', // Cyrillic а
	'e': '\u0435', // Cyrillic е
	'o': '\u043e', // Cyrillic о
	'p': '\u0440', // Cyrillic р
	'c': '\u0441', // Cyrillic с
}

var qwertyNeighbors = map[rune]string{
	'a': "qs", 'e': "wr", 'i': "uo", 'o': "ip", 'm': "n",
	'n': "bm", 's': "ad", 't': "ry", 'r': "et", 'l': "k",
}

var altTLDs = []string{"com", "net", "org", "co", "io", "info"}

// Generate produces up to maxVariants deterministic lookalike domains for domain.
func Generate(domain string, maxVariants int) []Variant {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	parts := strings.SplitN(domain, ".", 2)
	if len(parts) != 2 || len(parts[0]) < 2 {
		return nil
	}
	label, tld := parts[0], parts[1]

	seen := map[string]bool{domain: true}
	var out []Variant
	add := func(d, tech string) {
		if seen[d] || len(out) >= maxVariants {
			return
		}
		seen[d] = true
		out = append(out, Variant{Domain: d, Technique: tech})
	}

	// 1. Homoglyph substitution (high impersonation risk)
	for i, ch := range label {
		if h, ok := homoglyphReplacements[ch]; ok {
			add(label[:i]+string(h)+label[i+1:]+"."+tld, "homoglyph")
		}
	}

	// 2. TLD variations
	for _, alt := range altTLDs {
		if alt != tld {
			add(label+"."+alt, "tld_variation")
		}
	}

	// 3. Character omission
	for i := 0; i < len(label); i++ {
		if len(label) <= 2 {
			break
		}
		add(label[:i]+label[i+1:]+"."+tld, "omission")
	}

	// 4. Adjacent transposition
	for i := 0; i < len(label)-1; i++ {
		b := []byte(label)
		b[i], b[i+1] = b[i+1], b[i]
		add(string(b)+"."+tld, "transposition")
	}

	// 5. Character duplication
	for i := 0; i < len(label); i++ {
		add(label[:i+1]+label[i:]+"."+tld, "duplication")
	}

	// 6. Keyboard adjacent substitution
	for i, ch := range label {
		if neighbors, ok := qwertyNeighbors[ch]; ok {
			for _, n := range neighbors {
				add(label[:i]+string(n)+label[i+1:]+"."+tld, "keyboard_proximity")
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Technique == out[j].Technique {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Technique < out[j].Technique
	})
	return out
}

// CheckDNS probes whether generated variants currently resolve in DNS.
func CheckDNS(ctx context.Context, scanner *ms.Scanner, variants []Variant) []Variant {
	if scanner == nil {
		return variants
	}
	for i := range variants {
		if ctx.Err() != nil {
			break
		}
		res, err := scanner.CheckDomain(ctx, variants[i].Domain)
		if err == nil && res.Exists {
			variants[i].Resolves = true
		}
	}
	return variants
}
