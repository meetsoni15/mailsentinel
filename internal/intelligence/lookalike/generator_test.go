package lookalike

import "testing"

func TestGenerateLookalikes(t *testing.T) {
	variants := Generate("example.com", 30)
	if len(variants) == 0 {
		t.Fatalf("expected non-empty variants")
	}
	foundOmit := false
	foundTLD := false
	for _, v := range variants {
		if v.Domain == "exmple.com" && v.Technique == "omission" {
			foundOmit = true
		}
		if v.Domain == "example.net" && v.Technique == "tld_variation" {
			foundTLD = true
		}
	}
	if !foundOmit || !foundTLD {
		t.Errorf("missing expected variants (omit=%v, tld=%v)", foundOmit, foundTLD)
	}
}
