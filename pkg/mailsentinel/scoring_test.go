package mailsentinel

import (
	"testing"
)

func TestScoringEngine_DiminishingAndReliability(t *testing.T) {
	eng := NewScoringEngine(DefaultScoringWeights(), map[string]float64{
		"low_trust":  0.5,
		"high_trust": 1.0,
	})

	findings := []Finding{
		{
			ID:       "ip_dnsbl_listed",
			Severity: SeverityMedium, // 10
			Title:    "Listed on DNSBL 1",
			Evidence: []Evidence{{Source: "high_trust"}},
		},
		{
			ID:       "ip_dnsbl_listed",
			Severity: SeverityMedium, // 10 * 0.5 diminishing = 5
			Title:    "Listed on DNSBL 2",
			Evidence: []Evidence{{Source: "high_trust"}},
		},
		{
			ID:       "weak_signal",
			Severity: SeverityMedium, // 10 * 0.5 reliability = 5
			Title:    "Low trust signal",
			Evidence: []Evidence{{Source: "low_trust"}},
		},
	}

	sc := eng.ScoreFindings(ScoreIPReputation, findings, 2, 4)
	// Expected deductions: 10 + 5 + 5 = 20 -> score = 80, confidence = 2/4 = 0.5
	if sc.Value != 80 {
		t.Errorf("expected score 80, got %.2f (%s)", sc.Value, sc.Explanation)
	}
	if sc.Confidence != 0.5 {
		t.Errorf("expected confidence 0.5, got %.2f", sc.Confidence)
	}
}

func TestScoringEngine_MissingDataDoesNotPenalize(t *testing.T) {
	eng := NewScoringEngine(DefaultScoringWeights(), nil)

	partial := map[ScoreCategory]Score{
		ScoreDomainSecurity: {Value: 100, Category: ScoreDomainSecurity, Confidence: 1.0},
		ScoreAuthentication: {Value: 100, Category: ScoreAuthentication, Confidence: 1.0},
	}
	overall := eng.ComputeOverall(partial)
	if overall.Value != 100 {
		t.Errorf("missing dimensions must not penalize score, got %.2f", overall.Value)
	}
	if overall.Confidence != 0.5 {
		t.Errorf("expected confidence 0.5 for 50%% weight coverage, got %.2f", overall.Confidence)
	}
}

func TestCompareScores(t *testing.T) {
	prev := Score{Category: ScoreDomainSecurity, Value: 70, Confidence: 0.7}
	curr := Score{Category: ScoreDomainSecurity, Value: 88, Confidence: 0.9}

	delta := CompareScores(curr, prev)
	if delta.Direction != "improved" || delta.Delta != 18 || delta.ConfidenceDelta != 0.2 {
		t.Errorf("unexpected score delta: %+v", delta)
	}
}
