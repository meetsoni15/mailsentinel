package mailsentinel

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// DefaultScoringWeights returns balanced default category weights for overall scoring.
func DefaultScoringWeights() ScoringWeights {
	return ScoringWeights{
		EmailQuality:       0.15,
		DomainSecurity:     0.25,
		IPReputation:       0.20,
		Authentication:     0.25,
		ThreatIntelligence: 0.15,
	}
}

// ScoringEngine computes explainable 0-100 risk scores (100 = healthy/low observed risk).
type ScoringEngine struct {
	weights         ScoringWeights
	providerWeights map[string]float64
}

// NewScoringEngine initializes a ScoringEngine with the given weights and optional
// per-provider reliability multipliers (0.0-1.0).
func NewScoringEngine(weights ScoringWeights, providerWeights map[string]float64) *ScoringEngine {
	if weights.EmailQuality == 0 && weights.DomainSecurity == 0 &&
		weights.IPReputation == 0 && weights.Authentication == 0 && weights.ThreatIntelligence == 0 {
		weights = DefaultScoringWeights()
	}
	pw := make(map[string]float64, len(providerWeights))
	for k, v := range providerWeights {
		if v < 0 {
			v = 0
		} else if v > 1 {
			v = 1
		}
		pw[strings.ToLower(k)] = v
	}
	return &ScoringEngine{
		weights:         weights,
		providerWeights: pw,
	}
}

// ScoreFindings computes a category score from a slice of findings using diminishing
// deductions for repeated findings of the same ID or category.
//
// availableSignals / totalSignals determines confidence (0.0-1.0). Unavailable data
// reduces confidence without penalizing the score.
func (e *ScoringEngine) ScoreFindings(
	category ScoreCategory,
	findings []Finding,
	availableSignals int,
	totalSignals int,
) Score {
	now := time.Now().UTC()
	score := 100.0

	// Group deductions by finding ID so duplicate observations diminish (1.0, 0.5, 0.25, ...).
	seenIDCount := make(map[string]int)
	var components []ScoreComponent

	for _, f := range findings {
		baseWeight := f.Severity.Weight()
		if baseWeight == 0 {
			continue
		}

		// Apply provider reliability weight if finding is attributed to a specific provider.
		rel := e.reliabilityForFinding(f)
		count := seenIDCount[f.ID]
		seenIDCount[f.ID] = count + 1
		diminishingFactor := math.Pow(0.5, float64(count))

		impact := baseWeight * rel * diminishingFactor
		if impact <= 0 {
			continue
		}
		score -= impact

		components = append(components, ScoreComponent{
			Name:        f.ID,
			Score:       math.Max(0, 100-impact),
			Weight:      rel * diminishingFactor,
			Impact:      round2(impact),
			Description: f.Title,
		})
	}

	if score < 0 {
		score = 0
	}
	score = round2(score)

	confidence := 0.5
	if totalSignals > 0 {
		confidence = float64(availableSignals) / float64(totalSignals)
		if confidence < 0 {
			confidence = 0
		} else if confidence > 1 {
			confidence = 1
		}
	}
	confidence = round2(confidence)

	explanation := fmt.Sprintf("%s score: %.0f/100 (confidence: %.0f%%", category, score, confidence*100)
	if availableSignals < totalSignals {
		explanation += fmt.Sprintf(", %d/%d data signals available", availableSignals, totalSignals)
	}
	explanation += ")."

	return Score{
		Value:       score,
		Category:    category,
		Confidence:  confidence,
		Components:  components,
		Explanation: explanation,
		Timestamp:   now,
	}
}

// ComputeOverall combines available category scores into a weighted overall assessment.
// Categories that were not evaluated (absent from the map) do NOT penalize the score;
// instead they reduce overall confidence proportionally to their weight.
func (e *ScoringEngine) ComputeOverall(categories map[ScoreCategory]Score) Score {
	now := time.Now().UTC()
	weightMap := map[ScoreCategory]float64{
		ScoreEmailQuality:       e.weights.EmailQuality,
		ScoreDomainSecurity:     e.weights.DomainSecurity,
		ScoreIPReputation:       e.weights.IPReputation,
		ScoreAuthentication:     e.weights.Authentication,
		ScoreThreatIntelligence: e.weights.ThreatIntelligence,
	}

	var (
		totalPossibleWeight float64
		presentWeight       float64
		weightedSum         float64
		confidenceWeighted  float64
		components          []ScoreComponent
	)

	for cat, w := range weightMap {
		if w <= 0 {
			continue
		}
		totalPossibleWeight += w
		sc, ok := categories[cat]
		if !ok {
			continue
		}
		presentWeight += w
		weightedSum += sc.Value * w
		confidenceWeighted += sc.Confidence * w
		components = append(components, ScoreComponent{
			Name:        string(cat),
			Score:       sc.Value,
			Weight:      w,
			Impact:      round2((100 - sc.Value) * w),
			Description: sc.Explanation,
		})
	}

	if presentWeight == 0 || totalPossibleWeight == 0 {
		return Score{
			Value:       100,
			Category:    ScoreOverall,
			Confidence:  0,
			Explanation: "No category scores available; score unpenalized with zero confidence.",
			Timestamp:   now,
		}
	}

	overall := round2(weightedSum / presentWeight)
	avgCategoryConf := confidenceWeighted / presentWeight
	coverageRatio := presentWeight / totalPossibleWeight
	overallConf := round2(avgCategoryConf * coverageRatio)

	return Score{
		Value:       overall,
		Category:    ScoreOverall,
		Confidence:  overallConf,
		Components:  components,
		Explanation: fmt.Sprintf("Overall security score: %.0f/100 (confidence: %.0f%% across %.0f%% of weighted dimensions).", overall, overallConf*100, coverageRatio*100),
		Timestamp:   now,
	}
}

// CompareScores returns the historical delta between a current and previous score.
func CompareScores(current, previous Score) ScoreDelta {
	delta := round2(current.Value - previous.Value)
	direction := "unchanged"
	if delta > 0.5 {
		direction = "improved"
	} else if delta < -0.5 {
		direction = "degraded"
	}
	return ScoreDelta{
		Category:        current.Category,
		Current:         current.Value,
		Previous:        previous.Value,
		Delta:           delta,
		Direction:       direction,
		ConfidenceDelta: round2(current.Confidence - previous.Confidence),
	}
}

func (e *ScoringEngine) reliabilityForFinding(f Finding) float64 {
	if len(f.Evidence) == 0 || len(e.providerWeights) == 0 {
		return 1.0
	}
	maxW := 0.0
	matched := false
	for _, ev := range f.Evidence {
		if w, ok := e.providerWeights[strings.ToLower(ev.Source)]; ok {
			matched = true
			if w > maxW {
				maxW = w
			}
		}
	}
	if !matched {
		return 1.0
	}
	return maxW
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
