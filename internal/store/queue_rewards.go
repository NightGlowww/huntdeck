package store

import (
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type queueScopeEvidence struct {
	Identifier string `json:"identifier"`
	Severity   string `json:"severity"`
	Bounty     bool   `json:"bounty"`
}

// queueReward keeps a target-specific supported amount distinct from a
// program-wide ceiling. A lower severity cannot inherit the critical award.
func queueReward(p *queueProgram, target string, entries []queueScopeEvidence) (amount float64, known, eligible bool, basis string) {
	if !p.OffersBounty {
		return 0, true, false, "target"
	}
	for _, e := range entries {
		eligible = eligible || e.Bounty
	}
	if !eligible {
		return 0, true, false, "target"
	}
	matched := false
	for _, e := range entries {
		if !e.Bounty {
			continue
		}
		cap := queueSeverity(e.Severity)
		if cap == 0 {
			continue
		}
		for _, row := range p.Rewards {
			if row.Scope != "" && !strings.EqualFold(row.Scope, e.Identifier) && !strings.EqualFold(row.Scope, target) {
				continue
			}
			matched = true
			bands := []platform.RewardRange{row.Low, row.Medium, row.High, row.Critical}
			for _, band := range bands[:cap] {
				if !finiteQueueValue(band.Min) || !finiteQueueValue(band.Max) || band.Min < 0 || band.Max < 0 {
					return 0, false, true, "unknown"
				}
				amount = max(amount, band.Min, band.Max)
			}
		}
	}
	if matched {
		if amount == 0 {
			return 0, true, true, "target"
		}
		if value, ok := USDValue(amount, p.Currency); ok {
			return value, true, true, "target"
		}
		return 0, false, true, "unknown_currency"
	}
	if p.Ceiling.Valid && p.Ceiling.Float64 > 0 {
		if value, ok := USDValue(p.Ceiling.Float64, p.Currency); ok {
			return value, false, true, "program"
		}
		return 0, false, true, "unknown_currency"
	}
	return 0, false, true, "unknown"
}

func queueSeverity(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}
