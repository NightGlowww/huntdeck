package store

import (
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type queueScopeEvidence struct {
	Identifier  string `json:"identifier"`
	Severity    string `json:"severity"`
	Bounty      bool   `json:"bounty"`
	Instruction string `json:"instruction"`
}

func isUniformRewardScope(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "default", "all", "all assets", "general", "standard":
		return true
	default:
		return false
	}
}

func rewardRowMatchesEntry(rowScope string, e queueScopeEvidence, target string, singleRow bool) bool {
	scope := strings.TrimSpace(rowScope)
	if scope != "" {
		if strings.EqualFold(scope, strings.TrimSpace(e.Identifier)) || strings.EqualFold(scope, strings.TrimSpace(target)) {
			return true
		}
		if instr := strings.TrimSpace(e.Instruction); instr != "" {
			if strings.EqualFold(scope, instr) {
				return true
			}
			for _, line := range strings.Split(e.Instruction, "\n") {
				if line = strings.TrimSpace(line); line != "" && strings.EqualFold(scope, line) {
					return true
				}
			}
		}
	}
	return isUniformRewardScope(scope) && (strings.TrimSpace(e.Severity) != "" || singleRow)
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
	singleRow := len(p.Rewards) == 1
	for _, e := range entries {
		if !e.Bounty {
			continue
		}
		cap := 4
		if strings.TrimSpace(e.Severity) != "" {
			cap = queueSeverity(e.Severity)
			if cap == 0 {
				continue
			}
		}
		for _, row := range p.Rewards {
			if !rewardRowMatchesEntry(row.Scope, e, target, singleRow) {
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
