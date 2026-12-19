package store

import (
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type queueScopeEvidence struct {
	Identifier  string `json:"identifier"`
	Severity    string `json:"severity"`
	RewardTier  string `json:"tier"`
	Bounty      bool   `json:"bounty"`
	Instruction string `json:"instruction"`
}

func isUniformRewardScope(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "default", "all", "all assets", "general", "standard",
		"in scope", "in-scope", "in scope targets", "in-scope targets",
		"all in-scope targets", "all in scope targets":
		return true
	default:
		return false
	}
}

func isZeroSeverity(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "none", "informational", "info":
		return true
	default:
		return false
	}
}

func rewardRowMatchesEntry(rowScope string, e queueScopeEvidence, target string, singleRow bool) bool {
	scope := strings.TrimSpace(rowScope)
	sev := strings.TrimSpace(e.Severity)
	stdSev := queueSeverity(sev)
	if scope != "" {
		if tier := strings.TrimSpace(e.RewardTier); tier != "" && strings.EqualFold(scope, tier) {
			return true
		}
		// Intigriti's historical rows store tier names ("Tier 1".."Tier 3") in
		// max_severity until re-synced with reward_tier. Unrecognized non-standard
		// severities only match RewardTier above or an explicit Severity label.
		if sev != "" && stdSev == 0 && !isZeroSeverity(sev) {
			return strings.EqualFold(scope, sev)
		}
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
	return isUniformRewardScope(scope) && (stdSev > 0 || (sev == "" && singleRow))
}

func rewardBandMid(b platform.RewardRange) (float64, bool) {
	if !finiteQueueValue(b.Min) || !finiteQueueValue(b.Max) || b.Min < 0 || b.Max < 0 {
		return 0, false
	}
	if b.Min > 0 && b.Max > 0 {
		return (b.Min + b.Max) / 2, true
	}
	if v := max(b.Min, b.Max); v > 0 {
		return v, true
	}
	return 0, false
}

func rewardBandMax(b platform.RewardRange) float64 {
	if !finiteQueueValue(b.Min) || !finiteQueueValue(b.Max) {
		return 0
	}
	return max(0, b.Min, b.Max)
}

// queueReward keeps a target-specific supported amount distinct from a
// program-wide ceiling. A lower severity cannot inherit the critical award.
func queueReward(p *queueProgram, target string, entries []queueScopeEvidence) (amount, typicalUSD float64, known, eligible, highOnly bool, basis string) {
	if !p.OffersBounty {
		return 0, 0, true, false, false, "target"
	}
	for _, e := range entries {
		eligible = eligible || e.Bounty
	}
	if !eligible {
		return 0, 0, true, false, false, "target"
	}
	matched := false
	maxCap := 0
	lowMedPay := false
	highCritPay := false
	typicalNative := 0.0
	singleRow := len(p.Rewards) == 1
	for _, e := range entries {
		if !e.Bounty {
			continue
		}
		sev := strings.TrimSpace(e.Severity)
		if isZeroSeverity(sev) {
			continue
		}
		cap := 4
		if s := queueSeverity(sev); s > 0 {
			cap = s
		}
		for _, row := range p.Rewards {
			if !rewardRowMatchesEntry(row.Scope, e, target, singleRow) {
				continue
			}
			matched = true
			if cap > maxCap {
				maxCap = cap
			}
			bands := []platform.RewardRange{row.Low, row.Medium, row.High, row.Critical}
			for _, band := range bands[:cap] {
				if !finiteQueueValue(band.Min) || !finiteQueueValue(band.Max) || band.Min < 0 || band.Max < 0 {
					return 0, 0, false, true, false, "unknown"
				}
				amount = max(amount, band.Min, band.Max)
			}
			if rewardBandMax(row.Low) > 0 || rewardBandMax(row.Medium) > 0 {
				lowMedPay = true
			}
			if rewardBandMax(row.High) > 0 || rewardBandMax(row.Critical) > 0 {
				highCritPay = true
			}
			var rowTypical float64
			if cap >= 3 {
				med, hasMed := rewardBandMid(row.Medium)
				high, hasHigh := rewardBandMid(row.High)
				switch {
				case hasMed && hasHigh:
					rowTypical = (med + high) / 2
				case hasHigh:
					rowTypical = high
				case hasMed:
					rowTypical = med
				}
			} else if cap == 2 {
				if med, hasMed := rewardBandMid(row.Medium); hasMed {
					rowTypical = med
				}
			}
			if rowTypical > typicalNative {
				typicalNative = rowTypical
			}
		}
	}
	highOnly = matched && highCritPay && !lowMedPay
	avgTypical := func() float64 {
		if p.AvgBounty.Valid && finiteQueueValue(p.AvgBounty.Float64) && p.AvgBounty.Float64 > 0 {
			if v, ok := USDValue(p.AvgBounty.Float64, p.StatsCurrency); ok {
				return v
			}
		}
		return 0
	}
	if matched {
		if amount == 0 {
			return 0, 0, true, true, highOnly, "target"
		}
		value, ok := USDValue(amount, p.Currency)
		if !ok {
			return 0, 0, false, true, highOnly, "unknown_currency"
		}
		if avg := avgTypical(); avg > 0 && maxCap >= 3 {
			typicalUSD = min(value, avg)
		} else if typicalNative > 0 {
			if tv, ok := USDValue(typicalNative, p.Currency); ok {
				typicalUSD = tv
			}
		} else if maxCap >= 3 {
			typicalUSD = avgTypical()
		}
		return value, typicalUSD, true, true, highOnly, "target"
	}
	typicalUSD = avgTypical()
	if p.Ceiling.Valid && p.Ceiling.Float64 > 0 {
		if value, ok := USDValue(p.Ceiling.Float64, p.Currency); ok {
			return value, typicalUSD, false, true, false, "program"
		}
		return 0, typicalUSD, false, true, false, "unknown_currency"
	}
	return 0, typicalUSD, false, true, false, "unknown"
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
