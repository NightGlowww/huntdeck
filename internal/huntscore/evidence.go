package huntscore

import (
	"math"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// ModelVersion identifies the deterministic scoring semantics, independently of
// the application release or the selected weighting preset.
const ModelVersion = "huntscore-v7"

// Public statistics normally refresh daily (syncer.statsMaxAge is 20 hours).
// Seven days allows temporary platform outages, but never treats an entirely
// elapsed seven-day reporting window as current. Accepted feeds refresh weekly;
// two missed weekly refreshes make their competition evidence stale too.
const (
	StatsMaxAge    = 7 * 24 * time.Hour
	AcceptedMaxAge = 14 * 24 * time.Hour
)

const (
	evidenceCurrent       = "current"
	evidenceMissing       = "missing"
	evidenceStale         = "stale"
	staleStatsReason      = "Out-of-date public statistics are excluded from scoring"
	undatedStatsReason    = "Public statistics have no reliable date and are excluded from scoring"
	staleHistoryReason    = "Report history is out of date; its competition estimate is not used"
	undatedHistoryReason  = "Report history has no reliable sync date; its competition estimate is not used"
	unknownCurrencyReason = "Currency is unknown; amounts are excluded from comparisons"
)

func evidenceStatus(at *time.Time, now time.Time, maxAge time.Duration) string {
	if at == nil || at.IsZero() || at.After(now) {
		return evidenceMissing
	}
	if now.Sub(*at) > maxAge {
		return evidenceStale
	}
	return evidenceCurrent
}

// prepareEvidence returns a copy: scoring must neither rewrite source facts nor
// let an old rolling statistic remain eligible merely because it is non-nil.
func prepareEvidence(p store.ScoreProgram, now time.Time) store.ScoreProgram {
	p.Currency, p.StatsCurrency = currencyKey(p.Currency), currencyKey(p.StatsCurrency)
	if evidenceStatus(p.StatsAt, now, StatsMaxAge) != evidenceCurrent {
		p.Reports90d, p.Reports7d, p.ReportsMonth = nil, nil, nil
		p.Rewarded90d, p.RewardedDays = nil, nil
		p.Paid90d, p.PaidTotal, p.AvgBounty, p.AvgBountyLow, p.StatsTopBounty = nil, nil, nil, nil, nil
		p.Efficiency, p.FirstResponseHours, p.TriageHours, p.BountyHours, p.ValidationHours = nil, nil, nil, nil, nil
		p.Hunters, p.HackersThanked, p.Hunters90d = nil, nil, nil
		p.RewardedReports, p.ResolvedReports, p.AcceptedTotal, p.TotalReports = nil, nil, nil, nil
		p.KnownIssues, p.KnownIssuesUnique = nil, nil
	}
	if evidenceStatus(p.AcceptedAt, now, AcceptedMaxAge) != evidenceCurrent {
		p.Accepted90d, p.PayableAccepted90d, p.ShownBounties90d = nil, nil, nil
	}
	if p.OffersBounty && p.Paid90d == nil && p.PayableAccepted90d != nil && *p.PayableAccepted90d >= 0 {
		cur := currencyKey(p.StatsCurrency)
		if cur == "" {
			cur = currencyKey(p.Currency)
		}
		if cur != "" {
			switch {
			case p.ShownBounties90d != nil && nonnegative(*p.ShownBounties90d) && *p.ShownBounties90d > 0:
				v := *p.ShownBounties90d
				p.Paid90d, p.Paid90dEstimated, p.StatsCurrency = &v, true, cur
			case *p.PayableAccepted90d == 0:
				v := 0.0
				p.Paid90d, p.Paid90dEstimated, p.StatsCurrency = &v, true, cur
			default:
				if avg, ok := avgBountyValue(p); ok && p.StatsCurrency == cur {
					v := float64(*p.PayableAccepted90d) * avg
					p.Paid90d, p.Paid90dEstimated = &v, true
				}
			}
		}
	}
	return p
}

func evidenceWarning(p store.ScoreProgram, now time.Time, history bool) string {
	status := evidenceStatus(p.StatsAt, now, StatsMaxAge)
	if history {
		status = evidenceStatus(p.AcceptedAt, now, AcceptedMaxAge)
	}
	switch status {
	case evidenceStale:
		if history {
			return staleHistoryReason
		}
		return staleStatsReason
	case evidenceMissing:
		if history {
			return undatedHistoryReason
		}
		return undatedStatsReason
	}
	return ""
}

// A currency is an explicit unit, not an FX guess. Unlabelled or malformed
// units do not enter money cohorts. No exchange rates or network requests are
// involved, and differently labelled amounts are never compared directly.
func currencyKey(raw string) string {
	key := strings.ToUpper(strings.TrimSpace(raw))
	// Use the shared supported-unit registry for validation only. The converted
	// value is discarded: percentile comparisons stay in the original unit.
	if _, ok := store.USDValue(1, key); !ok {
		return ""
	}
	return key
}

func nonnegative(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
func finiteValue(v *float64, positive bool) (float64, bool) {
	if v == nil || !nonnegative(*v) || positive && *v == 0 {
		return 0, false
	}
	return *v, true
}

// Listing/table bounties remain usable without fresh statistics. A fresh
// observed maximum may extend them only in the same unit; otherwise the
// advertised maximum takes precedence rather than comparing raw currencies.
func topMetric(p store.ScoreProgram) (float64, string, bool) {
	cur := currencyKey(p.Currency)
	tableMax := topAmount(p.Rewards)
	top := tableMax
	var listedTop float64
	if v, ok := finiteValue(p.TopBounty, true); ok {
		listedTop = v
		top = math.Max(top, v)
	}
	if cur == "" {
		top = 0
	}
	statCur := currencyKey(p.StatsCurrency)
	if v, ok := finiteValue(p.StatsTopBounty, true); ok && statCur != "" {
		staleInflated := tableMax > 0 && (tableMax <= 100 || p.TemporaryBountyPause || (listedTop <= tableMax && v > 10*tableMax))
		if !staleInflated {
			if top == 0 {
				top, cur = v, statCur
			} else if cur == statCur {
				top = math.Max(top, v)
			}
		}
	}
	return top, cur, top > 0 && cur != ""
}

func moneyMetric(metric string) bool { return metric == "top" || metric == "paid90" || metric == "avg" }
func metricCurrency(metric string, p store.ScoreProgram) string {
	if metric == "top" {
		_, cur, _ := topMetric(p)
		return cur
	}
	if metric == "paid90" || metric == "avg" {
		return currencyKey(p.StatsCurrency)
	}
	return ""
}

func avgBountyValue(p store.ScoreProgram) (float64, bool) {
	high, okHigh := finiteValue(p.AvgBounty, true)
	if !okHigh {
		return 0, false
	}
	if low, okLow := finiteValue(p.AvgBountyLow, true); okLow && low <= high {
		return (low + high) / 2, true
	}
	return high, true
}

func hasDynamicStatistics(p store.ScoreProgram) bool {
	return p.Reports90d != nil || p.Reports7d != nil || p.ReportsMonth != nil || p.Rewarded90d != nil ||
		p.Hunters != nil || p.HackersThanked != nil || p.Hunters90d != nil ||
		p.RewardedReports != nil || p.ResolvedReports != nil || p.AcceptedTotal != nil || p.TotalReports != nil ||
		p.KnownIssues != nil || p.KnownIssuesUnique != nil ||
		p.Paid90d != nil || p.PaidTotal != nil || p.AvgBounty != nil || p.AvgBountyLow != nil || p.StatsTopBounty != nil ||
		p.Efficiency != nil || p.FirstResponseHours != nil || p.TriageHours != nil || p.BountyHours != nil || p.ValidationHours != nil
}

func statsForPart(p store.ScoreProgram, key string) bool {
	switch key {
	case Competition:
		return p.Reports90d != nil || p.Reports7d != nil || p.ReportsMonth != nil || p.Rewarded90d != nil ||
			p.Hunters != nil || p.HackersThanked != nil || p.Hunters90d != nil ||
			p.RewardedReports != nil || p.ResolvedReports != nil || p.AcceptedTotal != nil || p.TotalReports != nil ||
			p.KnownIssues != nil || p.KnownIssuesUnique != nil
	case Payout:
		return p.Paid90d != nil || p.AvgBounty != nil || p.AvgBountyLow != nil || p.StatsTopBounty != nil || p.RewardedReports != nil
	case Response:
		return p.Efficiency != nil || p.FirstResponseHours != nil || p.TriageHours != nil || p.BountyHours != nil || p.ValidationHours != nil
	}
	return false
}
