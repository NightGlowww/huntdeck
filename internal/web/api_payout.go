package web

import (
	"time"

	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/store"
)

// apiPayoutSummary describes the strength of past payment evidence. It is
// independent of bounty eligibility, ranking and any future payment.
type apiPayoutSummary struct {
	PayoutConfidence string     `json:"payout_confidence" enum:"high,medium,none" doc:"Strength of past payment evidence (high, medium or none)."`
	PaidSource       *string    `json:"paid_source" enum:"actual,estimated,table" doc:"The strongest available evidence is actual, estimated, table or null. Each amount has its own source."`
	LastPaidAt       *time.Time `json:"last_paid_at" doc:"Latest explicitly dated public award seen, never a resolution, acceptance or disclosure date."`
}

type apiPayoutEvidence struct {
	Advertised           *apiBounty           `json:"advertised"`
	StatsCapturedAt      *time.Time           `json:"stats_captured_at"`
	StatsStatus          string               `json:"stats_status" enum:"current,stale,missing"`
	Paid90d              apiPayoutAmount      `json:"paid_90d"`
	PaidTotal            apiPayoutAmount      `json:"paid_total"`
	RewardedReportsKnown bool                 `json:"rewarded_reports_known"`
	FirstResponseHours   *float64             `json:"first_response_hours"`
	RewardedReports      *int                 `json:"rewarded_reports"`
	ObservedPaidReports  int                  `json:"observed_paid_reports" doc:"Distinct public report records with evidence of an award. Coverage may be partial."`
	AmountsShown         int                  `json:"amounts_shown"`
	BySeverity           []apiSeverityPayment `json:"by_severity"`
}

type apiPayoutAmount struct {
	Observation string   `json:"observation" enum:"unknown,zero,positive,negative" doc:"Missing, explicit zero, positive or negative recorded amount. Source marks estimates."`
	Value       *float64 `json:"value"`
	Currency    string   `json:"currency"`
	Source      *string  `json:"source" enum:"actual,estimated"`
	Method      string   `json:"method,omitempty" enum:"published,accepted_times_average,rewarded_times_average,estimated_from_totals,counted_from_totals" doc:"Published, calculated from saved totals, or estimated from report counts."`
}

type apiSeverityPayment struct {
	Severity      string   `json:"severity" enum:"critical,high,medium,low,none,unknown"`
	Currency      string   `json:"currency"`
	PaidReports   int      `json:"paid_reports"`
	AmountsShown  int      `json:"amounts_shown"`
	AverageBounty *float64 `json:"average_bounty"`
	MaxBounty     *float64 `json:"max_bounty"`
}

func payoutAmount(v *float64, currency string, estimated bool, method string) apiPayoutAmount {
	a := apiPayoutAmount{Value: rounded(v), Currency: currency, Observation: "unknown"}
	if v == nil {
		return a
	}
	switch {
	case *v > 0:
		a.Observation = "positive"
	case *v < 0:
		a.Observation = "negative"
	default:
		a.Observation = "zero"
	}
	a.Source, a.Method = ptrTo("actual"), method
	if estimated {
		a.Source = ptrTo("estimated")
	}
	return a
}

func paidWindowMethod(p store.ProgramListItem) string {
	switch {
	case p.Paid90dEstimated:
		return "accepted_times_average"
	case p.CountedDays == nil:
		return "published"
	case p.Platform == "bugcrowd":
		return "rewarded_times_average"
	case p.Paid90dIsEstimate():
		return "estimated_from_totals"
	default:
		return "counted_from_totals"
	}
}

func statsRecency(at *time.Time, now time.Time) string {
	switch {
	case at == nil || at.IsZero() || at.After(now):
		return "missing"
	case now.Sub(*at) > huntscore.StatsMaxAge:
		return "stale"
	default:
		return "current"
	}
}

func payoutSummary(p store.ProgramListItem, paid store.ProgramPayments, now time.Time) apiPayoutSummary {
	out := apiPayoutSummary{PayoutConfidence: "none", LastPaidAt: paid.LastPaidAt}
	has90 := p.Paid90d != nil && *p.Paid90d > 0
	hasTotal := p.PaidAll != nil && *p.PaidAll > 0
	direct90 := has90 && !p.Paid90dIsEstimate()
	switch {
	case direct90 || (hasTotal && !p.PaidAllEstimated) || paid.AmountsShown > 0:
		out.PaidSource = ptrTo("actual")
	case has90 || hasTotal:
		out.PaidSource = ptrTo("estimated")
	case paid.PaidReports > 0 || (p.Rewarded != nil && *p.Rewarded > 0) || (p.AvgPayout != nil && *p.AvgPayout > 0):
		// Published averages and counts can confirm past payments without
		// revealing a single dated amount.
		out.PaidSource = ptrTo("actual")
	default:
		if p.BountyFrom == store.PayFromListing || p.BountyFrom == store.PayFromTable {
			out.PaidSource = ptrTo("table")
		}
		return out
	}
	out.PayoutConfidence = "medium"
	if _, known := store.USDValue(1, p.StatsCurrency); direct90 && known && statsRecency(p.StatsCapturedAt, now) == "current" {
		out.PayoutConfidence = "high"
	}
	return out
}

func payoutEvidence(p store.ProgramListItem, paid store.ProgramPayments, now time.Time) apiPayoutEvidence {
	totalMethod := "published"
	if p.PaidAllEstimated {
		totalMethod = "rewarded_times_average"
	}
	out := apiPayoutEvidence{StatsCapturedAt: p.StatsCapturedAt, StatsStatus: statsRecency(p.StatsCapturedAt, now),
		Paid90d:         payoutAmount(p.Paid90d, p.StatsCurrency, p.Paid90dIsEstimate(), paidWindowMethod(p)),
		PaidTotal:       payoutAmount(p.PaidAll, p.StatsCurrency, p.PaidAllEstimated, totalMethod),
		RewardedReports: p.Rewarded, RewardedReportsKnown: p.Rewarded != nil, FirstResponseHours: p.FirstResponseHours, ObservedPaidReports: paid.PaidReports, AmountsShown: paid.AmountsShown,
		BySeverity: []apiSeverityPayment{}}
	if p.BountyFrom == store.PayFromListing || p.BountyFrom == store.PayFromTable {
		out.Advertised = &apiBounty{Min: p.BountyMin, Max: p.BountyMax, Currency: p.Currency, From: p.BountyFrom}
	}
	for _, key := range []string{"critical", "high", "medium", "low", "none", "unknown"} {
		v, ok := paid.BySeverity[key]
		if !ok {
			continue
		}
		b := apiSeverityPayment{Severity: key, Currency: p.Currency, PaidReports: v.PaidReports, AmountsShown: v.AmountsShown}
		if v.AmountsShown > 0 {
			b.AverageBounty = ptrTo(round2(v.Sum / float64(v.AmountsShown)))
			b.MaxBounty = rounded(&v.Max)
		}
		out.BySeverity = append(out.BySeverity, b)
	}
	return out
}

// A zero entry count alone says nothing about collection. Only label an
// actual, successfully checked empty snapshot as empty.
func (s *server) scopeSnapshot(p *store.ProgramDetail) string {
	switch {
	case p.ScopeFailedAt != nil:
		return "sync_failed"
	case p.ScopeUnavailableAt != nil:
		if p.Private {
			return "private_unavailable"
		}
		return "unavailable"
	case p.ScopeCheckedAt == nil || p.ScopeCheckedAt.IsZero() || p.ScopeCheckedAt.After(s.Store.Now()):
		return "unchecked"
	}
	if sch := s.platformSettings(p.Platform); sch.Enabled && sch.Full > 0 && s.Store.Now().Sub(*p.ScopeCheckedAt) > sch.Full {
		return "stale"
	}
	for _, e := range p.Entries {
		if e.RemovedAt == nil {
			return "recorded"
		}
	}
	return "empty"
}

func (p apiPayoutAmount) Estimated() bool { return p.Source != nil && *p.Source == "estimated" }
