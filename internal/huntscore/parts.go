package huntscore

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// submissionVolume is how many reports were submitted in about 90 days.
func submissionVolume(p store.ScoreProgram) (float64, string, bool) {
	switch {
	case p.Reports90d != nil && *p.Reports90d >= 0:
		return float64(*p.Reports90d), strconv.Itoa(*p.Reports90d) + " reports in 90 days", true
	case p.Reports7d != nil && *p.Reports7d >= 0:
		return float64(*p.Reports7d) * 90 / 7, strconv.Itoa(*p.Reports7d) + " reports in the last 7 days", true
	case p.ReportsMonth != nil && *p.ReportsMonth >= 0:
		return float64(*p.ReportsMonth) * 3, strconv.Itoa(*p.ReportsMonth) + " reports this month", true
	}
	return 0, "", false
}

// acceptedVolume is how many valid/rewarded reports appeared in about 90 days.
func acceptedVolume(p store.ScoreProgram) (float64, string, bool) {
	switch {
	case p.Accepted90d != nil && *p.Accepted90d >= 0:
		return float64(*p.Accepted90d), strconv.Itoa(*p.Accepted90d) + " accepted reports in 90 days", true
	case p.Rewarded90d != nil && nonnegative(*p.Rewarded90d):
		// A program keeping CrowdStream private: the rise in its count of
		// rewarded reports, the nearest to accepted reports it shares.
		n := strconv.Itoa(int(math.Round(*p.Rewarded90d)))
		if p.RewardedDays != nil && *p.RewardedDays < 90 {
			return *p.Rewarded90d, "≈" + n + " rewarded reports in 90 days (from " + strconv.Itoa(*p.RewardedDays) + " days of saved counts)", true
		}
		return *p.Rewarded90d, n + " rewarded reports in 90 days", true
	}
	return 0, "", false
}

// volume returns submission volume first, then accepted volume, for diagnostics and tests.
func volume(p store.ScoreProgram) (float64, string, bool) {
	if v, what, ok := submissionVolume(p); ok {
		return v, what, true
	}
	return acceptedVolume(p)
}

func maxPositiveInt(ptrs ...*int) (int, bool) {
	best := 0
	for _, p := range ptrs {
		if p != nil && *p > best {
			best = *p
		}
	}
	return best, best > 0
}

func hunterCount(p store.ScoreProgram) (int, bool) {
	return maxPositiveInt(p.Hunters, p.HackersThanked, p.Hunters90d)
}

func saturationCount(p store.ScoreProgram) (int, bool) {
	var knownScaled *int
	if p.KnownIssuesUnique != nil && *p.KnownIssuesUnique > 0 {
		v := 2 * *p.KnownIssuesUnique
		knownScaled = &v
	}
	return maxPositiveInt(p.RewardedReports, p.ResolvedReports, p.AcceptedTotal, p.TotalReports, knownScaled)
}

// scopeSurface measures attack surface size: wildcards count most, non-web
// assets remain visible, and big scopes count sub-linearly (hunters cluster).
func scopeSurface(p store.ScoreProgram) float64 {
	wild := max(0, p.Wildcards)
	domains := max(0, p.Domains)
	urls := max(0, p.URLs)
	ips := max(0, p.IPs)
	cidrs := max(0, p.CIDRs)
	total := max(0, p.InScope)
	if p.EffectiveInScope > 0 && p.EffectiveInScope < p.InScope {
		effDomains := max(0, p.EffectiveInScope-wild)
		domains = effDomains
		urls = min(urls, effDomains)
		total = p.EffectiveInScope
	}
	web := wild + domains + urls + ips + cidrs
	other := max(0, total-web)
	return 1 + 4*float64(wild) + float64(domains) + 0.5*float64(urls) + float64(ips) + 2*float64(cidrs) + float64(other)
}

func isMature(p store.ScoreProgram, now time.Time) bool {
	if p.StartedAt == nil || p.StartedAt.IsZero() || p.StartedAt.After(now) {
		return true
	}
	return now.Sub(*p.StartedAt) > 30*24*time.Hour
}

func cmpLabel(pct float64) string {
	if pct < 0.5 {
		return fmt.Sprintf("quieter than %d%%", int(math.Round((1-pct)*100)))
	}
	return fmt.Sprintf("busier than %d%%", int(math.Round(pct*100)))
}

type compSignal struct {
	metric string
	weight float64
	pct    float64
}

func competition(p store.ScoreProgram, r ranks, now time.Time) store.HuntPart {
	part := store.HuntPart{Key: Competition, Score: unknownScore}
	mature := isMature(p, now)
	var signals []compSignal

	crowdingPct, hasCrowding := r.pct("crowding", p)
	var subWhat string
	if hasCrowding {
		var subVol float64
		subVol, subWhat, _ = submissionVolume(p)
		if subVol == 0 && mature {
			crowdingPct = math.Max(crowdingPct, 0.55)
		}
		signals = append(signals, compSignal{metric: "crowding", weight: 0.50, pct: crowdingPct})
		part.Comparisons = append(part.Comparisons, r.comparison("crowding", p))
	}

	accPct, hasAccepted := r.pct("acceptedCrowding", p)
	var accWhat string
	lowAcceptedFloored := false
	if hasAccepted {
		var accVol float64
		accVol, accWhat, _ = acceptedVolume(p)
		if accVol <= 3 && mature {
			accPct = math.Max(accPct, 0.50)
			lowAcceptedFloored = true
		}
		signals = append(signals, compSignal{metric: "acceptedCrowding", weight: 0.25, pct: accPct})
		part.Comparisons = append(part.Comparisons, r.comparison("acceptedCrowding", p))
	}

	huntersPct, hasHunters := r.pct("hunters", p)
	if hasHunters {
		signals = append(signals, compSignal{metric: "hunters", weight: 0.35, pct: huntersPct})
		part.Comparisons = append(part.Comparisons, r.comparison("hunters", p))
	}

	satPct, hasSaturation := r.pct("saturation", p)
	if hasSaturation {
		signals = append(signals, compSignal{metric: "saturation", weight: 0.25, pct: satPct})
		part.Comparisons = append(part.Comparisons, r.comparison("saturation", p))
	}

	var effCrowd float64
	if len(signals) > 0 {
		var maxPct, sumW, sumWPct float64
		for _, s := range signals {
			maxPct = math.Max(maxPct, s.pct)
			sumW += s.weight
			sumWPct += s.weight * s.pct
		}
		effCrowd = 0.70*maxPct + 0.30*(sumWPct/sumW)
		part.Known = true
		part.Score = 100 * (1 - effCrowd)

		assets := plural(p.InScope, "in-scope asset", "in-scope assets")
		plat := platformLabel(p.Platform)
		if hasCrowding {
			part.Reasons = append(part.Reasons, fmt.Sprintf("%s for %s: %s of %s programs", subWhat, assets, cmpLabel(crowdingPct), plat))
		} else if hasAccepted {
			part.Reasons = append(part.Reasons, fmt.Sprintf("%s for %s: %s of %s programs", accWhat, assets, cmpLabel(accPct), plat))
			if lowAcceptedFloored {
				part.Reasons = append(part.Reasons, "Low accepted volume alone does not confirm low competition")
			}
		}
		if hasHunters {
			hc, _ := hunterCount(p)
			part.Reasons = append(part.Reasons, fmt.Sprintf("%d hunters for %s: %s of %s programs", hc, assets, cmpLabel(huntersPct), plat))
		}
		if p.KnownIssuesUnique != nil && *p.KnownIssuesUnique >= 10 {
			part.Reasons = append(part.Reasons, fmt.Sprintf("%d unique known issues recorded", *p.KnownIssuesUnique))
		} else if hasSaturation && !hasCrowding && !hasHunters {
			sc, _ := saturationCount(p)
			part.Reasons = append(part.Reasons, fmt.Sprintf("%d historical findings for %s: %s of %s programs", sc, assets, cmpLabel(satPct), plat))
		}
	} else {
		part.Reasons = append(part.Reasons, platformLabel(p.Platform)+" doesn't share report volume")
	}

	accepted90 := p.Resolved90d
	if accepted90 == nil {
		accepted90 = p.Accepted90d
	}
	severeSwamp := (p.TotalReports != nil && *p.TotalReports >= 30 && p.AcceptedTotal != nil && *p.AcceptedTotal > 0 && float64(*p.AcceptedTotal)/float64(*p.TotalReports) < 0.05) ||
		(p.Reports90d != nil && *p.Reports90d >= 100 && accepted90 != nil && *accepted90 > 0 && float64(*accepted90)/float64(*p.Reports90d) < 0.05) ||
		(p.Reports90d != nil && *p.Reports90d >= 400 && accepted90 != nil && *accepted90 > 0 && float64(*accepted90)/float64(*p.Reports90d) < 0.10)
	lowYield := (p.TotalReports != nil && *p.TotalReports >= 15 && p.AcceptedTotal != nil && float64(*p.AcceptedTotal)/float64(*p.TotalReports) < 0.12) ||
		(p.Reports90d != nil && *p.Reports90d >= 50 && accepted90 != nil && float64(*accepted90)/float64(*p.Reports90d) < 0.12)
	if severeSwamp {
		effCrowd = math.Max(effCrowd, 0.90)
		part.Known = true
		part.Score = 100*(1-effCrowd) - 6
		part.Reasons = append(part.Reasons, "Low acceptance yield suggests heavy duplicate or rejection rate")
	} else if lowYield {
		effCrowd = math.Max(effCrowd, 0.78)
		part.Known = true
		part.Score = 100 * (1 - effCrowd)
		part.Reasons = append(part.Reasons, "Low acceptance yield suggests heavy duplicate or rejection rate")
	}

	if p.Private && (!p.ScopeUnavailable || p.InScope > 0) {
		if part.Known {
			part.Score += 30
		} else {
			part.Score += 15
		}
		part.Reasons = append(part.Reasons, "Private: invite-only, far fewer hunters")
	}
	if p.StartedAt != nil && !p.StartedAt.IsZero() && !p.StartedAt.After(now) {
		switch age := now.Sub(*p.StartedAt); {
		case age < 180*24*time.Hour:
			if !part.Known || effCrowd < 0.5 {
				if part.Known {
					part.Score += 10
				} else {
					part.Score += 5
				}
				part.Reasons = append(part.Reasons, "Launched "+ago(age)+": not picked over yet")
			}
		case age > 4*365*24*time.Hour:
			part.Score -= 10
			part.Reasons = append(part.Reasons, "Running since "+p.StartedAt.Format("2006")+": well picked over")
		}
	}
	sat, _ := saturationCount(p)
	hc, _ := hunterCount(p)
	if p.Fortress || (!p.Private && (sat >= 400 || hc >= 300 || (p.PaidTotal != nil && *p.PaidTotal >= 500000))) {
		part.Score -= 12
		part.Reasons = append(part.Reasons, "Mature, heavily hunted program")
	}
	part.Score = math.Max(0, math.Min(100, part.Score))
	return part
}

// topAmount is a bounty table's highest critical (or, failing that, any)
// amount.
func topAmount(rows []platform.RewardRow) float64 {
	var crit, anyMax float64
	for _, r := range rows {
		if nonnegative(r.Critical.Max) {
			crit = math.Max(crit, r.Critical.Max)
		}
		for _, v := range []float64{r.Low.Max, r.Medium.Max, r.High.Max, r.Critical.Max} {
			if nonnegative(v) {
				anyMax = math.Max(anyMax, v)
			}
		}
	}
	if crit > 0 {
		return crit
	}
	return anyMax
}

func isHighOnlyTiers(rows []platform.RewardRow) bool {
	if len(rows) == 0 {
		return false
	}
	hasHigh := false
	for _, r := range rows {
		if (nonnegative(r.Low.Max) && r.Low.Max > 0) || (nonnegative(r.Medium.Max) && r.Medium.Max > 0) {
			return false
		}
		if (nonnegative(r.High.Max) && r.High.Max > 0) || (nonnegative(r.Critical.Max) && r.Critical.Max > 0) {
			hasHigh = true
		}
	}
	return hasHigh
}

func payout(p store.ScoreProgram, r ranks, now time.Time) store.HuntPart {
	part := store.HuntPart{Key: Payout}
	if !p.OffersBounty {
		part.Known = true
		part.Reasons = []string{"No bounties (disclosure program)"}
		return part
	}
	var sum, weight float64
	var hasTop, hasPaid90, hasAvg bool
	var topVal, paid90Val, avgVal float64
	add := func(metric string, w float64, reason func(v float64, currency string) string) {
		pct, ok := r.pct(metric, p)
		if !ok {
			return
		}
		v, _ := metricValue(metric, p)
		part.Comparisons = append(part.Comparisons, r.comparison(metric, p))
		if metric == "top" {
			hasTop = true
			topVal = v
		}
		if metric == "paid90" {
			hasPaid90 = true
			paid90Val = v
			if v == 0 {
				weight += w
				part.Reasons = append(part.Reasons, "No payouts recorded in the last 90 days")
				return
			}
		}
		if metric == "avg" {
			hasAvg = true
			avgVal = v
		}
		sum += w * pct
		weight += w
		part.Reasons = append(part.Reasons, fmt.Sprintf("%s (top %d%% on %s)", reason(v, metricCurrency(metric, p)), max(1, int(math.Round((1-pct)*100))), platformLabel(p.Platform)))
	}
	add("top", 0.15, func(v float64, currency string) string {
		if v > topAmount(p.Rewards) {
			return "Top bounty " + humanize.Money(v, currency) // from its stats or listing, past its table
		}
		return "Bounties up to " + humanize.Money(v, currency)
	})
	add("paid90", 0.45, func(v float64, currency string) string {
		if p.Paid90dEstimated {
			return "≈" + humanize.Money(v, currency) + " estimated paid in the last 90 days"
		}
		return humanize.Money(v, currency) + " paid in the last 90 days"
	})
	add("avg", 0.40, func(v float64, currency string) string { return "Average bounty " + humanize.Money(v, currency) })
	if weight == 0 {
		part.Score = unknownScore
		part.Reasons = []string{"Pays bounties; " + platformLabel(p.Platform) + " doesn't publish the amounts"}
		if p.Currency == "" && p.StatsCurrency == "" {
			part.Reasons = []string{unknownCurrencyReason}
		}
		return part
	}
	part.Known = true
	part.Score = 100 * sum / weight
	mature := isMature(p, now)
	if !hasPaid90 && !hasAvg {
		part.Score = 0.35*part.Score + 0.65*unknownScore
		part.Reasons = append(part.Reasons, "Advertised ceiling only; no recent payout history")
		if p.RewardedReports != nil && *p.RewardedReports == 0 && mature {
			part.Score *= 0.65
			part.Reasons = append(part.Reasons, "No rewarded reports recorded; advertised ceiling unverified")
		}
	} else if hasPaid90 && paid90Val == 0 && mature {
		part.Score *= 0.65
	}
	if isHighOnlyTiers(p.Rewards) {
		part.Score *= 0.85
		part.Reasons = append(part.Reasons, "Only high and critical severities pay bounties")
	}
	avgUSD, avgOK := store.USDValue(avgVal, metricCurrency("avg", p))
	topUSD, topOK := store.USDValue(topVal, metricCurrency("top", p))
	if p.TemporaryBountyPause || (hasTop && topVal > 0 && topVal <= 100 && strings.EqualFold(metricCurrency("top", p), "USD")) {
		part.Score *= 0.25
		part.Reasons = append(part.Reasons, "Bounty table capped at token amounts or temporarily paused")
	} else if hasTop && hasAvg && avgOK && topOK && avgUSD > 0 && avgUSD <= 100 && topUSD >= 20*avgUSD {
		part.Score *= 0.45
		part.Reasons = append(part.Reasons, "Micro-average payouts despite high headline cap")
	} else if hasTop && hasAvg && avgVal > 0 && avgVal <= 300 && topVal >= 40*avgVal {
		part.Score *= 0.78
		part.Reasons = append(part.Reasons, "High headline bounty, but low average payout")
	}
	return part
}

func response(p store.ScoreProgram, r ranks) store.HuntPart {
	part := store.HuntPart{Key: Response, Score: unknownScore}
	var sum, n float64
	add := func(metric string, reason string) {
		if pct, ok := r.pct(metric, p); ok {
			sum += pct
			n++
			part.Comparisons = append(part.Comparisons, r.comparison(metric, p))
			part.Reasons = append(part.Reasons, reason)
		}
	}
	if p.Efficiency != nil {
		add("efficiency", fmt.Sprintf("%d%% on time", *p.Efficiency))
	}
	if p.FirstResponseHours != nil {
		add("firstResponse", "First response in about "+humanize.Hours(*p.FirstResponseHours))
	}
	if p.TriageHours != nil {
		add("triage", "Most reports triaged within "+humanize.Hours(*p.TriageHours))
	}
	if p.ValidationHours != nil {
		add("validation", "Most reports validated within "+humanize.Hours(*p.ValidationHours))
	}
	if n == 0 {
		part.Reasons = []string{platformLabel(p.Platform) + " doesn't share response times"}
		return part
	}
	part.Known = true
	part.Score = 100 * sum / n
	return part
}

// metricValue is a program's raw value for a ranked metric; lower-is-better
// metrics are negated so that higher always ranks better.
func metricValue(metric string, p store.ScoreProgram) (float64, bool) {
	switch metric {
	case "crowding":
		v, _, ok := submissionVolume(p)
		if !ok {
			return 0, false
		}
		return v / math.Log(math.E+scopeSurface(p)), true
	case "acceptedCrowding":
		v, _, ok := acceptedVolume(p)
		if !ok {
			return 0, false
		}
		return v / math.Log(math.E+scopeSurface(p)), true
	case "hunters":
		v, ok := hunterCount(p)
		if !ok {
			return 0, false
		}
		return float64(v) / math.Log(math.E+scopeSurface(p)), true
	case "saturation":
		v, ok := saturationCount(p)
		if !ok {
			return 0, false
		}
		return float64(v) / math.Log(math.E+scopeSurface(p)), true
	case "top":
		if !p.OffersBounty {
			return 0, false
		}
		v, _, ok := topMetric(p)
		return v, ok
	case "paid90":
		if !p.OffersBounty || metricCurrency(metric, p) == "" {
			return 0, false
		}
		return finiteValue(p.Paid90d, false)
	case "avg":
		if !p.OffersBounty || metricCurrency(metric, p) == "" {
			return 0, false
		}
		return avgBountyValue(p)
	case "efficiency":
		if p.Efficiency == nil || *p.Efficiency < 0 || *p.Efficiency > 100 {
			return 0, false
		}
		return float64(*p.Efficiency), true
	case "firstResponse":
		v, ok := finiteValue(p.FirstResponseHours, true)
		return -v, ok
	case "triage":
		v, ok := finiteValue(p.TriageHours, true)
		return -v, ok
	case "validation":
		v, ok := finiteValue(p.ValidationHours, true)
		return -v, ok
	}
	return 0, false
}

var rankedMetrics = []string{
	"crowding", "acceptedCrowding", "hunters", "saturation",
	"top", "paid90", "avg",
	"efficiency", "firstResponse", "triage", "validation",
}

// ranks holds, per metric, platform and (for money) currency, each program's percentile: the
// share of the platform's programs with that metric that it beats (ties
// count half), shrunk toward 0.5 for small cohorts.
type rankValue struct {
	percentile float64
	peers      int
	currency   string
}
type ranks map[string]map[int64]rankValue

const priorPeers = 2.0

func newRanks(programs []store.ScoreProgram) ranks {
	r := ranks{}
	for _, m := range rankedMetrics {
		r[m] = map[int64]rankValue{}
		byPlatform := map[string][]store.ScoreProgram{}
		for _, p := range programs {
			if _, ok := metricValue(m, p); ok {
				key := p.Platform
				if moneyMetric(m) {
					key += "\x00" + metricCurrency(m, p)
				}
				byPlatform[key] = append(byPlatform[key], p)
			}
		}
		for _, ps := range byPlatform {
			vals := make([]float64, len(ps))
			for i, p := range ps {
				vals[i], _ = metricValue(m, p)
			}
			sorted := slices.Clone(vals)
			sort.Float64s(sorted)
			n := len(sorted)
			for i, p := range ps {
				below := sort.SearchFloat64s(sorted, vals[i])
				equal := sort.SearchFloat64s(sorted, math.Nextafter(vals[i], math.Inf(1))) - below
				rawPct := (float64(below) + float64(equal)/2) / float64(n)
				pct := (float64(n)*rawPct + priorPeers*0.5) / (float64(n) + priorPeers)
				r[m][p.ID] = rankValue{percentile: pct, peers: n, currency: metricCurrency(m, p)}
			}
		}
	}
	return r
}

func (r ranks) pct(metric string, p store.ScoreProgram) (float64, bool) {
	v, ok := r[metric][p.ID]
	return v.percentile, ok
}

func (r ranks) comparison(metric string, p store.ScoreProgram) store.HuntComparison {
	v := r[metric][p.ID]
	return store.HuntComparison{Metric: metric, Platform: p.Platform, Currency: v.currency, Peers: v.peers}
}
