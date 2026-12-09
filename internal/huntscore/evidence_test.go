package huntscore

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func observedProgram(id int64) store.ScoreProgram {
	p := prog(id, "intigriti")
	p.Currency, p.StatsCurrency = "USD", "USD"
	p.StatsAt, p.StatsSourceAt, p.AcceptedAt = ptr(now), ptr(now), ptr(now)
	return p
}

func TestMoneyRanksDoNotMixCurrencies(t *testing.T) {
	a, b, c := observedProgram(1), observedProgram(2), observedProgram(3)
	a.TopBounty, b.TopBounty, c.TopBounty = ptr(100.0), ptr(200.0), ptr(10000.0)
	c.Currency, c.StatsCurrency = "EUR", "EUR"
	base := score(t, store.ScoreData{Programs: []store.ScoreProgram{a, b}})
	mixed := score(t, store.ScoreData{Programs: []store.ScoreProgram{a, b, c}})
	for _, id := range []int64{1, 2} {
		if part(base[id], Payout).Score != part(mixed[id], Payout).Score {
			t.Errorf("program %d changed payout percentile when an unrelated currency entered: %.1f -> %.1f", id, part(base[id], Payout).Score, part(mixed[id], Payout).Score)
		}
	}
	p := part(mixed[2], Payout)
	if len(p.Comparisons) != 1 || p.Comparisons[0].Currency != "USD" || p.Comparisons[0].Peers != 2 {
		t.Errorf("missing actual money cohort: %+v", p.Comparisons)
	}
}

func TestStaleStatisticsDoNotBecomeCurrentEvidence(t *testing.T) {
	p := observedProgram(1)
	p.Reports90d, p.Paid90d, p.AvgBounty, p.FirstResponseHours = ptr(10), ptr(10000.0), ptr(500.0), ptr(24.0)
	old := now.Add(-332 * 24 * time.Hour)
	p.StatsAt, p.StatsSourceAt = &old, &old
	got := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	if got.StatsStatus != "stale" || got.StatsAt == nil || !got.StatsAt.Equal(old) {
		t.Errorf("stale metadata lost: %+v", got)
	}
	for _, key := range []string{Competition, Payout, Response} {
		if part(got, key).Known {
			t.Errorf("stale %s treated as known", key)
		}
	}
	if got.Confidence == "high" {
		t.Error("obsolete statistics must not produce high confidence")
	}
	for _, v := range got.Parts {
		if strings.Contains(strings.Join(v.Reasons, " "), "paid in the last 90 days") {
			t.Error("obsolete payout presented as current rolling-90d evidence")
		}
	}
	p.TopBounty = ptr(2500.0)
	got = score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	if !part(got, Payout).Known {
		t.Error("advertised static bounty should remain usable after dynamic statistics expire")
	}
}

func TestUnlabelledAndNonfiniteMoneyIsNotKnown(t *testing.T) {
	for _, tc := range []struct {
		name, currency string
		amount         float64
	}{
		{"missing currency", "", 1000}, {"unsupported currency", "XYZ", 1000}, {"malformed currency", "$", 1000}, {"NaN", "USD", math.NaN()}, {"infinite", "USD", math.Inf(1)}, {"negative", "USD", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := observedProgram(1)
			p.Currency, p.StatsCurrency = tc.currency, tc.currency
			p.TopBounty, p.Paid90d, p.AvgBounty = ptr(tc.amount), ptr(tc.amount), ptr(tc.amount)
			p.Rewards = []platform.RewardRow{{Critical: platform.RewardRange{Max: tc.amount}}}
			d := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
			if math.IsNaN(d.Score) || math.IsInf(d.Score, 0) || d.Score < 0 || d.Score > 100 {
				t.Errorf("invalid score: %v", d.Score)
			}
			if part(d, Payout).Known {
				t.Error("invalid or unlabelled money presented as known payout")
			}
		})
	}
}

func TestNewRootExplanationCountsDistinctApexes(t *testing.T) {
	p := observedProgram(1)
	at := now.Add(-24 * time.Hour)
	d := store.ScoreData{Programs: []store.ScoreProgram{p}, Recent: []store.ScoreEntry{
		{ID: 1, ProgramID: 1, Identifier: "a.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, NewRoot: true, NewRoots: []string{"example.com"}},
		{ID: 2, ProgramID: 1, Identifier: "b.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, NewRoot: true, NewRoots: []string{"example.com"}},
	}}
	got := part(score(t, d)[1], Fresh)
	if !strings.Contains(strings.Join(got.Reasons, " "), "1 new root domain") {
		t.Errorf("root explanation must deduplicate one simultaneous new apex: %q", got.Reasons)
	}
}

func TestScoreIsIndependentOfInputOrder(t *testing.T) {
	a, b := observedProgram(1), observedProgram(2)
	a.TopBounty, b.TopBounty = ptr(1000.0), ptr(2000.0)
	d := store.ScoreData{Programs: []store.ScoreProgram{a, b}, Recent: []store.ScoreEntry{
		{ID: 1, ProgramID: 1, Identifier: "b.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: now.Add(-time.Hour)},
		{ID: 2, ProgramID: 1, Identifier: "a.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: now.Add(-time.Hour)},
	}}
	first := score(t, d)
	d.Programs[0], d.Programs[1] = d.Programs[1], d.Programs[0]
	d.Recent[0], d.Recent[1] = d.Recent[1], d.Recent[0]
	if other := score(t, d); !reflect.DeepEqual(first, other) {
		t.Errorf("per-program scores and explanations depend on input order: %#v vs %#v", first, other)
	}
}

func TestKnownEligibilityGatesPreventTargetRecommendations(t *testing.T) {
	for _, tc := range []struct {
		name, gate string
		change     func(*store.ScoreProgram)
	}{
		{"pending invitation", "invite_pending", func(p *store.ScoreProgram) { p.InvitePending = true }},
		{"scope unavailable", "scope_unavailable", func(p *store.ScoreProgram) { p.ScopeUnavailable = true }},
		{"unknown program state", "state_unknown", func(p *store.ScoreProgram) { p.State = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := observedProgram(1)
			tc.change(&p)
			d := store.ScoreData{Programs: []store.ScoreProgram{p}, Recent: []store.ScoreEntry{{ProgramID: 1, Identifier: "example.com", AssetType: scope.AssetDomain, AddedAt: now, Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "example.com"}}}}}
			scores := Compute(d, now, Presets[0])
			if scores[0].Detail.Gate != tc.gate {
				t.Errorf("gate=%q, want %q", scores[0].Detail.Gate, tc.gate)
			}
			if targets := ComputeTargets(d, scores, now); len(targets) != 0 {
				t.Error("known blocked/unknown-state program still produced target recommendations")
			}
		})
	}
}

func TestEvidenceAgeBoundariesAndModel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     *time.Time
		status string
		known  bool
	}{
		{"current", ptr(now), "current", true},
		{"last allowed instant", ptr(now.Add(-StatsMaxAge)), "current", true},
		{"expired", ptr(now.Add(-StatsMaxAge - time.Nanosecond)), "stale", false},
		{"undated", nil, "missing", false},
		{"zero", ptr(time.Time{}), "missing", false},
		{"future", ptr(now.Add(time.Second)), "missing", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := observedProgram(1)
			p.StatsAt = tc.at
			p.Reports90d = ptr(1)
			d := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
			if d.Model != "huntscore-v4" || d.StatsStatus != tc.status || part(d, Competition).Known != tc.known {
				t.Errorf("model/evidence=%q/%q/%v", d.Model, d.StatsStatus, part(d, Competition).Known)
			}
		})
	}
}

func TestAcceptedHistoryUsesItsOwnFreshness(t *testing.T) {
	p := observedProgram(1)
	p.StatsAt = nil
	p.Accepted90d = ptr(10)
	d := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	if !part(d, Competition).Known || d.AcceptedStatus != "current" {
		t.Error("fresh accepted feed should remain usable without a public stats snapshot")
	}
	p.AcceptedAt = ptr(now.Add(-AcceptedMaxAge - time.Nanosecond))
	d = score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	if part(d, Competition).Known || d.AcceptedStatus != "stale" {
		t.Error("old accepted feed should not look quiet simply because it stopped updating")
	}
}

func TestMoneySourcesKeepTheirUnitsAndZeroPaidIsObserved(t *testing.T) {
	p := observedProgram(1)
	p.Currency = " usd "
	p.StatsCurrency = "eur"
	p.TopBounty = ptr(1000.0)
	p.StatsTopBounty = ptr(10000.0)
	p.Paid90d = ptr(0.0)
	d := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	got := part(d, Payout)
	if len(got.Comparisons) != 2 || got.Comparisons[0].Currency != "USD" || got.Comparisons[1].Currency != "EUR" {
		t.Errorf("mixed source units lost: %+v", got.Comparisons)
	}
	text := strings.Join(got.Reasons, " ")
	if !strings.Contains(text, "$1k") || strings.Contains(text, "$10k") || !strings.Contains(text, "No payouts recorded in the last 90 days") {
		t.Errorf("original source amounts/units were changed: %q", text)
	}
	if p.Currency != " usd " || p.StatsCurrency != "eur" {
		t.Error("scoring changed its source inputs")
	}
}

func TestPayoutMonotonicWithinCurrency(t *testing.T) {
	a, b, c := observedProgram(1), observedProgram(2), observedProgram(3)
	a.TopBounty, b.TopBounty, c.TopBounty = ptr(100.0), ptr(200.0), ptr(300.0)
	d := store.ScoreData{Programs: []store.ScoreProgram{a, b, c}}
	before := part(score(t, d)[1], Payout).Score
	d.Programs[0].TopBounty = ptr(400.0)
	after := part(score(t, d)[1], Payout).Score
	if after <= before {
		t.Errorf("higher same-unit bounty reduced ranking: %v -> %v", before, after)
	}
}

func TestInvalidTargetDatesAndMixedRootNovelty(t *testing.T) {
	p := observedProgram(1)
	for _, at := range []time.Time{{}, now.Add(24 * time.Hour)} {
		d := store.ScoreData{Programs: []store.ScoreProgram{p}, Recent: []store.ScoreEntry{{ProgramID: 1, Identifier: "example.com", AssetType: scope.AssetDomain, AddedAt: at, Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "example.com"}}}}}
		scores := Compute(d, now, Presets[0])
		if part(scores[0].Detail, Fresh).Score != 0 || len(ComputeTargets(d, scores, now)) != 0 {
			t.Error("unknown/future addition must not produce a fresh recommendation")
		}
	}
	e := store.ScoreEntry{ProgramID: 1, AddedAt: now, Bounty: true, NewRoot: true, NewRoots: []string{"example.org"}, Targets: []store.ScoreTarget{
		{Kind: scope.KindDomain, Value: "known.example.com", Apex: "example.com"},
		{Kind: scope.KindDomain, Value: "new.example.org", Apex: "example.org"},
	}}
	d := store.ScoreData{Programs: []store.ScoreProgram{p}, Recent: []store.ScoreEntry{e}}
	targets := ComputeTargets(d, Compute(d, now, Presets[0]), now)
	if len(targets) != 2 || targets[0].Score >= targets[1].Score || strings.Contains(strings.Join(targets[0].Reasons, " "), "Root domain new") {
		t.Errorf("one novel root incorrectly boosted the entry's known roots: %+v", targets)
	}
}

func TestUnknownOrFutureLaunchDateDoesNotChangeCompetition(t *testing.T) {
	p := observedProgram(1)
	base := part(score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1], Competition).Score
	for _, at := range []time.Time{{}, now.Add(24 * time.Hour)} {
		p.StartedAt = &at
		got := part(score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1], Competition)
		if got.Score != base {
			t.Errorf("unreliable launch date changed competition: %v -> %v", base, got.Score)
		}
	}
}
