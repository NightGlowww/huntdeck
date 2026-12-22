package huntscore

import (
	"math"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestV6ModelVersionAndFreshApexNewRootWildcardPrecedence(t *testing.T) {
	pSameApex := prog(1, "hackerone")
	pDistinctApex := prog(2, "hackerone")
	pWildFirst := prog(3, "hackerone")
	pWildFirstRev := prog(4, "hackerone")
	pPrecedence := prog(5, "hackerone")

	at := days(1)
	d := store.ScoreData{
		Programs: []store.ScoreProgram{pSameApex, pDistinctApex, pWildFirst, pWildFirstRev, pPrecedence},
		Recent: []store.ScoreEntry{
			// 5 subdomains on 1 novel apex: decay applies to NewRoot entries too, and reason counts 1 new root domain.
			{ProgramID: 1, Identifier: "a.acme.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true},
			{ProgramID: 1, Identifier: "b.acme.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true},
			{ProgramID: 1, Identifier: "c.acme.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true},
			{ProgramID: 1, Identifier: "d.acme.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true},
			{ProgramID: 1, Identifier: "e.acme.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true},

			// 5 distinct novel apexes: no per-apex decay.
			{ProgramID: 2, Identifier: "a.one.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "one.example", NewRoot: true},
			{ProgramID: 2, Identifier: "a.two.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "two.example", NewRoot: true},
			{ProgramID: 2, Identifier: "a.three.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "three.example", NewRoot: true},
			{ProgramID: 2, Identifier: "a.four.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "four.example", NewRoot: true},
			{ProgramID: 2, Identifier: "a.five.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "five.example", NewRoot: true},

			// Wildcard claims seenByApex[apex] == 1 regardless of input order or AddedAt.
			{ProgramID: 3, Identifier: "api.example.net", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(2), Apex: "example.net", NewRoot: true},
			{ProgramID: 3, Identifier: "*.example.net", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1), Apex: "example.net", NewRoot: false},

			{ProgramID: 4, Identifier: "*.example.net", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1), Apex: "example.net", NewRoot: false},
			{ProgramID: 4, Identifier: "api.example.net", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(2), Apex: "example.net", NewRoot: true},

			// InternalNetwork / ThirdPartySurface / CoveredByWildcard / RegionalShard override NewRoot.
			{ProgramID: 5, Identifier: "10.0.0.1", AssetType: scope.AssetIP, Bounty: true, AddedAt: at, Apex: "internal.example", NewRoot: true, InternalNetwork: true},
			{ProgramID: 5, Identifier: "https://github.com/acme/repo", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "github.com", NewRoot: true, ThirdPartySurface: true},
			{ProgramID: 5, Identifier: "sub.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "example.com", NewRoot: true, CoveredByWildcard: true},
			{ProgramID: 5, Identifier: "gw.eu-west-2.example.org", AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, Apex: "example.org", NewRoot: true, RegionalShard: true},
		},
	}

	s := score(t, d)
	if s[1].Model != "huntscore-v8" {
		t.Fatalf("model = %q, want huntscore-v8", s[1].Model)
	}
	fSame, fDist := part(s[1], Fresh), part(s[2], Fresh)
	if fSame.Score >= fDist.Score {
		t.Errorf("same-apex NewRoot batch (%v) should decay below distinct apexes (%v)", fSame.Score, fDist.Score)
	}
	if r := strings.Join(fSame.Reasons, " "); !strings.Contains(r, "1 new root domain") {
		t.Errorf("same-apex NewRoot batch should report 1 new root domain, got %q", fSame.Reasons)
	}
	if r := strings.Join(fDist.Reasons, " "); !strings.Contains(r, "5 new root domains") {
		t.Errorf("distinct NewRoot batch should report 5 new root domains, got %q", fDist.Reasons)
	}

	if part(s[3], Fresh).Score != part(s[4], Fresh).Score {
		t.Errorf("wildcard-first fresh score should be order-independent: %v vs %v", part(s[3], Fresh).Score, part(s[4], Fresh).Score)
	}
	// Verify wildcard claimed slot 1 (weight 3) and domain claimed slot 2 (1/sqrt(2)) with NewRoot 1.5x.
	baseWild := decay(days(0).Sub(days(1)), 14) * assetWeight(scope.AssetWildcard)
	baseDom := decay(days(0).Sub(days(2)), 14) * assetWeight(scope.AssetDomain) * (1.0 / math.Sqrt(2)) * 1.5
	wantWildFirst := round1(saturate(baseWild+baseDom, 8))
	if math.Abs(part(s[3], Fresh).Score-wantWildFirst) > 0.11 {
		t.Errorf("wildcard-first fresh = %v, want ~%v", part(s[3], Fresh).Score, wantWildFirst)
	}

	// Precedence program: none of the 4 entries should grant NewRoot boost or count as new root domain.
	fPrec := part(s[5], Fresh)
	if strings.Contains(strings.Join(fPrec.Reasons, " "), "new root domain") {
		t.Errorf("suppressed entries should not report new root domain: %q", fPrec.Reasons)
	}
	wantPrecPts := decay(days(0).Sub(at), 14) * (assetWeight(scope.AssetIP)*0.25 +
		assetWeight(scope.AssetURL)*0.30 +
		assetWeight(scope.AssetDomain)*0.25 +
		assetWeight(scope.AssetDomain)*0.25)
	wantPrec := round1(saturate(wantPrecPts, 8))
	if math.Abs(fPrec.Score-wantPrec) > 0.11 {
		t.Errorf("precedence fresh = %v, want ~%v", fPrec.Score, wantPrec)
	}
}

func TestV6SevereSwampAndMicroBountyTrap(t *testing.T) {
	swamp := prog(1, "hackerone")
	swamp.Reports90d = ptr(700)
	swamp.Resolved90d = ptr(7) // 1% yield
	swamp.TopBounty = ptr(10000.0)
	swamp.Paid90d = ptr(20000.0)
	swamp.AvgBounty = ptr(1500.0)
	swamp.FirstResponseHours = ptr(12.0)

	freshClean := prog(2, "hackerone")
	freshClean.Reports90d = ptr(10)
	freshClean.Resolved90d = ptr(6) // 60% yield
	freshClean.TopBounty = ptr(10000.0)
	freshClean.Paid90d = ptr(20000.0)
	freshClean.AvgBounty = ptr(1500.0)
	freshClean.FirstResponseHours = ptr(12.0)

	crowdstreamSwamp := prog(3, "bugcrowd")
	crowdstreamSwamp.Reports90d = ptr(150)
	crowdstreamSwamp.Accepted90d = ptr(3) // 2% yield via Accepted90d fallback

	microUSD := prog(4, "hackerone")
	microUSD.Reports90d = ptr(10)
	microUSD.Resolved90d = ptr(6)
	microUSD.TopBounty = ptr(12000.0)
	microUSD.Paid90d = ptr(5000.0)
	microUSD.AvgBounty = ptr(53.0)
	microUSD.FirstResponseHours = ptr(12.0)

	microEUR := prog(5, "intigriti")
	microEUR.Currency, microEUR.StatsCurrency = "EUR", "EUR"
	microEUR.TopBounty = ptr(10000.0) // ~10,800 USD
	microEUR.Paid90d = ptr(5000.0)
	microEUR.AvgBounty = ptr(80.0) // ~86.4 USD <= 100 USD and top >= 20*avg

	fairEUR := prog(6, "intigriti")
	fairEUR.Currency, fairEUR.StatsCurrency = "EUR", "EUR"
	fairEUR.TopBounty = ptr(10000.0)
	fairEUR.Paid90d = ptr(5000.0)
	fairEUR.AvgBounty = ptr(120.0) // ~129.6 USD > 100 USD

	// Peer programs so percentiles are meaningful.
	p7 := prog(7, "hackerone")
	p7.Reports90d = ptr(40)
	p7.TopBounty = ptr(20000.0)
	p7.Paid90d = ptr(40000.0)
	p7.AvgBounty = ptr(2500.0)
	p7.FirstResponseHours = ptr(12.0)

	d := store.ScoreData{
		Programs: []store.ScoreProgram{swamp, freshClean, crowdstreamSwamp, microUSD, microEUR, fairEUR, p7},
		Recent: []store.ScoreEntry{
			{ProgramID: 1, Identifier: "*.swamp.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp2.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp3.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp4.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp5.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp6.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp7.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp8.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp9.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 1, Identifier: "*.swamp10.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean2.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean3.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean4.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean5.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean6.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean7.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean8.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean9.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 2, Identifier: "*.clean10.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro2.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro3.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro4.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro5.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro6.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro7.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro8.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro9.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
			{ProgramID: 4, Identifier: "*.micro10.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(0.1), NewRoot: true},
		},
	}

	s := score(t, d)
	sc := part(s[1], Competition)
	if !sc.Known || sc.Score > 4 {
		t.Errorf("severe swamp competition = %+v, want <= 4 (100*(1-0.90)-6)", sc)
	}
	lowYieldHits := 0
	for _, r := range sc.Reasons {
		if r == "Low acceptance yield suggests heavy duplicate or rejection rate" {
			lowYieldHits++
		}
	}
	if lowYieldHits != 1 {
		t.Errorf("expected low-yield reason exactly once, got %d in %q", lowYieldHits, sc.Reasons)
	}
	if !strings.Contains(strings.Join(sc.Reasons, "|"), "Heavy crowding dampens overall HuntScore") {
		t.Errorf("severe swamp missing dampener reason: %q", sc.Reasons)
	}
	if s[1].Score >= s[2].Score-20 {
		t.Errorf("swamp score (%v) should be damped far below clean fresh program (%v)", s[1].Score, s[2].Score)
	}

	// Accepted90d fallback triggers severeSwamp when Resolved90d is nil.
	csComp := part(s[3], Competition)
	if !csComp.Known || csComp.Score > 4 {
		t.Errorf("Accepted90d severe swamp = %+v, want <= 4", csComp)
	}

	// Micro-average USD payout trap (avg=$53, top=$12k).
	mp := part(s[4], Payout)
	if !strings.Contains(strings.Join(mp.Reasons, "|"), "Micro-average payouts despite high headline cap") {
		t.Errorf("USD micro-average trap missing reason: %q", mp.Reasons)
	}
	if s[4].Score >= s[2].Score-15 {
		t.Errorf("micro-average trap score (%v) should be well below fair fresh program (%v)", s[4].Score, s[2].Score)
	}
	// Verify low-payout dampener triggered on overall score when payout < 25.
	if mp.Score < 25 {
		var undamp float64
		for _, pt := range s[4].Parts {
			undamp += pt.Weight * pt.Score
		}
		want := round1(undamp * (0.75 + 0.25*(mp.Score/25.0)))
		if math.Abs(s[4].Score-want) > 0.11 {
			t.Errorf("micro-average overall score = %v, want ~%v (low-payout dampener)", s[4].Score, want)
		}
	}

	// Non-USD micro-average trap via store.USDValue conversion (EUR 80 -> ~86.4 USD <= 100).
	ep := part(s[5], Payout)
	if !strings.Contains(strings.Join(ep.Reasons, "|"), "Micro-average payouts despite high headline cap") {
		t.Errorf("EUR micro-average trap missing reason: %q", ep.Reasons)
	}
	fp := part(s[6], Payout)
	if strings.Contains(strings.Join(fp.Reasons, "|"), "Micro-average payouts despite high headline cap") {
		t.Errorf("EUR €120 avg (> $100 USD) should not trigger micro-average trap: %q", fp.Reasons)
	}
	if ep.Score >= fp.Score {
		t.Errorf("EUR micro-average (%v) should score below EUR €120 avg (%v)", ep.Score, fp.Score)
	}
}

func TestV6TargetScoresFortressPauseAndSurfacePrecedence(t *testing.T) {
	fortress := prog(1, "hackerone")
	fortress.Fortress = true
	fortress.Reports90d = ptr(700)
	fortress.Resolved90d = ptr(5)
	fortress.PaidTotal = ptr(900000.0)
	fortress.TopBounty = ptr(15000.0)
	fortress.Paid90d = ptr(50000.0)
	fortress.AvgBounty = ptr(1500.0)

	quiet := prog(2, "hackerone")
	quiet.Reports90d = ptr(5)
	quiet.Resolved90d = ptr(3)
	quiet.TopBounty = ptr(5000.0)
	quiet.Paid90d = ptr(10000.0)
	quiet.AvgBounty = ptr(800.0)

	paused := prog(3, "hackerone")
	paused.Reports90d = ptr(5)
	paused.Resolved90d = ptr(3)
	paused.TopBounty = ptr(5000.0)
	paused.Paid90d = ptr(10000.0)
	paused.AvgBounty = ptr(800.0)
	paused.TemporaryBountyPause = true

	// VDP must not get double-penalized by payout dampener in programValue.
	vdp := prog(4, "hackerone")
	vdp.OffersBounty = false

	d := store.ScoreData{
		Programs: []store.ScoreProgram{fortress, quiet, paused, vdp},
		Recent: []store.ScoreEntry{
			{ProgramID: 1, AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1),
				Targets: []store.ScoreTarget{{Kind: scope.KindWildcard, Value: "*.fortress.example.com", Apex: "fortress.example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1),
				Targets: []store.ScoreTarget{{Kind: scope.KindWildcard, Value: "*.quiet.example.com", Apex: "quiet.example.com"}}},
			{ProgramID: 3, AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1),
				Targets: []store.ScoreTarget{{Kind: scope.KindWildcard, Value: "*.paused.example.com", Apex: "paused.example.com"}}},
			// Surface precedence checks on quiet program.
			{ProgramID: 2, AssetType: scope.AssetIP, Bounty: true, AddedAt: days(1), NewRoot: true, InternalNetwork: true, RichBusinessSurface: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindIP, Value: "10.0.0.1", Apex: "internal.example"}}},
			{ProgramID: 2, AssetType: scope.AssetURL, Bounty: true, AddedAt: days(1), NewRoot: true, ThirdPartySurface: true, RichBusinessSurface: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindURL, Value: "https://github.com/acme/app", Apex: "github.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), NewRoot: true, RegionalShard: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "gw.eu-west-2.example.com", Apex: "example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), NewRoot: true, CoveredByWildcard: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "covered.example.com", Apex: "example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), NewRoot: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "novel.acme.example", Apex: "acme.example"}}},
		},
	}

	scores := Compute(d, now, Presets[0])
	byProg := map[int64]store.HuntDetail{}
	for _, sc := range scores {
		byProg[sc.ProgramID] = sc.Detail
	}
	if c := part(byProg[1], Competition); !c.Known || c.Score != 0 {
		t.Errorf("fortress swamp competition = %+v, want Known=true Score=0", c)
	}

	got := map[string]store.TargetScore{}
	for _, ts := range ComputeTargets(d, scores, now) {
		got[ts.Value] = ts
	}
	if got["*.fortress.example.com"].Score >= got["*.quiet.example.com"].Score {
		t.Errorf("Competition=0 fortress (%v) should lose to uncrowded fresh wildcard (%v)",
			got["*.fortress.example.com"].Score, got["*.quiet.example.com"].Score)
	}
	if got["*.paused.example.com"].Score >= got["*.quiet.example.com"].Score*0.45 {
		t.Errorf("TemporaryBountyPause target (%v) should be sharply cut below quiet (%v)",
			got["*.paused.example.com"].Score, got["*.quiet.example.com"].Score)
	}

	checks := []struct {
		target string
		want   string
	}{
		{"10.0.0.1", "Internal or private-network address"},
		{"https://github.com/acme/app", "Third-party store or repository listing"},
		{"gw.eu-west-2.example.com", "Regional gateway shard"},
		{"covered.example.com", "Covered by program wildcard"},
		{"novel.acme.example", "Root domain new to the program"},
	}
	for _, tc := range checks {
		joined := strings.Join(got[tc.target].Reasons, "|")
		if !strings.Contains(joined, tc.want) {
			t.Errorf("%s missing reason %q: %q", tc.target, tc.want, got[tc.target].Reasons)
		}
		if tc.target != "novel.acme.example" && strings.Contains(joined, "Root domain new to the program") {
			t.Errorf("%s should not receive NewRoot reason: %q", tc.target, got[tc.target].Reasons)
		}
	}
	if !(got["10.0.0.1"].Score < got["https://github.com/acme/app"].Score &&
		got["https://github.com/acme/app"].Score < got["gw.eu-west-2.example.com"].Score &&
		got["gw.eu-west-2.example.com"].Score < got["covered.example.com"].Score &&
		got["covered.example.com"].Score < got["novel.acme.example"].Score) {
		t.Errorf("target surface precedence ordering unexpected: internal=%v thirdparty=%v regional=%v covered=%v novel=%v",
			got["10.0.0.1"].Score,
			got["https://github.com/acme/app"].Score,
			got["gw.eu-west-2.example.com"].Score,
			got["covered.example.com"].Score,
			got["novel.acme.example"].Score)
	}

	// Verify VDP programValue does NOT apply the bounty payout dampener.
	pvVDP, _ := programValue(byProg[4], false)
	pvBounty, _ := programValue(byProg[4], true)
	if pvVDP <= pvBounty {
		t.Errorf("VDP programValue (%v) should not get bounty payout dampener (%v)", pvVDP, pvBounty)
	}
}
