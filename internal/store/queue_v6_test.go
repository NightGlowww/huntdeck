package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

func TestV6WildcardSuffixRulesAndSameBatchCoverage(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	rules := []wildcardRule{
		{suffix: "sub.example.com", addedAt: t0},
	}

	cases := []struct {
		name    string
		kind    string
		value   string
		addedAt time.Time
		want    bool
	}{
		{"strict subdomain", "domain", "a.sub.example.com", t0, true},
		{"deep subdomain uppercase dot", "domain", "X.Y.SUB.EXAMPLE.COM.", t0.Add(time.Hour), true},
		{"url with scheme userinfo port path query frag", "url", "https://user:pass@a.sub.example.com:8443/api?x=1#top", t0, true},
		{"exact suffix not covered", "domain", "sub.example.com", t0, false},
		{"sibling subdomain not covered", "domain", "other.example.com", t0, false},
		{"lookalike suffix not covered", "domain", "notsub.example.com", t0, false},
		{"added before wildcard not covered", "domain", "a.sub.example.com", t0.Add(-time.Second), false},
		{"zero addedAt covered", "domain", "a.sub.example.com", time.Time{}, true},
		{"wildcard kind never covered", "wildcard", "*.a.sub.example.com", t0, false},
		{"cidr kind never covered", "cidr", "192.0.2.0/24", t0, false},
		{"ip kind never covered", "ip", "192.0.2.10", t0, false},
	}
	for _, tc := range cases {
		if got := isCoveredByWildcard(rules, tc.kind, tc.value, tc.addedAt); got != tc.want {
			t.Errorf("%s: isCoveredByWildcard(%q, %q, %v) = %v, want %v", tc.name, tc.kind, tc.value, tc.addedAt, got, tc.want)
		}
	}

	// Same-batch *.brand.example + login.brand.example, plus a sibling *.sub.example.net + other.example.net
	// and a shared multi-tenant PaaS host (acme.azurewebsites.net).
	s := newTestStore(t, func() time.Time { return t0 })
	ctx := t.Context()
	recentAt := t0.AddDate(0, 0, -2)
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "alpha", Name: "Alpha", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.",
		})
		if err != nil {
			return err
		}
		entries := []struct {
			key, id, asset string
			targets        []scope.Target
		}{
			{"wc-brand", "*.brand.example", scope.AssetWildcard, []scope.Target{{Kind: scope.KindWildcard, Value: "*.brand.example", Host: "brand.example", Apex: "brand.example"}}},
			{"sub-brand", "login.brand.example", scope.AssetDomain, []scope.Target{{Kind: scope.KindDomain, Value: "login.brand.example", Host: "login.brand.example", Apex: "brand.example"}}},
			{"wc-sub", "*.sub.example.net", scope.AssetWildcard, []scope.Target{{Kind: scope.KindWildcard, Value: "*.sub.example.net", Host: "sub.example.net", Apex: "example.net"}}},
			{"sib-net", "other.example.net", scope.AssetDomain, []scope.Target{{Kind: scope.KindDomain, Value: "other.example.net", Host: "other.example.net", Apex: "example.net"}}},
			{"paas", "acme.azurewebsites.net", scope.AssetDomain, []scope.Target{{Kind: scope.KindDomain, Value: "acme.azurewebsites.net", Host: "acme.azurewebsites.net", Apex: "azurewebsites.net"}}},
		}
		for _, e := range entries {
			eid, err := tx.InsertEntry(ctx, pid, e.key, "h1", platform.ScopeEntry{
				Identifier: e.id, AssetType: e.asset, InScope: true, BountyEligible: true, CreatedAt: &recentAt,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, eid, e.targets); err != nil {
				return err
			}
			for _, tgt := range e.targets {
				if _, err := tx.tx.ExecContext(ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,75,'[]')`,
					pid, tgt.Kind, tgt.Value, tgt.Apex, ts(recentAt)); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cands, err := s.QueueCandidates(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	byVal := map[string]QueueInput{}
	for _, c := range cands {
		byVal[c.Value] = c
	}

	if c := byVal["login.brand.example"]; !c.CoveredByWildcard || c.NewRoot {
		t.Fatalf("same-batch login.brand.example = covered:%v newRoot:%v, want true/false", c.CoveredByWildcard, c.NewRoot)
	}
	if c := byVal["*.brand.example"]; c.CoveredByWildcard || !c.NewRoot {
		t.Fatalf("*.brand.example = covered:%v newRoot:%v, want false/true", c.CoveredByWildcard, c.NewRoot)
	}
	if c := byVal["other.example.net"]; c.CoveredByWildcard || !c.NewRoot {
		t.Fatalf("sibling other.example.net = covered:%v newRoot:%v, want false/true", c.CoveredByWildcard, c.NewRoot)
	}
	if c := byVal["acme.azurewebsites.net"]; c.NewRoot {
		t.Fatalf("shared multi-tenant acme.azurewebsites.net got NewRoot=true")
	}

	sd, err := s.ScoreData(ctx, t0.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	scoreByID := map[string]ScoreEntry{}
	for _, e := range sd.Recent {
		scoreByID[e.Identifier] = e
	}
	if e := scoreByID["login.brand.example"]; !e.CoveredByWildcard || e.NewRoot || len(e.NewRoots) != 0 {
		t.Fatalf("ScoreData login.brand.example = %+v, want covered=true newRoot=false", e)
	}
	if e := scoreByID["*.brand.example"]; e.CoveredByWildcard || !e.NewRoot {
		t.Fatalf("ScoreData *.brand.example = %+v, want covered=false newRoot=true", e)
	}
	if e := scoreByID["other.example.net"]; e.CoveredByWildcard || !e.NewRoot {
		t.Fatalf("ScoreData other.example.net = %+v, want covered=false newRoot=true", e)
	}
	if e := scoreByID["acme.azurewebsites.net"]; e.NewRoot || len(e.NewRoots) != 0 {
		t.Fatalf("ScoreData acme.azurewebsites.net = %+v, want newRoot=false", e)
	}

	detail, err := s.Program(ctx, "hackerone", "alpha")
	if err != nil {
		t.Fatal(err)
	}
	// brand.example (from *.brand.example) + example.net (from *.sub.example.net / other.example.net) = 2; azurewebsites.net excluded.
	if detail.NewRoots90d != 2 {
		t.Fatalf("ProgramDetail.NewRoots90d = %d, want 2", detail.NewRoots90d)
	}
}

func TestV6InternalAndThirdPartyTargetsExcludedFromNewRootAndReady(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()
	recentAt := now.AddDate(0, 0, -2)

	if err := s.Write(ctx, func(tx *Tx) error {
		pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "beta", Name: "Beta", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.",
		})
		if err != nil {
			return err
		}
		entries := []struct {
			key, id, asset, kind, value, apex string
		}{
			{"ok", "api.beta.example", scope.AssetDomain, scope.KindDomain, "api.beta.example", "beta.example"},
			{"priv-ip", "10.10.14.5", scope.AssetIP, scope.KindIP, "10.10.14.5", ""},
			{"priv-url", "http://10.0.0.1/flag", scope.AssetURL, scope.KindURL, "http://10.0.0.1/flag", "10.0.0.1"},
			{"store-url", "https://microsoftedge.microsoft.com/addons/detail/foo", scope.AssetURL, scope.KindURL, "https://microsoftedge.microsoft.com/addons/detail/foo", "microsoft.com"},
		}
		for _, e := range entries {
			eid, err := tx.InsertEntry(ctx, pid, e.key, "h1", platform.ScopeEntry{
				Identifier: e.id, AssetType: e.asset, InScope: true, BountyEligible: true, CreatedAt: &recentAt,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, eid, []scope.Target{{Kind: e.kind, Value: e.value, Host: e.value, Apex: e.apex}}); err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,75,'[]')`,
				pid, e.kind, e.value, e.apex, ts(recentAt)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cands, err := s.QueueCandidates(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	byVal := map[string]QueueInput{}
	for _, c := range cands {
		byVal[c.Value] = c
	}

	if c := byVal["api.beta.example"]; c.InternalNetwork || c.ThirdPartySurface || !c.NewRoot || !c.Ready {
		t.Fatalf("api.beta.example = %+v, want ready new root", c)
	}
	for _, val := range []string{"10.10.14.5", "http://10.0.0.1/flag"} {
		c := byVal[val]
		if !c.InternalNetwork || c.NewRoot || c.Ready || c.RichBusinessSurface {
			t.Fatalf("%s = internal:%v newRoot:%v ready:%v rich:%v, want true/false/false/false",
				val, c.InternalNetwork, c.NewRoot, c.Ready, c.RichBusinessSurface)
		}
	}
	if c := byVal["https://microsoftedge.microsoft.com/addons/detail/foo"]; !c.ThirdPartySurface || c.NewRoot || c.Ready || c.RichBusinessSurface {
		t.Fatalf("store url = thirdParty:%v newRoot:%v ready:%v rich:%v, want true/false/false/false",
			c.ThirdPartySurface, c.NewRoot, c.Ready, c.RichBusinessSurface)
	}

	readyOnly, err := s.QueueCandidatesFiltered(ctx, QueueFilter{Ready: true}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(readyOnly) != 1 || readyOnly[0].Value != "api.beta.example" {
		t.Fatalf("Ready filter = %+v, want only api.beta.example", readyOnly)
	}

	sd, err := s.ScoreData(ctx, now.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	scoreByID := map[string]ScoreEntry{}
	for _, e := range sd.Recent {
		scoreByID[e.Identifier] = e
	}
	if e := scoreByID["10.10.14.5"]; !e.InternalNetwork || e.NewRoot {
		t.Fatalf("ScoreData 10.10.14.5 = %+v", e)
	}
	if e := scoreByID["http://10.0.0.1/flag"]; !e.InternalNetwork || e.NewRoot {
		t.Fatalf("ScoreData http://10.0.0.1/flag = %+v", e)
	}
	if e := scoreByID["https://microsoftedge.microsoft.com/addons/detail/foo"]; !e.ThirdPartySurface || e.NewRoot {
		t.Fatalf("ScoreData store url = %+v", e)
	}

	detail, err := s.Program(ctx, "hackerone", "beta")
	if err != nil {
		t.Fatal(err)
	}
	if detail.NewRoots90d != 1 {
		t.Fatalf("ProgramDetail.NewRoots90d = %d, want 1 (only beta.example)", detail.NewRoots90d)
	}
}

func TestV6SmallCohortBayesianShrinkage(t *testing.T) {
	programs := map[int64]*queueProgram{}
	var id int64 = 1

	// 3-program platform ("small")
	for i := 0; i < 3; i++ {
		programs[id] = &queueProgram{
			QueueInput: QueueInput{
				ProgramID:        id,
				Platform:         "small",
				SpeedKnown:       true,
				SpeedBasis:       "accepted",
				SpeedDays:        float64(i + 1),
				DisclosuresKnown: true,
				Disclosed365:     i * 10,
				InScope:          10,
			},
		}
		id++
	}
	// 50-program platform ("large")
	for i := 0; i < 50; i++ {
		programs[id] = &queueProgram{
			QueueInput: QueueInput{
				ProgramID:        id,
				Platform:         "large",
				SpeedKnown:       true,
				SpeedBasis:       "accepted",
				SpeedDays:        float64(i + 1),
				DisclosuresKnown: true,
				Disclosed365:     i * 10,
				InScope:          10,
			},
		}
		id++
	}

	normalizeQueuePrograms(programs)

	smallBest := programs[1]
	smallWorst := programs[3]
	largeBest := programs[4]
	largeWorst := programs[53]

	// Expected values with priorPeers = 4.0:
	// n=3 best: raw = 1 - 1/6 = 5/6, shrunk = (3*5/6 + 2) / 7 = 4.5 / 7
	// n=50 best: raw = 1 - 1/100 = 0.99, shrunk = (50*0.99 + 2) / 54 = 51.5 / 54
	wantSmallBest := (3*(1.0-1.0/6.0) + queueCohortPriorPeers*0.5) / (3 + queueCohortPriorPeers)
	wantLargeBest := (50*(1.0-1.0/100.0) + queueCohortPriorPeers*0.5) / (50 + queueCohortPriorPeers)

	if math.Abs(smallBest.SpeedRank-wantSmallBest) > 1e-9 || math.Abs(smallBest.DupRank-wantSmallBest) > 1e-9 {
		t.Fatalf("small best rank = (speed:%.6f dup:%.6f), want %.6f", smallBest.SpeedRank, smallBest.DupRank, wantSmallBest)
	}
	if math.Abs(largeBest.SpeedRank-wantLargeBest) > 1e-9 || math.Abs(largeBest.DupRank-wantLargeBest) > 1e-9 {
		t.Fatalf("large best rank = (speed:%.6f dup:%.6f), want %.6f", largeBest.SpeedRank, largeBest.DupRank, wantLargeBest)
	}
	if !(smallBest.SpeedRank < largeBest.SpeedRank && smallWorst.SpeedRank > largeWorst.SpeedRank) {
		t.Fatalf("small cohort should shrink closer to 0.5 than large: small=[%.3f,%.3f] large=[%.3f,%.3f]",
			smallWorst.SpeedRank, smallBest.SpeedRank, largeWorst.SpeedRank, largeBest.SpeedRank)
	}
	if !(smallBest.DupRank < largeBest.DupRank && smallWorst.DupRank > largeWorst.DupRank) {
		t.Fatalf("small dup cohort should shrink closer to 0.5 than large: small=[%.3f,%.3f] large=[%.3f,%.3f]",
			smallWorst.DupRank, smallBest.DupRank, largeWorst.DupRank, largeBest.DupRank)
	}
}

func TestV6QueueQualityCrowdingDampenerAndKnownThreshold(t *testing.T) {
	marshal := func(parts []HuntPart) string {
		b, err := json.Marshal(HuntDetail{Parts: parts})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	crowdedRaw := marshal([]HuntPart{
		{Key: "fresh", Score: 90, Weight: 0.25, Known: true},
		{Key: "competition", Score: 5, Weight: 0.35, Known: true},
		{Key: "payout", Score: 80, Weight: 0.35, Known: true},
		{Key: "response", Score: 80, Weight: 0.30, Known: true},
	})
	openRaw := marshal([]HuntPart{
		{Key: "fresh", Score: 90, Weight: 0.25, Known: true},
		{Key: "competition", Score: 75, Weight: 0.35, Known: true},
		{Key: "payout", Score: 80, Weight: 0.35, Known: true},
		{Key: "response", Score: 80, Weight: 0.30, Known: true},
	})

	crowdedQ, crowdedKnown := queueQuality(crowdedRaw, sql.NullFloat64{}, sql.NullFloat64{}, sql.NullFloat64{})
	openQ, openKnown := queueQuality(openRaw, sql.NullFloat64{}, sql.NullFloat64{}, sql.NullFloat64{})
	if !crowdedKnown || !openKnown {
		t.Fatalf("full weight known flags = crowded:%v open:%v, want true/true", crowdedKnown, openKnown)
	}
	wantCrowded := ((0.35*5 + 0.35*80 + 0.30*80) / 1.0) * (0.60 + 0.40*(5.0/35.0))
	wantOpen := (0.35*75 + 0.35*80 + 0.30*80) / 1.0
	if math.Abs(crowdedQ-wantCrowded) > 1e-9 {
		t.Fatalf("crowdedQ = %.6f, want %.6f", crowdedQ, wantCrowded)
	}
	if math.Abs(openQ-wantOpen) > 1e-9 {
		t.Fatalf("openQ = %.6f, want %.6f", openQ, wantOpen)
	}
	if !(crowdedQ < openQ*0.5) {
		t.Fatalf("expected crowding dampener to sharply reduce crowded quality: crowded=%.2f open=%.2f", crowdedQ, openQ)
	}

	// known < 0.5*weight: competition (0.35 known) only -> ProgramKnown=false and unknown shrunk toward 40.
	sparseRaw := marshal([]HuntPart{
		{Key: "competition", Score: 80, Weight: 0.35, Known: true},
		{Key: "payout", Score: 35, Weight: 0.35, Known: false},
		{Key: "response", Score: 35, Weight: 0.30, Known: false},
	})
	sparseQ, sparseKnown := queueQuality(sparseRaw, sql.NullFloat64{}, sql.NullFloat64{}, sql.NullFloat64{})
	if sparseKnown {
		t.Fatalf("expected ProgramKnown=false when known < 0.5*weight, got true")
	}
	baseSparse := (0.35*80 + 0.35*35 + 0.30*35) / 1.0
	alpha := 0.35 / (0.5 * 1.0)
	wantSparse := alpha*baseSparse + (1-alpha)*40.0
	if math.Abs(sparseQ-wantSparse) > 1e-9 {
		t.Fatalf("sparseQ = %.6f, want %.6f", sparseQ, wantSparse)
	}
	if sparseQ > baseSparse || sparseQ < 40.0 {
		t.Fatalf("sparseQ = %.6f must shrink strictly within [40, %.2f] without double-counting", sparseQ, baseSparse)
	}
}

func TestV6BootModelMismatchDetected(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	if err := q.s.SaveHuntScoresAt(q.ctx, []HuntScore{
		{ProgramID: q.ids["acme"], Detail: HuntDetail{Score: 70, Model: "huntscore-v5", Preset: "balanced", At: at}},
	}, nil, at, "huntscore-v5", "balanced"); err != nil {
		t.Fatal(err)
	}
	day, model, err := q.s.LatestScoreRun(q.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if day != "2026-11-20" || model != "huntscore-v5" {
		t.Fatalf("LatestScoreRun = (%q, %q), want (2026-11-20, huntscore-v5)", day, model)
	}
	if model == "huntscore-v8" {
		t.Fatalf("expected stale v5 model %q to mismatch huntscore-v8", model)
	}
	if fmt.Sprintf("%s", evaluationScoreModel) != "huntscore-v8" {
		t.Fatalf("evaluationScoreModel = %q, want huntscore-v8", evaluationScoreModel)
	}
}
