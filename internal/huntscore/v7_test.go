package huntscore

import (
	"math"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestV7ModelVersion(t *testing.T) {
	if ModelVersion != "huntscore-v7" {
		t.Fatalf("ModelVersion = %q, want huntscore-v7", ModelVersion)
	}
	d := store.ScoreData{Programs: []store.ScoreProgram{prog(1, "hackerone")}}
	if got := score(t, d)[1].Model; got != "huntscore-v7" {
		t.Fatalf("detail.Model = %q, want huntscore-v7", got)
	}
}

func TestV7FreshStaticOrContentDiscountAndNoNewRootBoost(t *testing.T) {
	pApp := prog(1, "hackerone")
	pStatic := prog(2, "hackerone")
	pStaticNewRoot := prog(3, "hackerone")
	pBulkBlog := prog(4, "hackerone")

	at := days(1)
	d := store.ScoreData{
		Programs: []store.ScoreProgram{pApp, pStatic, pStaticNewRoot, pBulkBlog},
		Recent: []store.ScoreEntry{
			{ProgramID: 1, Identifier: "https://app.example.com/dashboard", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "example.com"},
			{ProgramID: 2, Identifier: "https://example.com/blog/intro", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "example.com", StaticOrContent: true},
			{ProgramID: 3, Identifier: "https://news.acme.example/blog/post", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "acme.example", NewRoot: true, StaticOrContent: true},
			{ProgramID: 4, Identifier: "https://example.net/blog/1", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "example.net", StaticOrContent: true},
			{ProgramID: 4, Identifier: "https://example.net/blog/2", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "example.net", StaticOrContent: true},
			{ProgramID: 4, Identifier: "https://example.net/blog/3", AssetType: scope.AssetURL, Bounty: true, AddedAt: at, Apex: "example.net", StaticOrContent: true},
		},
	}

	s := score(t, d)
	basePts := decay(days(0).Sub(at), 14) * assetWeight(scope.AssetURL)
	wantApp := round1(saturate(basePts, 8))
	wantStatic := round1(saturate(basePts*0.50, 8))

	fApp := part(s[1], Fresh)
	fStatic := part(s[2], Fresh)
	fStaticNewRoot := part(s[3], Fresh)

	if math.Abs(fApp.Score-wantApp) > 0.11 {
		t.Errorf("app fresh = %v, want ~%v", fApp.Score, wantApp)
	}
	if math.Abs(fStatic.Score-wantStatic) > 0.11 {
		t.Errorf("static fresh = %v, want ~%v (0.50x weight)", fStatic.Score, wantStatic)
	}
	if fStatic.Score >= fApp.Score {
		t.Errorf("static fresh (%v) should be below app fresh (%v)", fStatic.Score, fApp.Score)
	}
	if fStaticNewRoot.Score != fStatic.Score {
		t.Errorf("static NewRoot fresh (%v) should match static fresh without NewRoot boost (%v)", fStaticNewRoot.Score, fStatic.Score)
	}
	if strings.Contains(strings.Join(fStaticNewRoot.Reasons, " "), "new root domain") {
		t.Errorf("static entry should not report new root domain: %q", fStaticNewRoot.Reasons)
	}

	bulkPts := basePts * 0.50 * (1 + 1/math.Sqrt(2) + 1/math.Sqrt(3))
	wantBulk := round1(saturate(bulkPts, 8))
	if got := part(s[4], Fresh).Score; math.Abs(got-wantBulk) > 0.11 {
		t.Errorf("bulk blog fresh = %v, want ~%v", got, wantBulk)
	}
}

func TestV7TargetsStaticOrContentAndStagingDiscounts(t *testing.T) {
	paid := prog(1, "hackerone")
	paid.Reports90d = ptr(10)
	paid.Resolved90d = ptr(5)
	paid.TopBounty = ptr(10000.0)
	paid.Paid90d = ptr(20000.0)
	paid.AvgBounty = ptr(1000.0)

	vdp := prog(2, "hackerone")
	vdp.OffersBounty = false

	at := days(1)
	d := store.ScoreData{
		Programs: []store.ScoreProgram{paid, vdp},
		Recent: []store.ScoreEntry{
			// Paid program: plain URL vs RichBusinessSurface URL vs StaticOrContent (+RichBusinessSurface).
			{ProgramID: 1, AssetType: scope.AssetURL, Bounty: true, AddedAt: at,
				Targets: []store.ScoreTarget{{Kind: scope.KindURL, Value: "https://app.example.com", Apex: "example.com"}}},
			{ProgramID: 1, AssetType: scope.AssetURL, Bounty: true, AddedAt: at, RichBusinessSurface: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindURL, Value: "https://portal.example.com", Apex: "example.com"}}},
			{ProgramID: 1, AssetType: scope.AssetURL, Bounty: true, AddedAt: at, StaticOrContent: true, RichBusinessSurface: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindURL, Value: "https://example.com/blog/post", Apex: "example.com"}}},

			// Paid program: paid staging (unaffected) vs unpaid staging (0.75x) vs unpaid non-staging baseline.
			{ProgramID: 1, AssetType: scope.AssetDomain, Bounty: true, AddedAt: at,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "api.example.net", Apex: "example.net"}}},
			{ProgramID: 1, AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, StagingOrTestnet: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "staging-paid.example.net", Apex: "example.net"}}},
			{ProgramID: 1, AssetType: scope.AssetDomain, Bounty: false, AddedAt: at,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "unpaid-prod.example.net", Apex: "example.net"}}},
			{ProgramID: 1, AssetType: scope.AssetDomain, Bounty: false, AddedAt: at, StagingOrTestnet: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "staging-unpaid.example.net", Apex: "example.net"}}},

			// Paid program: StaticOrContent + StagingOrTestnet takes StaticOrContent branch (not both).
			{ProgramID: 1, AssetType: scope.AssetURL, Bounty: false, AddedAt: at, StaticOrContent: true, StagingOrTestnet: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindURL, Value: "https://staging.example.com/blog", Apex: "example.com"}}},

			// VDP program: non-staging vs staging (0.75x because !p.OffersBounty).
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: at,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "prod.acme.example", Apex: "acme.example"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: at, StagingOrTestnet: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "testnet.acme.example", Apex: "acme.example"}}},
		},
	}

	scores := Compute(d, now, Presets[0])
	byProg := map[int64]store.HuntDetail{}
	for _, sc := range scores {
		byProg[sc.ProgramID] = sc.Detail
	}
	got := map[string]store.TargetScore{}
	for _, ts := range ComputeTargets(d, scores, now) {
		if ts.Score < 0 || ts.Score > 100 {
			t.Errorf("%s score %v out of [0,100] bounds", ts.Value, ts.Score)
		}
		got[ts.Value] = ts
	}

	// Exact math helper mirroring targetScore for asset-factor verification.
	expectedURL := func(assetFactor float64) float64 {
		pv, _ := programValue(byProg[1], true)
		asset := targetWeight(scope.KindURL) * severityWeight("") / 1.2 * assetFactor
		raw := decay(days(0).Sub(at), 28) * (0.35*math.Min(1, asset) + 0.25*1.0 + 0.40*pv)
		if comp := findPart(byProg[1], Competition); comp.Known && comp.Score < 35 {
			raw *= 0.62 + 0.38*(comp.Score/35.0)
		}
		return math.Max(0, math.Min(100, round1(100*raw)))
	}

	// RichBusinessSurface must be suppressed on StaticOrContent and 0.55x applied to base asset.
	if got["https://portal.example.com"].Score <= got["https://app.example.com"].Score {
		t.Errorf("rich business URL (%v) should outscore plain URL (%v)", got["https://portal.example.com"].Score, got["https://app.example.com"].Score)
	}
	wantStatic := expectedURL(0.55)
	if math.Abs(got["https://example.com/blog/post"].Score-wantStatic) > 0.11 {
		t.Errorf("static+rich URL = %v, want ~%v (RichBusinessSurface suppressed, 0.55x applied)", got["https://example.com/blog/post"].Score, wantStatic)
	}
	if !strings.Contains(strings.Join(got["https://example.com/blog/post"].Reasons, "|"), "Static content or marketing URL") {
		t.Errorf("static URL missing reason: %q", got["https://example.com/blog/post"].Reasons)
	}

	// Paid staging target is unaffected.
	if got["staging-paid.example.net"].Score != got["api.example.net"].Score {
		t.Errorf("paid staging target (%v) should equal paid non-staging target (%v)", got["staging-paid.example.net"].Score, got["api.example.net"].Score)
	}
	if strings.Contains(strings.Join(got["staging-paid.example.net"].Reasons, "|"), "Staging or testnet target") {
		t.Errorf("paid staging target should not carry staging discount reason: %q", got["staging-paid.example.net"].Reasons)
	}

	// Unpaid staging target on a bounty program gets 0.75x and reason.
	wantUnpaidStaging := func() float64 {
		pv, _ := programValue(byProg[1], true)
		asset := targetWeight(scope.KindDomain) * severityWeight("") / 1.2 * 0.4 * 0.75
		raw := decay(days(0).Sub(at), 28) * (0.35*math.Min(1, asset) + 0.25*1.0 + 0.40*pv)
		if comp := findPart(byProg[1], Competition); comp.Known && comp.Score < 35 {
			raw *= 0.62 + 0.38*(comp.Score/35.0)
		}
		return math.Max(0, math.Min(100, round1(100*raw)))
	}()
	if math.Abs(got["staging-unpaid.example.net"].Score-wantUnpaidStaging) > 0.11 {
		t.Errorf("unpaid staging = %v, want ~%v (0.75x)", got["staging-unpaid.example.net"].Score, wantUnpaidStaging)
	}
	if got["staging-unpaid.example.net"].Score >= got["unpaid-prod.example.net"].Score {
		t.Errorf("unpaid staging (%v) should score below unpaid prod (%v)", got["staging-unpaid.example.net"].Score, got["unpaid-prod.example.net"].Score)
	}
	if !strings.Contains(strings.Join(got["staging-unpaid.example.net"].Reasons, "|"), "Staging or testnet target") {
		t.Errorf("unpaid staging missing reason: %q", got["staging-unpaid.example.net"].Reasons)
	}

	// StaticOrContent takes precedence over StagingOrTestnet (else-if, no double discount).
	bothReasons := strings.Join(got["https://staging.example.com/blog"].Reasons, "|")
	if !strings.Contains(bothReasons, "Static content or marketing URL") || strings.Contains(bothReasons, "Staging or testnet target") {
		t.Errorf("static+staging reasons = %q, want only Static content or marketing URL", bothReasons)
	}
	wantBoth := expectedURL(0.4 * 0.55)
	if math.Abs(got["https://staging.example.com/blog"].Score-wantBoth) > 0.11 {
		t.Errorf("static+staging URL = %v, want ~%v (0.55x only)", got["https://staging.example.com/blog"].Score, wantBoth)
	}

	// VDP staging target gets 0.75x and reason (and VDP factor stays intact).
	if got["testnet.acme.example"].Score >= got["prod.acme.example"].Score {
		t.Errorf("VDP staging (%v) should score below VDP prod (%v)", got["testnet.acme.example"].Score, got["prod.acme.example"].Score)
	}
	if !strings.Contains(strings.Join(got["testnet.acme.example"].Reasons, "|"), "Staging or testnet target") {
		t.Errorf("VDP staging missing reason: %q", got["testnet.acme.example"].Reasons)
	}
}
