package huntqueue

import (
	"math"
	"testing"
)

func TestV6ModelVersion(t *testing.T) {
	if ModelVersion != "huntqueue-v6" {
		t.Fatalf("ModelVersion = %q, want huntqueue-v6", ModelVersion)
	}
}

func TestV6IsReadyExclusions(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Inputs)
		want bool
	}{
		{"sandbox_unknown_access", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = false
			in.Kind = "url"
			in.SandboxOrAPIDocs = true
		}, false},
		{"cidr_unknown_access", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = false
			in.Kind = "cidr"
		}, false},
		{"ip_needs_review", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = true
			in.NeedsAccessReview = true
			in.Kind = "ip"
		}, false},
		{"fortress", func(in *Inputs) {
			in.Fortress = true
		}, false},
		{"low_acceptance_yield", func(in *Inputs) {
			in.LowAcceptanceYield = true
		}, false},
		{"internal_network", func(in *Inputs) {
			in.InternalNetwork = true
		}, false},
		{"third_party_surface", func(in *Inputs) {
			in.ThirdPartySurface = true
		}, false},
		{"self_signup_unknown_access", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = false
			in.NeedsAccessReview = true
			in.Kind = "domain"
			in.SelfSignup = true
		}, true},
		{"held_cred_unknown_access", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = false
			in.NeedsAccessReview = true
			in.Kind = "domain"
			in.HeldCredAccounts = 1
		}, true},
		{"sandbox_known_access", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = true
			in.Kind = "api"
			in.SandboxOrAPIDocs = true
		}, true},
	}

	for _, tc := range cases {
		in := base()
		tc.mod(&in)
		if got := IsReady(in); got != tc.want {
			t.Errorf("%s: IsReady() = %v, want %v", tc.name, got, tc.want)
		}
		assertScoreMatchesExplain(t, tc.name, in)
	}
}

func TestV6MicroTypicalMoneySkewAndReason(t *testing.T) {
	micro := base()
	micro.PayoutUSD = 12000
	micro.TypicalPayoutUSD = 53
	resMicro := assertScoreMatchesExplain(t, "micro_skew", micro)
	mMicro, _ := factorByName(resMicro.Factors, "money")
	wantMicro := (0.15*money(12000) + 0.85*money(53)) * 0.75
	if math.Abs(mMicro.Value-wantMicro) > 1e-12 {
		t.Fatalf("micro skew money = %.6f, want %.6f", mMicro.Value, wantMicro)
	}
	if !hasReasonKey(resMicro.Reasons, "pays up to $%s", moneyText(12000)) {
		t.Fatalf("missing headline payout reason in %+v", resMicro.Reasons)
	}
	if !hasReasonKey(resMicro.Reasons, "typical payout $%s despite $%s ceiling", "53", "12k") {
		t.Fatalf("missing micro skew reason in %+v", resMicro.Reasons)
	}

	fair := base()
	fair.PayoutUSD = 12000
	fair.TypicalPayoutUSD = 3000
	resFair := assertScoreMatchesExplain(t, "fair_payout", fair)
	mFair, _ := factorByName(resFair.Factors, "money")
	if mMicro.Value >= mFair.Value {
		t.Fatalf("micro skew money %.4f did not rank below fair %.4f", mMicro.Value, mFair.Value)
	}
	if resMicro.Score >= resFair.Score {
		t.Fatalf("micro skew score %.1f did not rank below fair %.1f", resMicro.Score, resFair.Score)
	}
	if hasReasonKey(resFair.Reasons, "typical payout $%s despite $%s ceiling", "3k", "12k") {
		t.Fatalf("skew reason emitted on fair payout: %+v", resFair.Reasons)
	}

	// Moderate skew (>=15x but typical > $150) uses the 0.35/0.65 blend and still emits transparency reason.
	modSkew := base()
	modSkew.PayoutUSD = 12000
	modSkew.TypicalPayoutUSD = 200
	resMod := assertScoreMatchesExplain(t, "moderate_skew", modSkew)
	mMod, _ := factorByName(resMod.Factors, "money")
	wantMod := 0.35*money(12000) + 0.65*money(200)
	if math.Abs(mMod.Value-wantMod) > 1e-12 {
		t.Fatalf("moderate skew money = %.6f, want %.6f", mMod.Value, wantMod)
	}
	if !hasReasonKey(resMod.Reasons, "typical payout $%s despite $%s ceiling", "200", "12k") {
		t.Fatalf("missing moderate skew reason in %+v", resMod.Reasons)
	}
}

func TestV6InternalAndThirdPartyPenaltiesAndNewRootSuppression(t *testing.T) {
	aged := base()
	aged.Kind = "domain"
	aged.AddedAt = aged.Now.AddDate(0, 0, -21) // base freshness = 0.5
	aged.NewRoot = true
	aged.RichBusinessSurface = true

	// Clean NewRoot gets 1.20x freshness and RichBusinessSurface 1.15x surface boost.
	resClean := assertScoreMatchesExplain(t, "clean_new_root", aged)
	if math.Abs(freshness(aged)-0.60) > 1e-12 {
		t.Fatalf("clean new root freshness = %.6f, want 0.60", freshness(aged))
	}
	if !hasReasonKey(resClean.Reasons, "new root domain: edge or acquired surface") {
		t.Fatalf("clean new root missing reason in %+v", resClean.Reasons)
	}

	// CoveredByWildcard suppresses NewRoot boost and reason.
	cov := aged
	cov.CoveredByWildcard = true
	resCov := assertScoreMatchesExplain(t, "covered_new_root", cov)
	if math.Abs(freshness(cov)-0.50) > 1e-12 {
		t.Fatalf("covered new root freshness = %.6f, want 0.50", freshness(cov))
	}
	if hasReasonKey(resCov.Reasons, "new root domain: edge or acquired surface") {
		t.Fatalf("covered new root emitted new root reason: %+v", resCov.Reasons)
	}

	// InternalNetwork: readiness *= 0.30 (known=true), surface skips rich boost and *= 0.55, NewRoot suppressed.
	internal := aged
	internal.AccessKnown = false
	internal.InternalNetwork = true
	resInt := assertScoreMatchesExplain(t, "internal_network", internal)
	rfInt, _ := factorByName(resInt.Factors, "readiness")
	sfInt, _ := factorByName(resInt.Factors, "surface")
	if !rfInt.Known || math.Abs(rfInt.Value-0.85*0.30) > 1e-12 {
		t.Fatalf("internal readiness = %+v, want known=true value=%.6f", rfInt, 0.85*0.30)
	}
	if math.Abs(sfInt.Value-0.65*0.55) > 1e-12 {
		t.Fatalf("internal surface = %.6f, want %.6f", sfInt.Value, 0.65*0.55)
	}
	if math.Abs(freshness(internal)-0.50) > 1e-12 {
		t.Fatalf("internal new root freshness = %.6f, want 0.50", freshness(internal))
	}
	if !hasReasonKey(resInt.Reasons, "internal or private-network address: VPN or lab access required") {
		t.Fatalf("missing internal network reason in %+v", resInt.Reasons)
	}
	if hasReasonKey(resInt.Reasons, "new root domain: edge or acquired surface") {
		t.Fatalf("internal network emitted new root reason: %+v", resInt.Reasons)
	}

	// ThirdPartySurface: surface skips rich boost and *= 0.45, NewRoot suppressed.
	tp := aged
	tp.ThirdPartySurface = true
	resTP := assertScoreMatchesExplain(t, "third_party_surface", tp)
	sfTP, _ := factorByName(resTP.Factors, "surface")
	if math.Abs(sfTP.Value-0.65*0.45) > 1e-12 {
		t.Fatalf("third-party surface = %.6f, want %.6f", sfTP.Value, 0.65*0.45)
	}
	if math.Abs(freshness(tp)-0.50) > 1e-12 {
		t.Fatalf("third-party new root freshness = %.6f, want 0.50", freshness(tp))
	}
	if !hasReasonKey(resTP.Reasons, "third-party store or repository listing: narrow host scope") {
		t.Fatalf("missing third-party reason in %+v", resTP.Reasons)
	}
	if hasReasonKey(resTP.Reasons, "new root domain: edge or acquired surface") {
		t.Fatalf("third-party emitted new root reason: %+v", resTP.Reasons)
	}

	// Combined internal + third-party stacks both surface penalties.
	both := aged
	both.InternalNetwork = true
	both.ThirdPartySurface = true
	resBoth := assertScoreMatchesExplain(t, "internal_and_third_party", both)
	sfBoth, _ := factorByName(resBoth.Factors, "surface")
	if math.Abs(sfBoth.Value-0.65*0.45*0.55) > 1e-12 {
		t.Fatalf("combined surface = %.6f, want %.6f", sfBoth.Value, 0.65*0.45*0.55)
	}

	// HandedOff does not alter Score.
	handed := aged
	handed.HandedOff = true
	handed.ScanState = "done"
	resHanded := assertScoreMatchesExplain(t, "handed_off", handed)
	if resHanded.Score != resClean.Score {
		t.Fatalf("HandedOff altered score: %.1f vs %.1f", resHanded.Score, resClean.Score)
	}
}

func TestV6MatchesHunterAuthAPIProfileTightened(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Inputs)
		want bool
	}{
		{"bare_sandbox_domain_rejected", func(in *Inputs) {
			in.Kind = "domain"
			in.SandboxOrAPIDocs = true
		}, false},
		{"sandbox_with_held_cred_accepted", func(in *Inputs) {
			in.Kind = "domain"
			in.SandboxOrAPIDocs = true
			in.HeldCredAccounts = 1
		}, true},
		{"sandbox_on_api_kind_accepted", func(in *Inputs) {
			in.Kind = "api"
			in.SandboxOrAPIDocs = true
		}, true},
		{"cidr_kind_rejected", func(in *Inputs) {
			in.Kind = "cidr"
			in.HeldCredAccounts = 2
		}, false},
		{"ip_kind_rejected", func(in *Inputs) {
			in.Kind = "ip"
			in.SelfSignup = true
		}, false},
		{"empty_kind_rejected", func(in *Inputs) {
			in.Kind = ""
			in.SelfSignup = true
		}, false},
		{"self_signup_paid_plan_rejected", func(in *Inputs) {
			in.Kind = "domain"
			in.SelfSignup = true
			in.PaidPlanRequired = true
		}, false},
		{"auth_banned_rejected", func(in *Inputs) {
			in.Kind = "source"
			in.AuthTestingBanned = true
			in.HeldCredAccounts = 2
		}, false},
		{"internal_network_rejected", func(in *Inputs) {
			in.Kind = "domain"
			in.InternalNetwork = true
			in.HeldCredAccounts = 2
		}, false},
		{"third_party_rejected", func(in *Inputs) {
			in.Kind = "android"
			in.ThirdPartySurface = true
			in.RichBusinessSurface = true
		}, false},
		{"rich_business_ios_accepted", func(in *Inputs) {
			in.Kind = "ios"
			in.RichBusinessSurface = true
		}, true},
		{"held2_wildcard_accepted", func(in *Inputs) {
			in.Kind = "wildcard"
			in.HeldCredAccounts = 2
		}, true},
		{"self_signup_url_accepted", func(in *Inputs) {
			in.Kind = "url"
			in.SelfSignup = true
		}, true},
	}

	for _, tc := range cases {
		in := base()
		in.HunterPrefersAuthAPI = true
		tc.mod(&in)
		if got := matchesHunterAuthAPIProfile(in); got != tc.want {
			t.Errorf("%s: matchesHunterAuthAPIProfile() = %v, want %v", tc.name, got, tc.want)
		}
		assertScoreMatchesExplain(t, tc.name, in)
	}
}
