package huntqueue

import (
	"math"
	"testing"
)

func assertScoreMatchesExplain(t *testing.T, name string, in Inputs) Result {
	t.Helper()
	res := Score(in)
	ex, factors := Explain(in)
	if res.Gate != GateNone {
		if ex != 0 || factors != nil {
			t.Fatalf("%s: gated Explain = (%.1f, %+v), want (0, nil)", name, ex, factors)
		}
		return res
	}
	if res.Score != ex {
		t.Fatalf("%s: Score %.1f != Explain %.1f", name, res.Score, ex)
	}
	if len(res.Factors) != len(factors) {
		t.Fatalf("%s: Score factors=%d != Explain factors=%d", name, len(res.Factors), len(factors))
	}
	prod := 100.0
	for i := range factors {
		if res.Factors[i] != factors[i] {
			t.Fatalf("%s: factor[%d] Score=%+v Explain=%+v", name, i, res.Factors[i], factors[i])
		}
		prod *= factors[i].Effect
	}
	if math.Abs(prod-res.Score) > 0.051 {
		t.Fatalf("%s: Explain product %.4f != Score %.1f", name, prod, res.Score)
	}
	return res
}

func TestV5WeightsAndModelVersion(t *testing.T) {
	if ModelVersion != "huntqueue-v8" {
		t.Fatalf("ModelVersion = %q, want huntqueue-v8", ModelVersion)
	}
	if wReadiness != 0.22 || wDup != 0.20 || wQuality != 0.18 || wMoney != 0.14 || wFresh != 0.11 || wSurface != 0.09 || wSpeed != 0.06 {
		t.Fatalf("unexpected v5 weights: readiness=%.2f dup=%.2f quality=%.2f money=%.2f fresh=%.2f surface=%.2f speed=%.2f",
			wReadiness, wDup, wQuality, wMoney, wFresh, wSurface, wSpeed)
	}
	sum := wReadiness + wDup + wQuality + wMoney + wFresh + wSurface + wSpeed
	if math.Abs(sum-1.0) > 1e-12 {
		t.Fatalf("weights sum = %.15f, want 1.0", sum)
	}
	if GateAuthBanned != "auth_testing_banned" {
		t.Fatalf("GateAuthBanned = %q, want auth_testing_banned", GateAuthBanned)
	}
}

func TestV5AuthBannedGateAndSourceException(t *testing.T) {
	for _, kind := range []string{"wildcard", "domain", "url", "cidr", "ip", "android", "ios", ""} {
		in := base()
		in.Kind = kind
		in.AuthTestingBanned = true
		res := assertScoreMatchesExplain(t, "auth_banned_"+kind, in)
		if res.Gate != GateAuthBanned || res.Score != 0 {
			t.Fatalf("kind %q: gate=%q score=%.1f, want %q / 0", kind, res.Gate, res.Score, GateAuthBanned)
		}
		if !hasReasonKey(res.Reasons, "gate auth_testing_banned") {
			t.Fatalf("kind %q: missing gate reason in %+v", kind, res.Reasons)
		}
	}

	for _, kind := range []string{"source", "smart_contract", "Source", " smart_contract "} {
		in := base()
		in.Kind = kind
		in.AuthTestingBanned = true
		res := assertScoreMatchesExplain(t, "auth_banned_exempt_"+kind, in)
		if res.Gate != GateNone || res.Score <= 0 {
			t.Fatalf("kind %q should be exempt from auth_testing_banned: gate=%q score=%.1f", kind, res.Gate, res.Score)
		}
	}
}

func TestV5IsReady(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Inputs)
		want bool
	}{
		{"legacy_open", func(in *Inputs) {}, true},
		{"legacy_unknown_access", func(in *Inputs) { in.AccessKnown = false }, false},
		{"legacy_needs_review", func(in *Inputs) { in.NeedsAccessReview = true }, false},
		{"gated_no_scope", func(in *Inputs) { in.InScope = 0 }, false},
		{"gated_auth_banned", func(in *Inputs) { in.Kind = "domain"; in.AuthTestingBanned = true }, false},
		{"no_automation", func(in *Inputs) { in.NoAutomation = true }, false},
		{"ai_agents_banned", func(in *Inputs) { in.AIAgentsBanned = true }, false},
		{"temp_bounty_pause", func(in *Inputs) { in.TemporaryBountyPause = true }, false},
		{"needs_creds", func(in *Inputs) { in.NeedsCreds = true }, false},
		{"phone_no_accounts", func(in *Inputs) { in.PhoneOrOTPRequired = true }, false},
		{"phone_with_account_policy_known", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.PhoneOrOTPRequired = true
			in.HeldCredAccounts = 1
		}, true},
		{"coupon_no_accounts", func(in *Inputs) { in.ManualCouponOrRequest = true }, false},
		{"coupon_with_account_legacy_open", func(in *Inputs) {
			in.ManualCouponOrRequest = true
			in.HeldCredAccounts = 1
		}, true},
		{"paid_no_accounts", func(in *Inputs) { in.PaidPlanRequired = true }, false},
		{"paid_with_account_policy_known", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.PaidPlanRequired = true
			in.HeldCredAccounts = 2
		}, true},
		{"regional_shard", func(in *Inputs) { in.RegionalShard = true }, false},
		{"unmet_req_application", func(in *Inputs) { in.ReqApplication = true }, false},
		{"met_id_verified", func(in *Inputs) {
			in.ReqIDVerified = true
			in.IDVerifiedMet = true
		}, true},
		{"policy_known_empty_domain", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.Kind = "domain"
		}, false},
		{"policy_known_held_account", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.AccessKnown = false
			in.NeedsAccessReview = true
			in.Kind = "domain"
			in.HeldCredAccounts = 1
		}, true},
		{"policy_known_self_signup", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.Kind = "domain"
			in.SelfSignup = true
		}, true},
		{"policy_known_sandbox", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.Kind = "url"
			in.SandboxOrAPIDocs = true
		}, true},
		{"policy_known_cidr", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.Kind = "cidr"
		}, true},
		{"policy_known_ip", func(in *Inputs) {
			in.AccountPolicyKnown = true
			in.Kind = "ip"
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

func TestV5MoneySkewAndPauseDampener(t *testing.T) {
	// Payout >= 15 * typical uses 0.35/0.65 skew blend.
	skew := base()
	skew.PayoutUSD = 100000
	skew.TypicalPayoutUSD = 250
	resSkew := assertScoreMatchesExplain(t, "money_skew", skew)
	mSkew, _ := factorByName(resSkew.Factors, "money")
	wantSkew := 0.35*money(100000) + 0.65*money(250)
	if math.Abs(mSkew.Value-wantSkew) > 1e-12 {
		t.Fatalf("skew blend = %.6f, want %.6f", mSkew.Value, wantSkew)
	}

	// Exact 15x boundary triggers skew blend.
	boundary := base()
	boundary.PayoutUSD = 15000
	boundary.TypicalPayoutUSD = 1000
	mBoundary, _ := factorByName(assertScoreMatchesExplain(t, "money_15x", boundary).Factors, "money")
	wantBoundary := 0.35*money(15000) + 0.65*money(1000)
	if math.Abs(mBoundary.Value-wantBoundary) > 1e-12 {
		t.Fatalf("15x boundary blend = %.6f, want %.6f", mBoundary.Value, wantBoundary)
	}

	// Below 15x stays 0.50/0.50.
	normal := base()
	normal.PayoutUSD = 14999
	normal.TypicalPayoutUSD = 1000
	mNormal, _ := factorByName(assertScoreMatchesExplain(t, "money_below_15x", normal).Factors, "money")
	wantNormal := 0.50*money(14999) + 0.50*money(1000)
	if math.Abs(mNormal.Value-wantNormal) > 1e-12 {
		t.Fatalf("normal blend = %.6f, want %.6f", mNormal.Value, wantNormal)
	}

	// TemporaryBountyPause multiplies money by 0.25 when > 0.01.
	paused := base()
	paused.TemporaryBountyPause = true
	resPaused := assertScoreMatchesExplain(t, "money_paused", paused)
	mBase, _ := factorByName(assertScoreMatchesExplain(t, "money_base", base()).Factors, "money")
	mPaused, _ := factorByName(resPaused.Factors, "money")
	if math.Abs(mPaused.Value-mBase.Value*0.25) > 1e-12 {
		t.Fatalf("paused money = %.6f, want %.6f", mPaused.Value, mBase.Value*0.25)
	}
	if !hasReasonKey(resPaused.Reasons, "bounties temporarily paused or capped at token amounts") {
		t.Fatalf("missing pause reason in %+v", resPaused.Reasons)
	}

	// Unpaid stays at 0.01 floor even when paused.
	unpaidPaused := base()
	unpaidPaused.BountyEligible = false
	unpaidPaused.TemporaryBountyPause = true
	mUnpaid, _ := factorByName(assertScoreMatchesExplain(t, "unpaid_paused", unpaidPaused).Factors, "money")
	if mUnpaid.Value != 0.01 {
		t.Fatalf("unpaid paused money = %.4f, want 0.01", mUnpaid.Value)
	}
}

func TestV5ReadinessFrictionAndFloor(t *testing.T) {
	// AccountPolicyKnown tiers: 1.00, 0.92, 0.68.
	held2 := base()
	held2.AccountPolicyKnown = true
	held2.HeldCredAccounts = 2
	if got := readiness(held2); math.Abs(got-1.0) > 1e-12 {
		t.Fatalf("held2 readiness = %.4f, want 1.0", got)
	}

	selfSandbox := base()
	selfSandbox.AccountPolicyKnown = true
	selfSandbox.SelfSignup = true
	selfSandbox.SandboxOrAPIDocs = true
	if got := readiness(selfSandbox); math.Abs(got-1.0) > 1e-12 {
		t.Fatalf("self+sandbox readiness = %.4f, want 1.0", got)
	}

	selfOnly := base()
	selfOnly.AccountPolicyKnown = true
	selfOnly.SelfSignup = true
	if got := readiness(selfOnly); math.Abs(got-0.92) > 1e-12 {
		t.Fatalf("self only readiness = %.4f, want 0.92", got)
	}

	held1 := base()
	held1.AccountPolicyKnown = true
	held1.HeldCredAccounts = 1
	if got := readiness(held1); math.Abs(got-0.92) > 1e-12 {
		t.Fatalf("held1 readiness = %.4f, want 0.92", got)
	}

	policyKnownNoFriction := base()
	policyKnownNoFriction.AccountPolicyKnown = true
	if got := readiness(policyKnownNoFriction); math.Abs(got-0.68) > 1e-12 {
		t.Fatalf("policyKnownNoFriction readiness = %.4f, want 0.68", got)
	}

	// AccountPolicyKnown ignores legacy AccessKnown=false / NeedsAccessReview=true.
	policyOverridesLegacy := base()
	policyOverridesLegacy.AccountPolicyKnown = true
	policyOverridesLegacy.AccessKnown = false
	policyOverridesLegacy.NeedsAccessReview = true
	policyOverridesLegacy.HeldCredAccounts = 2
	if got := readiness(policyOverridesLegacy); math.Abs(got-1.0) > 1e-12 {
		t.Fatalf("policyOverridesLegacy readiness = %.4f, want 1.0", got)
	}

	// Individual friction multipliers.
	aiBan := base()
	aiBan.AIAgentsBanned = true
	if got := readiness(aiBan); math.Abs(got-0.25) > 1e-12 {
		t.Fatalf("aiBan readiness = %.4f, want 0.25", got)
	}

	pause := base()
	pause.TemporaryBountyPause = true
	if got := readiness(pause); math.Abs(got-0.25) > 1e-12 {
		t.Fatalf("pause readiness = %.4f, want 0.25", got)
	}

	phone := base()
	phone.PhoneOrOTPRequired = true
	if got := readiness(phone); math.Abs(got-0.38) > 1e-12 {
		t.Fatalf("phone readiness = %.4f, want 0.38", got)
	}
	phoneHeld := phone
	phoneHeld.HeldCredAccounts = 1
	if got := readiness(phoneHeld); math.Abs(got-1.0) > 1e-12 {
		t.Fatalf("phone with held account readiness = %.4f, want 1.0", got)
	}

	coupon := base()
	coupon.ManualCouponOrRequest = true
	if got := readiness(coupon); math.Abs(got-0.45) > 1e-12 {
		t.Fatalf("coupon readiness = %.4f, want 0.45", got)
	}
	// With NeedsCreds also set, do not double-count 0.70.
	couponAndCreds := base()
	couponAndCreds.ManualCouponOrRequest = true
	couponAndCreds.NeedsCreds = true
	if got := readiness(couponAndCreds); math.Abs(got-0.45) > 1e-12 {
		t.Fatalf("coupon+NeedsCreds readiness = %.4f, want 0.45 (no double-count)", got)
	}

	paid := base()
	paid.PaidPlanRequired = true
	if got := readiness(paid); math.Abs(got-0.35) > 1e-12 {
		t.Fatalf("paid readiness = %.4f, want 0.35", got)
	}

	// Hard v5 blockers drop the floor to 0.06.
	hardStacked := base()
	hardStacked.AIAgentsBanned = true
	hardStacked.TemporaryBountyPause = true
	hardStacked.PhoneOrOTPRequired = true
	if got := readiness(hardStacked); math.Abs(got-0.06) > 1e-12 {
		t.Fatalf("hardStacked readiness = %.4f, want floor 0.06", got)
	}

	// Readiness factor Known marks v5 policy signals as known even when AccessKnown=false.
	policyOnly := base()
	policyOnly.AccessKnown = false
	policyOnly.AccountPolicyKnown = true
	policyOnly.SelfSignup = true
	resPolicy := assertScoreMatchesExplain(t, "readiness_known_v5", policyOnly)
	rf, _ := factorByName(resPolicy.Factors, "readiness")
	if !rf.Known {
		t.Fatalf("readiness factor should be Known when AccountPolicyKnown=true")
	}

	// Constraint reasons sit near the top (after HandedOff/NoAutomation/NeedsCreds).
	blocked := base()
	blocked.HandedOff = true
	blocked.ScanState = "running"
	blocked.NoAutomation = true
	blocked.NeedsCreds = true
	blocked.AIAgentsBanned = true
	blocked.TemporaryBountyPause = true
	blocked.PhoneOrOTPRequired = true
	blocked.ManualCouponOrRequest = true
	blocked.PaidPlanRequired = true
	rs := assertScoreMatchesExplain(t, "blocked_reasons_order", blocked).Reasons
	wantPrefix := []string{
		"the scanner is on it now",
		"automation banned: hand testing only",
		"credentials have to be requested",
		"AI agents prohibited by program policy",
		"bounties temporarily paused or capped at token amounts",
		"phone number, SMS OTP or messenger login required",
		"coupon or manual credential request required",
		"paid subscription required to test",
	}
	if len(rs) < len(wantPrefix) {
		t.Fatalf("too few reasons: %+v", rs)
	}
	for i, want := range wantPrefix {
		if rs[i].Key != want {
			t.Errorf("reason[%d] = %q, want %q", i, rs[i].Key, want)
		}
	}
}

func TestV5SurfaceShardWildcardRichAndNewRoot(t *testing.T) {
	shard := base()
	shard.Kind = "domain"
	shard.RegionalShard = true
	shard.CoveredByWildcard = true
	shard.RichBusinessSurface = true
	resShard := assertScoreMatchesExplain(t, "regional_shard", shard)
	sfShard, _ := factorByName(resShard.Factors, "surface")
	if math.Abs(sfShard.Value-0.65*0.45) > 1e-12 {
		t.Fatalf("regional shard surface = %.6f, want %.6f", sfShard.Value, 0.65*0.45)
	}
	if !hasReasonKey(resShard.Reasons, "regional gateway shard") {
		t.Fatalf("missing regional shard reason in %+v", resShard.Reasons)
	}
	if hasReasonKey(resShard.Reasons, "covered by program wildcard") {
		t.Fatalf("covered-by-wildcard should not fire when regional shard takes precedence")
	}

	coveredDomain := base()
	coveredDomain.Kind = "domain"
	coveredDomain.CoveredByWildcard = true
	resCov := assertScoreMatchesExplain(t, "covered_domain", coveredDomain)
	sfCov, _ := factorByName(resCov.Factors, "surface")
	if math.Abs(sfCov.Value-0.65*0.65) > 1e-12 {
		t.Fatalf("covered domain surface = %.6f, want %.6f", sfCov.Value, 0.65*0.65)
	}
	if !hasReasonKey(resCov.Reasons, "covered by program wildcard") {
		t.Fatalf("missing covered-by-wildcard reason in %+v", resCov.Reasons)
	}

	coveredURL := base()
	coveredURL.Kind = "url"
	coveredURL.CoveredByWildcard = true
	sfURL, _ := factorByName(assertScoreMatchesExplain(t, "covered_url", coveredURL).Factors, "surface")
	if math.Abs(sfURL.Value-0.50*0.65) > 1e-12 {
		t.Fatalf("covered url surface = %.6f, want %.6f", sfURL.Value, 0.50*0.65)
	}

	coveredWildcard := base()
	coveredWildcard.Kind = "wildcard"
	coveredWildcard.CoveredByWildcard = true
	resCovW := assertScoreMatchesExplain(t, "covered_wildcard", coveredWildcard)
	sfCovW, _ := factorByName(resCovW.Factors, "surface")
	if math.Abs(sfCovW.Value-1.0) > 1e-12 {
		t.Fatalf("wildcard should not be penalized by CoveredByWildcard: %.6f", sfCovW.Value)
	}
	if hasReasonKey(resCovW.Reasons, "covered by program wildcard") {
		t.Fatalf("covered-by-wildcard reason should not fire on wildcard kind")
	}

	richDomain := base()
	richDomain.Kind = "domain"
	richDomain.RichBusinessSurface = true
	sfRichD, _ := factorByName(assertScoreMatchesExplain(t, "rich_domain", richDomain).Factors, "surface")
	if math.Abs(sfRichD.Value-0.65*1.15) > 1e-12 {
		t.Fatalf("rich domain surface = %.6f, want %.6f", sfRichD.Value, 0.65*1.15)
	}

	richCIDR := base()
	richCIDR.Kind = "cidr"
	richCIDR.RichBusinessSurface = true
	sfRichC, _ := factorByName(assertScoreMatchesExplain(t, "rich_cidr", richCIDR).Factors, "surface")
	if math.Abs(sfRichC.Value-0.92) > 1e-12 {
		t.Fatalf("rich cidr surface = %.6f, want cap 0.92", sfRichC.Value)
	}

	richWildcard := base()
	richWildcard.Kind = "wildcard"
	richWildcard.RichBusinessSurface = true
	sfRichW, _ := factorByName(assertScoreMatchesExplain(t, "rich_wildcard", richWildcard).Factors, "surface")
	if math.Abs(sfRichW.Value-1.0) > 1e-12 {
		t.Fatalf("rich wildcard surface = %.6f, want 1.0", sfRichW.Value)
	}

	// NewRoot lifts freshness by 1.20x capped at 1.0.
	aged := base()
	aged.AddedAt = aged.Now.AddDate(0, 0, -21) // base freshness = 0.5
	agedRoot := aged
	agedRoot.NewRoot = true
	resRoot := assertScoreMatchesExplain(t, "new_root_aged", agedRoot)
	if math.Abs(freshness(agedRoot)-0.60) > 1e-12 {
		t.Fatalf("new root aged freshness = %.6f, want 0.60", freshness(agedRoot))
	}
	if !hasReasonKey(resRoot.Reasons, "new root domain: edge or acquired surface") {
		t.Fatalf("missing new root reason in %+v", resRoot.Reasons)
	}

	brandNewRoot := base()
	brandNewRoot.AddedAt = brandNewRoot.Now
	brandNewRoot.NewRoot = true
	if math.Abs(freshness(brandNewRoot)-1.0) > 1e-12 {
		t.Fatalf("brand new root freshness = %.6f, want cap 1.0", freshness(brandNewRoot))
	}
}

func TestV5DuplicatesEffectiveScopeFortressAndLowYield(t *testing.T) {
	in := base()
	in.InScope = 200
	in.Disclosed365 = 20
	in.EffectiveInScope = 20
	wantRate := 100 * float64(20) / float64(20)
	wantDup := clamp01(1 / (1 + wantRate/2))
	if got := duplicates(in); math.Abs(got-wantDup) > 1e-12 {
		t.Fatalf("EffectiveInScope duplicates = %.6f, want %.6f", got, wantDup)
	}
	if duplicates(in) >= duplicates(base()) {
		t.Fatalf("smaller EffectiveInScope did not worsen duplicate score")
	}

	fort := base()
	fort.Fortress = true
	resFort := assertScoreMatchesExplain(t, "fortress", fort)
	dfBase, _ := factorByName(assertScoreMatchesExplain(t, "dup_base", base()).Factors, "duplicates")
	dfFort, _ := factorByName(resFort.Factors, "duplicates")
	if math.Abs(dfFort.Value-dfBase.Value*0.72) > 1e-12 {
		t.Fatalf("fortress dup = %.6f, want %.6f", dfFort.Value, dfBase.Value*0.72)
	}
	if !hasReasonKey(resFort.Reasons, "mature heavily hunted program") {
		t.Fatalf("missing fortress reason in %+v", resFort.Reasons)
	}

	lowYield := base()
	lowYield.LowAcceptanceYield = true
	resLow := assertScoreMatchesExplain(t, "low_yield", lowYield)
	dfLow, _ := factorByName(resLow.Factors, "duplicates")
	if math.Abs(dfLow.Value-dfBase.Value*0.75) > 1e-12 {
		t.Fatalf("low yield dup = %.6f, want %.6f", dfLow.Value, dfBase.Value*0.75)
	}
	if !hasReasonKey(resLow.Reasons, "low report acceptance rate: high duplicate risk") {
		t.Fatalf("missing low-yield reason in %+v", resLow.Reasons)
	}

	both := base()
	both.Fortress = true
	both.LowAcceptanceYield = true
	dfBoth, _ := factorByName(assertScoreMatchesExplain(t, "fortress_and_low_yield", both).Factors, "duplicates")
	if math.Abs(dfBoth.Value-dfBase.Value*0.72*0.75) > 1e-12 {
		t.Fatalf("combined dup = %.6f, want %.6f", dfBoth.Value, dfBase.Value*0.72*0.75)
	}
}

func TestV5HunterArchetypeFit(t *testing.T) {
	// Bonus case: +6%, capped at 0.95.
	fit := base()
	fit.Kind = "domain"
	fit.HunterPrefersAuthAPI = true
	fit.SelfSignup = true
	fit.SandboxOrAPIDocs = true
	resFit := assertScoreMatchesExplain(t, "archetype_fit", fit)
	if math.Abs(personal(fit)-0.75*1.06) > 1e-12 {
		t.Fatalf("fit personal = %.6f, want %.6f", personal(fit), 0.75*1.06)
	}
	if !hasReasonKey(resFit.Reasons, "matches your valid report profile: auth, access control & API") {
		t.Fatalf("missing archetype fit reason in %+v", resFit.Reasons)
	}

	// Penalty case: -10%, floored at 0.45.
	clash := base()
	clash.HunterPrefersAuthAPI = true
	clash.PhoneOrOTPRequired = true
	resClash := assertScoreMatchesExplain(t, "archetype_clash", clash)
	if math.Abs(personal(clash)-0.75*0.90) > 1e-12 {
		t.Fatalf("clash personal = %.6f, want %.6f", personal(clash), 0.75*0.90)
	}
	if hasReasonKey(resClash.Reasons, "matches your valid report profile: auth, access control & API") {
		t.Fatalf("archetype fit reason emitted on clash target")
	}

	// HighOnlyTiers without sandbox triggers penalty; with sandbox + no blockers triggers bonus.
	hiNoSandbox := base()
	hiNoSandbox.HunterPrefersAuthAPI = true
	hiNoSandbox.HighOnlyTiers = true
	if math.Abs(personal(hiNoSandbox)-0.75*0.90) > 1e-12 {
		t.Fatalf("HighOnlyTiers w/o sandbox personal = %.6f, want %.6f", personal(hiNoSandbox), 0.75*0.90)
	}

	hiWithSandbox := base()
	hiWithSandbox.HunterPrefersAuthAPI = true
	hiWithSandbox.HighOnlyTiers = true
	hiWithSandbox.SandboxOrAPIDocs = true
	if math.Abs(personal(hiWithSandbox)-0.75) > 1e-12 {
		t.Fatalf("HighOnlyTiers w/ sandbox personal = %.6f, want neutral 0.75", personal(hiWithSandbox))
	}

	// Bounds: high capped at 0.95, low floored at 0.45.
	hiCap := base()
	hiCap.Kind = "domain"
	hiCap.HunterPrefersAuthAPI = true
	hiCap.HeldCredAccounts = 2
	hiCap.ValidReports = 1000
	hiCap.SubmittedTotal = 1000
	if got := personal(hiCap); got > 0.95 || math.Abs(got-0.95) > 1e-12 {
		t.Fatalf("archetype upper bound = %.6f, want 0.95", got)
	}
	loFloor := base()
	loFloor.HunterPrefersAuthAPI = true
	loFloor.RegionalShard = true
	loFloor.ValidReports = 0
	loFloor.SubmittedTotal = 1000
	if got := personal(loFloor); got < 0.45 || got > 0.455 {
		t.Fatalf("archetype lower bound = %.6f, want in [0.45, 0.455]", got)
	}
}

func TestV5RealisticOrdering(t *testing.T) {
	// SaaS self-signup + sandbox > coupon-request > regional gateway + phone/OTP > AI-ban + $100k/$250 skew > auth-banned [gated]
	saas := base()
	saas.Kind = "domain"
	saas.AccountPolicyKnown = true
	saas.SelfSignup = true
	saas.SandboxOrAPIDocs = true
	saas.RichBusinessSurface = true
	saas.HunterPrefersAuthAPI = true

	coupon := base()
	coupon.Kind = "domain"
	coupon.AccountPolicyKnown = true
	coupon.ManualCouponOrRequest = true
	coupon.HunterPrefersAuthAPI = true

	regionalPhone := base()
	regionalPhone.Kind = "domain"
	regionalPhone.AccountPolicyKnown = true
	regionalPhone.RegionalShard = true
	regionalPhone.PhoneOrOTPRequired = true
	regionalPhone.HunterPrefersAuthAPI = true

	aiBanSkew := base()
	aiBanSkew.Kind = "domain"
	aiBanSkew.AccountPolicyKnown = true
	aiBanSkew.AIAgentsBanned = true
	aiBanSkew.PayoutUSD = 100000
	aiBanSkew.TypicalPayoutUSD = 250
	aiBanSkew.HunterPrefersAuthAPI = true

	authBanned := base()
	authBanned.Kind = "domain"
	authBanned.AuthTestingBanned = true
	authBanned.PayoutUSD = 50000

	rSaas := assertScoreMatchesExplain(t, "saas", saas)
	rCoupon := assertScoreMatchesExplain(t, "coupon", coupon)
	rRegional := assertScoreMatchesExplain(t, "regionalPhone", regionalPhone)
	rAIBan := assertScoreMatchesExplain(t, "aiBanSkew", aiBanSkew)
	rAuth := assertScoreMatchesExplain(t, "authBanned", authBanned)

	if !(rSaas.Score > rCoupon.Score && rCoupon.Score > rRegional.Score && rRegional.Score > rAIBan.Score && rAIBan.Score > rAuth.Score) {
		t.Fatalf("ordering broken: saas=%.1f coupon=%.1f regional+phone=%.1f ai-ban+skew=%.1f auth-banned=%.1f",
			rSaas.Score, rCoupon.Score, rRegional.Score, rAIBan.Score, rAuth.Score)
	}
	if rAuth.Gate != GateAuthBanned || rAuth.Score != 0 {
		t.Fatalf("authBanned gate=%q score=%.1f, want %q / 0", rAuth.Gate, rAuth.Score, GateAuthBanned)
	}
	if !IsReady(saas) || IsReady(coupon) || IsReady(regionalPhone) || IsReady(aiBanSkew) || IsReady(authBanned) {
		t.Fatalf("IsReady flags wrong: saas=%v coupon=%v regional=%v aiBan=%v auth=%v",
			IsReady(saas), IsReady(coupon), IsReady(regionalPhone), IsReady(aiBanSkew), IsReady(authBanned))
	}
	if !hasReasonKey(rSaas.Reasons, "self-service signup and sandbox/API available") {
		t.Fatalf("saas missing self-signup+sandbox reason: %+v", rSaas.Reasons)
	}
	if !hasReasonKey(rCoupon.Reasons, "coupon or manual credential request required") {
		t.Fatalf("coupon missing coupon reason: %+v", rCoupon.Reasons)
	}
	if !hasReasonKey(rRegional.Reasons, "phone number, SMS OTP or messenger login required") ||
		!hasReasonKey(rRegional.Reasons, "regional gateway shard") {
		t.Fatalf("regionalPhone missing reasons: %+v", rRegional.Reasons)
	}
	if !hasReasonKey(rAIBan.Reasons, "AI agents prohibited by program policy") {
		t.Fatalf("aiBanSkew missing AI-ban reason: %+v", rAIBan.Reasons)
	}
}
