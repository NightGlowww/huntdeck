package huntqueue

import (
	"math"
	"testing"
	"time"
)

func artexBase() Inputs {
	in := base()
	in.Kind = "api"
	in.AccountPolicyKnown = true
	in.SelfSignup = true
	in.SandboxOrAPIDocs = true
	in.BountyKnown = true
	in.BountyEligible = true
	in.PayoutKnown = true
	in.PayoutUSD = 5000
	in.VerifiedPayout90d = true
	in.InScope = 20
	return in
}

func TestV7ModelVersion(t *testing.T) {
	if ModelVersion != "huntqueue-v8" {
		t.Fatalf("ModelVersion = %q, want huntqueue-v8", ModelVersion)
	}
}

func TestV7IsArtexReadyAllGates(t *testing.T) {
	clean := artexBase()
	if !IsArtexReady(clean) {
		t.Fatalf("clean self-signup API target should be ARTEX-ready")
	}
	assertScoreMatchesExplain(t, "artex_clean", clean)

	// Clean wildcard with 2 held accounts bypasses manual coupon requests,
	// but CAPTCHA/Turnstile and Phone/OTP remain hard blockers in v8.
	held2Coupon := artexBase()
	held2Coupon.Kind = "wildcard"
	held2Coupon.SelfSignup = false
	held2Coupon.ManualCouponOrRequest = true
	held2Coupon.HeldCredAccounts = 2
	if !IsArtexReady(held2Coupon) {
		t.Fatalf("wildcard with 2 held accounts should be ARTEX-ready despite manual coupon request")
	}
	assertScoreMatchesExplain(t, "artex_held2_coupon", held2Coupon)

	held2Captcha := artexBase()
	held2Captcha.Kind = "wildcard"
	held2Captcha.SelfSignup = false
	held2Captcha.CaptchaOrBotBlock = true
	held2Captcha.HeldCredAccounts = 2
	if IsArtexReady(held2Captcha) {
		t.Fatalf("2 held accounts must NOT bypass CaptchaOrBotBlock in IsArtexReady")
	}
	held2OTP := artexBase()
	held2OTP.Kind = "wildcard"
	held2OTP.SelfSignup = false
	held2OTP.PhoneOrOTPRequired = true
	held2OTP.HeldCredAccounts = 2
	if IsArtexReady(held2OTP) {
		t.Fatalf("2 held accounts must NOT bypass PhoneOrOTPRequired in IsArtexReady")
	}

	// StagingOrTestnet is unconditionally excluded from IsArtexReady in v8.
	stagingPaid := artexBase()
	stagingPaid.StagingOrTestnet = true
	stagingPaid.StagingOnlyProgram = false
	stagingPaid.PayoutKnown = true
	stagingPaid.HighOnlyTiers = false
	if IsArtexReady(stagingPaid) {
		t.Fatalf("staging target must fail IsArtexReady even with known full-tier payout")
	}

	// Just below competition thresholds stays allowed.
	belowReports := artexBase()
	belowReports.InScope = 10
	belowReports.Reports90d = 119 // 11.9 < 12.0
	if !IsArtexReady(belowReports) {
		t.Fatalf("reports90d ratio 11.9 should stay ARTEX-ready")
	}
	belowHunters := artexBase()
	belowHunters.InScope = 10
	belowHunters.HuntersCount = 99 // count < 100
	if !IsArtexReady(belowHunters) {
		t.Fatalf("hunters=99 should stay ARTEX-ready")
	}

	// Each single blocker flips IsArtexReady to false.
	blockers := []struct {
		name string
		mod  func(*Inputs)
	}{
		// Gate 1: IsReady
		{"not_ready_unmet_id", func(in *Inputs) { in.ReqIDVerified = true }},
		{"not_ready_needs_review", func(in *Inputs) { in.SelfSignup = false; in.NeedsAccessReview = true }},
		// Gate 2: 2-account automatable access & policy bans
		{"only_one_held_no_self_signup", func(in *Inputs) { in.SelfSignup = false; in.HeldCredAccounts = 1 }},
		{"self_signup_phone_otp", func(in *Inputs) { in.PhoneOrOTPRequired = true }},
		{"self_signup_manual_coupon", func(in *Inputs) { in.ManualCouponOrRequest = true }},
		{"self_signup_paid_plan", func(in *Inputs) { in.PaidPlanRequired = true }},
		{"self_signup_needs_creds", func(in *Inputs) { in.NeedsCreds = true }},
		{"self_signup_captcha", func(in *Inputs) { in.CaptchaOrBotBlock = true }},
		{"no_automation", func(in *Inputs) { in.NoAutomation = true }},
		{"ai_agents_banned", func(in *Inputs) { in.AIAgentsBanned = true }},
		{"auth_testing_banned", func(in *Inputs) { in.AuthTestingBanned = true }},
		// Gate 3: Clean HTTP/Web/API production surface
		{"kind_android", func(in *Inputs) { in.Kind = "android" }},
		{"kind_ios", func(in *Inputs) { in.Kind = "ios" }},
		{"kind_cidr", func(in *Inputs) { in.Kind = "cidr" }},
		{"kind_ip", func(in *Inputs) { in.Kind = "ip" }},
		{"kind_source", func(in *Inputs) { in.Kind = "source" }},
		{"kind_empty", func(in *Inputs) { in.Kind = "" }},
		{"internal_network", func(in *Inputs) { in.InternalNetwork = true }},
		{"third_party_surface", func(in *Inputs) { in.ThirdPartySurface = true }},
		{"regional_shard", func(in *Inputs) { in.RegionalShard = true }},
		{"static_or_content", func(in *Inputs) { in.StaticOrContent = true }},
		{"websocket_only", func(in *Inputs) { in.WebSocketOnly = true }},
		{"staging_only_program", func(in *Inputs) { in.StagingOnlyProgram = true }},
		{"staging_unknown_payout", func(in *Inputs) { in.StagingOrTestnet = true; in.PayoutKnown = false }},
		{"staging_high_only_tiers", func(in *Inputs) { in.StagingOrTestnet = true; in.HighOnlyTiers = true }},
		// Gate 4: Paying & active reward
		{"bounty_unknown", func(in *Inputs) { in.BountyKnown = false }},
		{"not_bounty_eligible", func(in *Inputs) { in.BountyEligible = false }},
		{"payout_unknown", func(in *Inputs) { in.PayoutKnown = false }},
		{"payout_zero", func(in *Inputs) { in.PayoutUSD = 0 }},
		{"zero_recent_payout", func(in *Inputs) { in.ZeroRecentPayout = true }},
		{"verified_payout_false", func(in *Inputs) { in.VerifiedPayout90d = false }},
		{"temp_bounty_pause", func(in *Inputs) { in.TemporaryBountyPause = true }},
		// Gate 5: Healthy competition
		{"fortress_fresh", func(in *Inputs) { in.Fortress = true; in.AddedAt = in.Now.Add(-48 * time.Hour) }},
		{"fortress_new_root", func(in *Inputs) { in.Fortress = true; in.NewRoot = true }},
		{"low_acceptance_yield", func(in *Inputs) { in.LowAcceptanceYield = true }},
		{"crowded_reports90d", func(in *Inputs) { in.InScope = 10; in.Reports90d = 120 }},
		{"crowded_reports90d_effective_scope", func(in *Inputs) { in.InScope = 5; in.EffectiveInScope = 10; in.Reports90d = 120 }},
		{"crowded_hunters", func(in *Inputs) { in.InScope = 10; in.HuntersCount = 100 }},
		// Gate 6/7: No 0 valid of N track record
		{"zero_valid_of_1", func(in *Inputs) { in.SubmittedTotal = 1; in.ValidReports = 0 }},
		{"zero_valid_of_3", func(in *Inputs) { in.SubmittedTotal = 3; in.ValidReports = 0 }},
	}

	for _, tc := range blockers {
		in := artexBase()
		tc.mod(&in)
		if IsArtexReady(in) {
			t.Errorf("%s: IsArtexReady() = true, want false", tc.name)
		}
		assertScoreMatchesExplain(t, "artex_blocker_"+tc.name, in)
	}

	// Positive control: 1 valid of 3 stays allowed.
	hasValid := artexBase()
	hasValid.SubmittedTotal = 3
	hasValid.ValidReports = 1
	if !IsArtexReady(hasValid) {
		t.Fatalf("1 valid of 3 should remain ARTEX-ready")
	}

	// Positive control: Allowed HTTP/Web/API kinds.
	for _, kind := range []string{"wildcard", "domain", "url", "api", " API "} {
		in := artexBase()
		in.Kind = kind
		if !IsArtexReady(in) {
			t.Errorf("kind %q should be ARTEX-ready", kind)
		}
	}
}

func TestV7IsReadyFortressAndCaptcha(t *testing.T) {
	// Fresh target (<= 14d) on Fortress: IsReady=true, IsArtexReady=false.
	freshFort := artexBase()
	freshFort.Fortress = true
	freshFort.AddedAt = freshFort.Now.Add(-14 * 24 * time.Hour)
	if !IsReady(freshFort) {
		t.Fatalf("14d target on Fortress should satisfy IsReady")
	}
	if IsArtexReady(freshFort) {
		t.Fatalf("14d target on Fortress must fail IsArtexReady")
	}
	assertScoreMatchesExplain(t, "fortress_fresh_14d", freshFort)

	// NewRoot on stale Fortress: IsReady=true, IsArtexReady=false.
	newRootFort := artexBase()
	newRootFort.Fortress = true
	newRootFort.AddedAt = newRootFort.Now.Add(-45 * 24 * time.Hour)
	newRootFort.NewRoot = true
	if !IsReady(newRootFort) {
		t.Fatalf("NewRoot on Fortress should satisfy IsReady")
	}
	if IsArtexReady(newRootFort) {
		t.Fatalf("NewRoot on Fortress must fail IsArtexReady")
	}
	assertScoreMatchesExplain(t, "fortress_new_root", newRootFort)

	// Stale (>14d) non-NewRoot on Fortress: IsReady=false.
	staleFort := artexBase()
	staleFort.Fortress = true
	staleFort.AddedAt = staleFort.Now.Add(-15 * 24 * time.Hour)
	if IsReady(staleFort) {
		t.Fatalf("15d non-NewRoot target on Fortress must fail IsReady")
	}

	// CaptchaOrBotBlock without held creds: IsReady=false.
	captchaNoCred := base()
	captchaNoCred.CaptchaOrBotBlock = true
	if IsReady(captchaNoCred) {
		t.Fatalf("CaptchaOrBotBlock without held creds must fail IsReady")
	}
	// CaptchaOrBotBlock with held creds: IsReady=true.
	captchaHeld := base()
	captchaHeld.CaptchaOrBotBlock = true
	captchaHeld.HeldCredAccounts = 1
	if !IsReady(captchaHeld) {
		t.Fatalf("CaptchaOrBotBlock with held creds should satisfy IsReady")
	}
}

func TestV7ZeroValidDampeningAndOrdering(t *testing.T) {
	// No history stays untouched.
	noHist := base()
	if got := personal(noHist); math.Abs(got-0.75) > 1e-12 {
		t.Fatalf("personal(n=0) = %.6f, want 0.75", got)
	}

	// 0 valid of 1: raw shrinkage * 0.82.
	z1 := base()
	z1.SubmittedTotal, z1.ValidReports = 1, 0
	rate1 := 1.0 / 5.0
	want1 := (0.50 + 0.50*(rate1/(rate1+personalPrior))) * 0.82
	if got := personal(z1); math.Abs(got-want1) > 1e-12 {
		t.Fatalf("personal(0/1) = %.6f, want %.6f", got, want1)
	}

	// 0 valid of 2: raw shrinkage * 0.70.
	z2 := base()
	z2.SubmittedTotal, z2.ValidReports = 2, 0
	rate2 := 1.0 / 6.0
	want2 := (0.50 + 0.50*(rate2/(rate2+personalPrior))) * 0.70
	if got := personal(z2); math.Abs(got-want2) > 1e-12 {
		t.Fatalf("personal(0/2) = %.6f, want %.6f", got, want2)
	}

	// Profile boost suppressed for 0/N, StaticOrContent, WebSocketOnly, CaptchaOrBotBlock.
	for _, tc := range []struct {
		name string
		mod  func(*Inputs)
	}{
		{"zero_valid_of_1", func(in *Inputs) { in.SubmittedTotal = 1; in.ValidReports = 0 }},
		{"static_or_content", func(in *Inputs) { in.StaticOrContent = true }},
		{"websocket_only", func(in *Inputs) { in.WebSocketOnly = true }},
		{"captcha_or_bot_block", func(in *Inputs) { in.CaptchaOrBotBlock = true }},
	} {
		in := artexBase()
		in.HunterPrefersAuthAPI = true
		tc.mod(&in)
		if matchesHunterAuthAPIProfile(in) {
			t.Errorf("%s: matchesHunterAuthAPIProfile() = true, want false", tc.name)
		}
		res := assertScoreMatchesExplain(t, "profile_suppress_"+tc.name, in)
		if hasReasonKey(res.Reasons, "matches your valid report profile: auth, access control & API") {
			t.Errorf("%s: emitted profile match reason", tc.name)
		}
	}

	// Realistic ordering: verified-payout API wildcard outranks 0/2 domain and /blog/ URL.
	apiWildcard := artexBase()
	apiWildcard.Kind = "wildcard"
	apiWildcard.HunterPrefersAuthAPI = true

	zeroTwoDomain := artexBase()
	zeroTwoDomain.Kind = "domain"
	zeroTwoDomain.HunterPrefersAuthAPI = true
	zeroTwoDomain.SubmittedTotal = 2
	zeroTwoDomain.ValidReports = 0

	blogURL := artexBase()
	blogURL.Kind = "url"
	blogURL.HunterPrefersAuthAPI = true
	blogURL.StaticOrContent = true

	rAPI := assertScoreMatchesExplain(t, "order_api_wildcard", apiWildcard)
	rZero2 := assertScoreMatchesExplain(t, "order_zero_two_domain", zeroTwoDomain)
	rBlog := assertScoreMatchesExplain(t, "order_blog_url", blogURL)
	if !(rAPI.Score > rZero2.Score && rAPI.Score > rBlog.Score) {
		t.Fatalf("ordering broken: api_wildcard=%.1f zero_two_domain=%.1f blog_url=%.1f",
			rAPI.Score, rZero2.Score, rBlog.Score)
	}
}

func TestV7SurfaceReadinessMoneyFactorsAndReasons(t *testing.T) {
	// CaptchaOrBotBlock without held creds: readiness *= 0.45, known=true, floor=0.06, reason emitted.
	capIn := base()
	capIn.AccessKnown = false
	capIn.CaptchaOrBotBlock = true
	resCap := assertScoreMatchesExplain(t, "captcha_no_cred", capIn)
	rfCap, _ := factorByName(resCap.Factors, "readiness")
	if !rfCap.Known || math.Abs(rfCap.Value-0.85*0.45) > 1e-12 {
		t.Fatalf("captcha readiness = %+v, want known=true value=%.6f", rfCap, 0.85*0.45)
	}
	if !hasReasonKey(resCap.Reasons, "CAPTCHA, Turnstile or bot challenge in login flow") {
		t.Fatalf("missing captcha reason in %+v", resCap.Reasons)
	}
	if hasReasonKey(resCap.Reasons, "access requirements are unknown: check the program first") {
		t.Fatalf("emitted generic unknown-access reason despite captcha block: %+v", resCap.Reasons)
	}

	// CaptchaOrBotBlock drops stacked floor to 0.06.
	capFloor := base()
	capFloor.CaptchaOrBotBlock = true
	capFloor.NoAutomation = true
	capFloor.NeedsCreds = true
	capFloor.ReqApplication = true
	capFloor.ReqCleared = true
	capFloor.StandardsExclusions = 1
	if got := readiness(capFloor); math.Abs(got-0.06) > 1e-12 {
		t.Fatalf("captcha stacked readiness = %.4f, want floor 0.06", got)
	}

	// CaptchaOrBotBlock with held creds suppresses penalty and reason.
	capHeld := base()
	capHeld.CaptchaOrBotBlock = true
	capHeld.HeldCredAccounts = 1
	resCapHeld := assertScoreMatchesExplain(t, "captcha_held", capHeld)
	rfCapHeld, _ := factorByName(resCapHeld.Factors, "readiness")
	if math.Abs(rfCapHeld.Value-1.0) > 1e-12 {
		t.Fatalf("captcha held readiness = %.4f, want 1.0", rfCapHeld.Value)
	}
	if hasReasonKey(resCapHeld.Reasons, "CAPTCHA, Turnstile or bot challenge in login flow") {
		t.Fatalf("emitted captcha reason when creds held: %+v", resCapHeld.Reasons)
	}

	// StaticOrContent skips RichBusinessSurface boost and multiplies surface by 0.55.
	stat := base()
	stat.Kind = "domain"
	stat.RichBusinessSurface = true
	stat.StaticOrContent = true
	resStat := assertScoreMatchesExplain(t, "static_content", stat)
	sfStat, _ := factorByName(resStat.Factors, "surface")
	if math.Abs(sfStat.Value-0.65*0.55) > 1e-12 {
		t.Fatalf("static surface = %.6f, want %.6f", sfStat.Value, 0.65*0.55)
	}
	if !hasReasonKey(resStat.Reasons, "static content or marketing path: narrow business logic surface") {
		t.Fatalf("missing static reason in %+v", resStat.Reasons)
	}

	// WebSocketOnly skips RichBusinessSurface boost and multiplies surface by 0.65.
	ws := base()
	ws.Kind = "domain"
	ws.RichBusinessSurface = true
	ws.WebSocketOnly = true
	resWS := assertScoreMatchesExplain(t, "websocket_only", ws)
	sfWS, _ := factorByName(resWS.Factors, "surface")
	if math.Abs(sfWS.Value-0.65*0.65) > 1e-12 {
		t.Fatalf("websocket surface = %.6f, want %.6f", sfWS.Value, 0.65*0.65)
	}
	if !hasReasonKey(resWS.Reasons, "WebSocket-only endpoint: check HTTP evidence support") {
		t.Fatalf("missing websocket reason in %+v", resWS.Reasons)
	}

	// StagingOrTestnet with known full-tier payout on non-staging-only program is neutral.
	stagClean := base()
	stagClean.Kind = "domain"
	stagClean.StagingOrTestnet = true
	resStagClean := assertScoreMatchesExplain(t, "staging_clean", stagClean)
	sfStagClean, _ := factorByName(resStagClean.Factors, "surface")
	if math.Abs(sfStagClean.Value-0.65) > 1e-12 {
		t.Fatalf("clean staging surface = %.6f, want 0.65", sfStagClean.Value)
	}
	if hasReasonKey(resStagClean.Reasons, "staging or testnet target: check impact and bounty cap") {
		t.Fatalf("emitted staging reason on clean paid staging target: %+v", resStagClean.Reasons)
	}

	// StagingOrTestnet with StagingOnlyProgram / !PayoutKnown / HighOnlyTiers multiplies surface by 0.72.
	for _, tc := range []struct {
		name string
		mod  func(*Inputs)
	}{
		{"staging_only_program", func(in *Inputs) { in.StagingOnlyProgram = true }},
		{"staging_unknown_payout", func(in *Inputs) { in.PayoutKnown = false }},
		{"staging_high_only", func(in *Inputs) { in.HighOnlyTiers = true }},
	} {
		in := base()
		in.Kind = "domain"
		in.StagingOrTestnet = true
		tc.mod(&in)
		res := assertScoreMatchesExplain(t, tc.name, in)
		sf, _ := factorByName(res.Factors, "surface")
		if math.Abs(sf.Value-0.65*0.72) > 1e-12 {
			t.Errorf("%s: surface = %.6f, want %.6f", tc.name, sf.Value, 0.65*0.72)
		}
		if !hasReasonKey(res.Reasons, "staging or testnet target: check impact and bounty cap") {
			t.Errorf("%s: missing staging reason in %+v", tc.name, res.Reasons)
		}
	}

	// VerifiedPayout90d boosts active paying money by 1.08x (capped at 1.0) and emits reason.
	mBase, _ := factorByName(assertScoreMatchesExplain(t, "money_base_v7", base()).Factors, "money")
	vp := base()
	vp.VerifiedPayout90d = true
	resVP := assertScoreMatchesExplain(t, "verified_payout", vp)
	mVP, _ := factorByName(resVP.Factors, "money")
	if math.Abs(mVP.Value-math.Min(1.0, mBase.Value*1.08)) > 1e-12 {
		t.Fatalf("verified payout money = %.6f, want %.6f", mVP.Value, math.Min(1.0, mBase.Value*1.08))
	}
	if !hasReasonKey(resVP.Reasons, "verified payouts in the last 90 days") {
		t.Fatalf("missing verified payout reason in %+v", resVP.Reasons)
	}

	// VerifiedPayout90d caps at 1.0.
	vpCap := base()
	vpCap.PayoutUSD = 50000
	vpCap.VerifiedPayout90d = true
	mVPCap, _ := factorByName(assertScoreMatchesExplain(t, "verified_payout_cap", vpCap).Factors, "money")
	if mVPCap.Value != 1.0 {
		t.Fatalf("verified payout cap = %.6f, want 1.0", mVPCap.Value)
	}

	// VerifiedPayout90d suppressed when ZeroRecentPayout, TemporaryBountyPause, or unpaid.
	for _, tc := range []struct {
		name string
		mod  func(*Inputs)
	}{
		{"vp_zero_recent", func(in *Inputs) { in.ZeroRecentPayout = true }},
		{"vp_temp_pause", func(in *Inputs) { in.TemporaryBountyPause = true }},
		{"vp_not_eligible", func(in *Inputs) { in.BountyEligible = false }},
		{"vp_payout_unknown", func(in *Inputs) { in.PayoutKnown = false }},
	} {
		in := base()
		in.VerifiedPayout90d = true
		tc.mod(&in)
		res := assertScoreMatchesExplain(t, tc.name, in)
		if hasReasonKey(res.Reasons, "verified payouts in the last 90 days") {
			t.Errorf("%s: emitted verified payout reason", tc.name)
		}
	}

	// HandedOff leaves Score unchanged.
	handed := artexBase()
	handed.HandedOff = true
	handed.ScanState = "running"
	resClean := assertScoreMatchesExplain(t, "handed_clean", artexBase())
	resHanded := assertScoreMatchesExplain(t, "handed_on", handed)
	if resHanded.Score != resClean.Score {
		t.Fatalf("HandedOff changed score: %.1f vs %.1f", resHanded.Score, resClean.Score)
	}
}
