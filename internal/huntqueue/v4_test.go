package huntqueue

import (
	"math"
	"slices"
	"testing"
)

func hasReasonKey(rs []Reason, key string, args ...string) bool {
	return slices.ContainsFunc(rs, func(r Reason) bool {
		return r.Key == key && slices.Equal(r.Args, args)
	})
}

func factorByName(factors []Factor, name string) (Factor, bool) {
	for _, f := range factors {
		if f.Name == name {
			return f, true
		}
	}
	return Factor{}, false
}

func TestV4WeightsAndModelVersion(t *testing.T) {
	if ModelVersion != "huntqueue-v4" {
		t.Fatalf("ModelVersion = %q, want huntqueue-v4", ModelVersion)
	}
	sum := wQuality + wMoney + wDup + wSpeed + wFresh + wReadiness + wSurface
	if math.Abs(sum-1.0) > 1e-12 {
		t.Fatalf("weights sum = %.15f, want 1.0", sum)
	}
	if priorWeight != 4 || personalPrior != 0.25 {
		t.Fatalf("priorWeight=%v personalPrior=%v, want 4 and 0.25", priorWeight, personalPrior)
	}
}

func TestV4Gates(t *testing.T) {
	quota := base()
	quota.ReportQuotaExhausted = true
	res := Score(quota)
	if res.Gate != GateRequirements || res.Score != 0 {
		t.Fatalf("quota exhausted: gate=%q score=%.1f", res.Gate, res.Score)
	}
	if es, ef := Explain(quota); es != 0 || ef != nil {
		t.Fatalf("gated explain = %.1f, %+v", es, ef)
	}

	idUnmet := base()
	idUnmet.ReqIDVerified = true
	idUnmet.IDVerifiedUnmet = true
	res = Score(idUnmet)
	if res.Gate != GateRequirements || res.Score != 0 {
		t.Fatalf("id unmet: gate=%q score=%.1f", res.Gate, res.Score)
	}
}

func TestV4MoneyBlendingAndIllusions(t *testing.T) {
	highTyp := base()
	highTyp.PayoutUSD = 10000
	highTyp.TypicalPayoutUSD = 5000

	lowTyp := base()
	lowTyp.PayoutUSD = 10000
	lowTyp.TypicalPayoutUSD = 200

	_, fHigh := Explain(highTyp)
	_, fLow := Explain(lowTyp)
	mHigh, _ := factorByName(fHigh, "money")
	mLow, _ := factorByName(fLow, "money")
	wantLow := 0.50*money(10000) + 0.50*money(200)
	if math.Abs(mLow.Value-wantLow) > 1e-12 || mHigh.Value <= mLow.Value {
		t.Fatalf("typical blend failed: high=%.4f low=%.4f wantLow=%.4f", mHigh.Value, mLow.Value, wantLow)
	}

	prog := lowTyp
	prog.PayoutBasis = "program"
	_, fProg := Explain(prog)
	mProg, _ := factorByName(fProg, "money")
	if math.Abs(mProg.Value-0.35) > 1e-12 {
		t.Fatalf("program basis money = %.4f, want 0.35", mProg.Value)
	}

	hiOnly := base()
	hiOnly.HighOnlyTiers = true
	resHi := Score(hiOnly)
	if !hasReasonKey(resHi.Reasons, "only high and critical severities pay bounties") {
		t.Fatalf("missing high-only reason in %+v", resHi.Reasons)
	}
	mHiOnly, _ := factorByName(resHi.Factors, "money")
	mBase, _ := factorByName(Score(base()).Factors, "money")
	if math.Abs(mHiOnly.Value-mBase.Value*0.85) > 1e-12 {
		t.Fatalf("HighOnlyTiers money=%.4f, want %.4f", mHiOnly.Value, mBase.Value*0.85)
	}

	zeroRecent := base()
	zeroRecent.ZeroRecentPayout = true
	resZero := Score(zeroRecent)
	if !hasReasonKey(resZero.Reasons, "no payouts recorded in the last 90 days") {
		t.Fatalf("missing zero-recent reason in %+v", resZero.Reasons)
	}
	mZero, _ := factorByName(resZero.Factors, "money")
	if math.Abs(mZero.Value-mBase.Value*0.65) > 1e-12 {
		t.Fatalf("ZeroRecentPayout money=%.4f, want %.4f", mZero.Value, mBase.Value*0.65)
	}

	unpaid := base()
	unpaid.BountyEligible = false
	unpaid.HighOnlyTiers = true
	unpaid.ZeroRecentPayout = true
	_, fUnpaid := Explain(unpaid)
	mUnpaid, _ := factorByName(fUnpaid, "money")
	if mUnpaid.Value != 0.01 {
		t.Fatalf("unpaid floor money = %.4f, want 0.01", mUnpaid.Value)
	}

	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		in := base()
		in.TypicalPayoutUSD = bad
		if s := Score(in).Score; math.IsNaN(s) || math.IsInf(s, 0) || s <= 0 || s > 100 {
			t.Fatalf("bad TypicalPayoutUSD=%v produced score=%v", bad, s)
		}
	}
}

func TestV4PersonalShrinkageAndReason(t *testing.T) {
	neutral := base()
	if p := personal(neutral); math.Abs(p-0.75) > 1e-12 {
		t.Fatalf("personal(n=0) = %.6f, want 0.75", p)
	}
	for _, r := range Score(neutral).Reasons {
		if r.Key == "your history here: %s valid of %s reports" {
			t.Fatalf("history reason emitted with 0 reports")
		}
	}

	good := base()
	good.ValidReports, good.SubmittedTotal = 4, 4
	bad := base()
	bad.ValidReports, bad.SubmittedTotal = 0, 4
	if !(personal(good) > 0.85 && personal(bad) < 0.68) {
		t.Fatalf("4-report reaction too weak: good=%.4f bad=%.4f", personal(good), personal(bad))
	}

	extremeHigh := base()
	extremeHigh.ValidReports, extremeHigh.SubmittedTotal = 2000, 1000 // capped to 1000
	extremeLow := base()
	extremeLow.ValidReports, extremeLow.SubmittedTotal = 0, 1000
	if personal(extremeHigh) > 0.90 || personal(extremeHigh) < 0.899 || personal(extremeLow) < 0.50 || personal(extremeLow) > 0.505 {
		t.Fatalf("bounds broken: high=%.6f low=%.6f", personal(extremeHigh), personal(extremeLow))
	}
	resHigh := Score(extremeHigh)
	if !hasReasonKey(resHigh.Reasons, "your history here: %s valid of %s reports", "1000", "1000") {
		t.Fatalf("missing/uncapped history reason in %+v", resHigh.Reasons)
	}
}

func TestV4ReadinessMultiplicativeAndStanding(t *testing.T) {
	// Unknown access (0.85) is distinct from confirmed review (0.70) and full open (1.0).
	open := base()
	unk := base()
	unk.AccessKnown = false
	rev := base()
	rev.NeedsAccessReview = true
	if readiness(open) != 1.0 || readiness(unk) != 0.85 || readiness(rev) != 0.70 {
		t.Fatalf("readiness open=%.2f unk=%.2f rev=%.2f", readiness(open), readiness(unk), readiness(rev))
	}

	// IDVerifiedMet suppresses penalty, generic review, and ID reason.
	idMet := base()
	idMet.ReqIDVerified = true
	idMet.IDVerifiedMet = true
	idMet.NeedsAccessReview = true
	if readiness(idMet) != 1.0 {
		t.Fatalf("IDVerifiedMet readiness = %.2f, want 1.0", readiness(idMet))
	}
	resIDMet := Score(idMet)
	if hasReasonKey(resIDMet.Reasons, "identity verification required") {
		t.Fatalf("emitted ID required when IDVerifiedMet")
	}
	if hasReasonKey(resIDMet.Reasons, "check the program's access requirements before testing") {
		t.Fatalf("emitted generic review when IDVerifiedMet")
	}

	// SignalMet vs SignalUnknown vs SignalUnmet.
	sigMet := base()
	sigMet.ReqMinSignal = 4
	sigMet.SignalMet = true
	sigMet.NeedsAccessReview = true

	sigUnk := base()
	sigUnk.ReqMinSignal = 4

	sigUnmet := base()
	sigUnmet.ReqMinSignal = 4
	sigUnmet.SignalUnmet = true

	if readiness(sigMet) != 1.0 || math.Abs(readiness(sigUnk)-0.70) > 1e-12 || math.Abs(readiness(sigUnmet)-0.35) > 1e-12 {
		t.Fatalf("signal readiness met=%.2f unk=%.2f unmet=%.2f", readiness(sigMet), readiness(sigUnk), readiness(sigUnmet))
	}
	if hasReasonKey(Score(sigMet).Reasons, "minimum signal %s required", "4") {
		t.Fatalf("emitted signal required when SignalMet")
	}
	resSigUnmet := Score(sigUnmet)
	if !hasReasonKey(resSigUnmet.Reasons, "below minimum signal %s: trial reports only", "4") ||
		hasReasonKey(resSigUnmet.Reasons, "minimum signal %s required", "4") {
		t.Fatalf("wrong signal unmet reasons: %+v", resSigUnmet.Reasons)
	}

	// StandardsExclusions penalty and reason, plus multiplicative floor at 0.15.
	excl := base()
	excl.StandardsExclusions = 2
	if math.Abs(readiness(excl)-0.75) > 1e-12 {
		t.Fatalf("StandardsExclusions readiness = %.2f, want 0.75", readiness(excl))
	}
	if !hasReasonKey(Score(excl).Reasons, "opted out of %s platform standards", "2") {
		t.Fatalf("missing standards exclusions reason")
	}

	stacked := base()
	stacked.ReqApplication = true
	stacked.ReqCleared = true
	stacked.NoAutomation = true
	stacked.NeedsCreds = true
	stacked.StandardsExclusions = 1
	stacked.Flips = 5
	if readiness(stacked) != 0.15 {
		t.Fatalf("stacked readiness = %.4f, want floor 0.15", readiness(stacked))
	}
}

func TestV4SpeedAndDuplicateReasonsAndExplain(t *testing.T) {
	cases := []struct {
		basis string
		want  string
	}{
		{"triage", "triaged in about %s days"},
		{"validation", "validated in about %s days"},
		{"first_response", "first response in about %s days"},
		{"accepted", "accepted in a median of %s days"},
		{"", "accepted in a median of %s days"},
	}
	for _, c := range cases {
		in := base()
		in.SpeedBasis = c.basis
		in.MedianDays = 5
		if !hasReasonKey(Score(in).Reasons, c.want, "5") {
			t.Errorf("basis %q: missing %q in %+v", c.basis, c.want, Score(in).Reasons)
		}
	}

	// Crowding fallbacks and incomplete-coverage gating via DupKnown.
	rep := base()
	rep.DisclosuresKnown = false
	rep.Disclosed365 = 0
	rep.DupKnown = true
	rep.DupRank = 0.4
	rep.DupRankKnown = true
	rep.Reports90d = 42
	rep.InScope = 15
	resRep := Score(rep)
	if !hasReasonKey(resRep.Reasons, "%s reports in 90 days over %s assets", "42", "15") {
		t.Fatalf("missing reports_90d reason: %+v", resRep.Reasons)
	}
	if hasReasonKey(resRep.Reasons, "disclosure coverage is incomplete: absence is not low competition") {
		t.Fatalf("incomplete disclosure reason emitted despite DupKnown=true")
	}
	if df, ok := factorByName(resRep.Factors, "duplicates"); !ok || !df.Known {
		t.Fatalf("duplicates factor not marked Known with DupKnown: %+v", df)
	}

	hun := base()
	hun.DisclosuresKnown = false
	hun.Disclosed365 = 0
	hun.DupKnown = true
	hun.HuntersCount = 88
	hun.InScope = 12
	if !hasReasonKey(Score(hun).Reasons, "%s hunters over %s assets", "88", "12") {
		t.Fatalf("missing hunters reason: %+v", Score(hun).Reasons)
	}

	// Full Explain == Score agreement with all v4 inputs active.
	full := base()
	full.TypicalPayoutUSD = 1200
	full.HighOnlyTiers = true
	full.ZeroRecentPayout = true
	full.SpeedBasis = "triage"
	full.DupKnown = true
	full.DupRank = 0.65
	full.DupRankKnown = true
	full.SpeedRank = 0.8
	full.SpeedRankKnown = true
	full.StandardsExclusions = 1
	full.ReqIDVerified = true
	full.IDVerifiedMet = true
	full.ReqMinSignal = 3
	full.SignalMet = true
	full.ValidReports = 3
	full.SubmittedTotal = 5
	sc := Score(full)
	ex, factors := Explain(full)
	if sc.Score != ex {
		t.Fatalf("Score %.1f != Explain %.1f", sc.Score, ex)
	}
	prod := 100.0
	for _, f := range factors {
		prod *= f.Effect
	}
	if math.Abs(prod-sc.Score) > 0.051 {
		t.Fatalf("Explain product %.4f != Score %.1f", prod, sc.Score)
	}
}
