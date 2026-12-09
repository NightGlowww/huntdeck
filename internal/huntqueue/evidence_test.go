package huntqueue

import (
	"math"
	"testing"
)

func TestEvidenceMissingIsNotMeasuredZero(t *testing.T) {
	unknown := base()
	unknown.Disclosed365 = 0
	unknown.DisclosuresKnown = false
	measured := unknown
	measured.DisclosuresKnown = true
	if duplicates(unknown) != 0.5 || duplicates(measured) != 1 {
		t.Fatalf("unknown %.2f, known-zero %.2f", duplicates(unknown), duplicates(measured))
	}
	knownZero := unknown
	knownZero.PayoutUSD = 0
	knownZero.PayoutKnown = true
	missingPay := knownZero
	missingPay.PayoutKnown = false
	if Score(knownZero).Score >= Score(missingPay).Score {
		t.Fatal("documented zero reward was treated as missing reward")
	}
	sameDay := unknown
	sameDay.MedianDays = 0
	sameDay.SpeedKnown = true
	if speed(sameDay) != 1 {
		t.Fatal("known same-day response was treated as missing")
	}
}

func TestEvidenceScoreBoundAndFactorAgreement(t *testing.T) {
	for _, record := range [][2]int{{0, 0}, {100, 100}, {-1, 100}, {500, 1}, {-20, -30}} {
		in := base()
		in.ProgramValue = 100
		in.PayoutUSD = 1e9
		in.MedianDays = 0
		in.SpeedKnown = true
		in.DisclosuresKnown = true
		in.Disclosed365 = 0
		in.AddedAt = in.Now
		in.ValidReports = record[0]
		in.SubmittedTotal = record[1]
		score := Score(in)
		explained, factors := Explain(in)
		product := 100.0
		for _, f := range factors {
			product *= f.Effect
			if f.Effect < 0 || f.Effect > 1 {
				t.Fatalf("unbounded effect=%+v", f)
			}
		}
		if score.Score < 0 || score.Score > 100 || math.IsNaN(score.Score) || explained != score.Score || math.Abs(product-score.Score) > .051 {
			t.Fatalf("record=%v score=%v explained=%v product=%v", record, score.Score, explained, product)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		in := base()
		in.ProgramValue = bad
		in.PayoutUSD = bad
		in.MedianDays = bad
		in.DupRank = bad
		if score := Score(in).Score; math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 100 {
			t.Fatalf("invalid numeric input escaped: %v", score)
		}
	}
}

func TestEvidenceUnknownReadinessAndFutureDates(t *testing.T) {
	known := base()
	unknown := known
	unknown.AccessKnown = false
	review := known
	review.NeedsAccessReview = true
	if readiness(known) != 1 || readiness(unknown) != .85 || readiness(review) != .7 {
		t.Fatalf("readiness known=%.2f unknown=%.2f review=%.2f", readiness(known), readiness(unknown), readiness(review))
	}
	future := known
	future.AddedAt = future.Now.AddDate(0, 0, 1)
	if freshness(future) != .5 {
		t.Fatal("future date received a freshness boost")
	}
	result := Score(future)
	for _, f := range result.Factors {
		if f.Name == "freshness" && f.Known {
			t.Fatal("future date labelled observed freshness")
		}
	}
	for _, r := range result.Reasons {
		if r.Key == "target added %s days ago" {
			t.Fatal("future timestamp became added zero days ago")
		}
	}
	zero := known
	zero.ProgramValue = 0
	missing := zero
	missing.ProgramKnown = false
	if Score(zero).Score >= Score(missing).Score {
		t.Fatal("missing quality and measured zero quality are identical")
	}
}
