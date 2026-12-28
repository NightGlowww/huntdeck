package reports

import (
	"math"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

func TestReviewOutcomes(t *testing.T) {
	a, b, c := time.Unix(0, 0), time.Unix(7200, 0), time.Unix(10800, 0)
	no := analyseReviews(nil)
	if !math.IsNaN(no.OverturnRate) || no.ToReopen.N != 0 {
		t.Fatal("missing decisions treated as a zero")
	}
	rs := make([]store.MyReport, 7)
	for i := range rs {
		r := &rs[i]
		r.RejectionCategory = string(rune('A' + i))
		r.RetestStatus = "completed"
		r.RetestOutcome = "inconclusive"
		r.ProgramHandle = "example"
		r.Platform = "fake"
		r.Severity = "high"
		r.ClaimedSeverity = "high"
	}
	rs[0].FirstRejectedAt = &a
	rs[0].FirstReopenedAt = &b
	rs[0].FirstRejectedAgainAt = &c
	rs[0].ReopenedAt = &b
	rs[0].RejectedAgainAt = &c
	rs[0].RetestOutcome = "upheld"
	rs[1].RetestOutcome = "overturned"
	rs[2].RetestOutcome = "upheld"
	rs[0].DecidedSeverity = "low"
	g := analyseReviews(rs)
	if g.ToReopen.Mean != 2 || g.ToRepeat.Mean != 1 || g.FullCycle.Mean != 3 || g.FullCycle.N != 1 || len(g.Programs) != 1 || len(g.Programs[0].Reasons) != 5 || len(g.RepeatCategories) != 1 || g.Inconclusive != 4 || g.OverturnRate != 1.0/3 || len(g.Ratings) != 1 || g.Ratings[0].Count != 1 {
		t.Fatalf("review statistics: %+v", g)
	}
}
