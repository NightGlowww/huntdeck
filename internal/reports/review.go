package reports

import (
	"cmp"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

type RejectionCount struct {
	Category string `json:"category"`
	Reports  int    `json:"reports"`
}
type ProgramRejections struct {
	Platform string           `json:"platform"`
	Handle   string           `json:"handle"`
	Name     string           `json:"program"`
	Reasons  []RejectionCount `json:"top_reasons"`
}
type RatingPair struct {
	Claimed string `json:"claimed"`
	Decided string `json:"decided"`
	Count   int    `json:"reports"`
}
type ReviewStats struct {
	PostClosureActivity int                 `json:"post_closure_activity"`
	ProgramRequests     int                 `json:"program_requests"`
	Retested            int                 `json:"retested"`
	Reopened            int                 `json:"reopened"`
	Inferred            int                 `json:"inferred_reopenings"`
	RejectedAgain       int                 `json:"reopened_then_rejected"`
	Pending             int                 `json:"needs_retest"`
	Overturned          int                 `json:"overturned"`
	Upheld              int                 `json:"upheld"`
	Inconclusive        int                 `json:"inconclusive"`
	Verified            int                 `json:"verified"`
	NotReproduced       int                 `json:"not_reproduced"`
	Categories          []RejectionCount    `json:"rejection_categories"`
	RepeatCategories    []RejectionCount    `json:"repeat_rejection_categories"`
	Programs            []ProgramRejections `json:"programs"`
	Ratings             []RatingPair        `json:"rating_comparisons"`
}
type ReviewAnalysis struct {
	ReviewStats
	ToReopen, ToRepeat, FullCycle Stat
	OverturnRate, UpholdRate      float64
}

func reasonDistribution(freq map[string]int) []RejectionCount {
	out := make([]RejectionCount, 0, len(freq))
	for k, n := range freq {
		out = append(out, RejectionCount{k, n})
	}
	slices.SortFunc(out, func(a, b RejectionCount) int {
		return cmp.Or(cmp.Compare(b.Reports, a.Reports), cmp.Compare(a.Category, b.Category))
	})
	return out
}

// Each submitted report contributes at most once. Do not use its last known
// severity as a platform decision, or a failed reproduction as a decision
// to uphold a rejection. Only the explicit review outcomes enter the ratio.
func analyseReviews(rs []store.MyReport) ReviewAnalysis {
	var out ReviewAnalysis
	type projectKey struct{ platform, handle, name string }
	type ratingKey struct{ claimed, decided string }
	counts := map[projectKey]map[string]int{}
	cats, repeats := map[string]int{}, map[string]int{}
	pairs := map[ratingKey]int{}
	var first, second, cycle []float64
	for _, r := range rs {
		if r.Reopened() {
			out.Reopened++
		}
		if r.PostClosureAt != nil {
			out.PostClosureActivity++
		}
		if r.ReopenedSource == "program_request" {
			out.ProgramRequests++
		}
		if r.HasRetest {
			out.Retested++
		}
		if r.NeedsRetest() {
			out.Pending++
		}
		category := strings.TrimSpace(r.RejectionCategory)
		if r.ReopenedThenRejected() {
			out.RejectedAgain++
			repeats[category]++
		}
		if r.FirstRejectedAt != nil && r.FirstReopenedAt != nil && r.FirstReopenedAt.After(*r.FirstRejectedAt) {
			first = append(first, r.FirstReopenedAt.Sub(*r.FirstRejectedAt).Hours())
			if r.FirstRejectedAgainAt != nil && r.FirstRejectedAgainAt.After(*r.FirstReopenedAt) {
				second = append(second, r.FirstRejectedAgainAt.Sub(*r.FirstReopenedAt).Hours())
				cycle = append(cycle, r.FirstRejectedAgainAt.Sub(*r.FirstRejectedAt).Hours())
			}
		}
		if r.RetestStatus == "completed" {
			switch r.RetestOutcome {
			case "overturned":
				out.Overturned++
			case "upheld":
				out.Upheld++
			case "not_reproduced":
				out.NotReproduced++
			case "verified":
				out.Verified++
			default:
				out.Inconclusive++
			}
		}
		if SeverityRank(strings.ToLower(r.ClaimedSeverity)) > 0 && SeverityRank(strings.ToLower(r.DecidedSeverity)) > 0 {
			pairs[ratingKey{strings.ToLower(r.ClaimedSeverity), strings.ToLower(r.DecidedSeverity)}]++
		}
		if category == "" && r.RejectionReason == "" && r.FirstRejectedAt == nil && !strings.EqualFold(r.RawState, "rejected") && r.State != platform.ReportNotApplicable {
			continue
		}
		cats[category]++
		k := projectKey{r.Platform, r.ProgramHandle, r.ProgramName}
		if counts[k] == nil {
			counts[k] = map[string]int{}
		}
		counts[k][category]++
	}
	out.OverturnRate = rate(out.Overturned, out.Overturned+out.Upheld)
	out.UpholdRate = rate(out.Upheld, out.Overturned+out.Upheld)
	out.ToReopen, out.ToRepeat, out.FullCycle = stat(first), stat(second), stat(cycle)
	out.Categories = reasonDistribution(cats)
	out.RepeatCategories = reasonDistribution(repeats)
	out.Programs = []ProgramRejections{}
	for k, v := range counts {
		top := reasonDistribution(v)
		out.Programs = append(out.Programs, ProgramRejections{Platform: k.platform, Handle: k.handle, Name: k.name, Reasons: top[:min(len(top), 5)]})
	}
	slices.SortFunc(out.Programs, func(a, b ProgramRejections) int {
		return cmp.Or(cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Handle, b.Handle))
	})
	out.Ratings = []RatingPair{}
	for k, n := range pairs {
		out.Ratings = append(out.Ratings, RatingPair{k.claimed, k.decided, n})
	}
	slices.SortFunc(out.Ratings, func(a, b RatingPair) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Claimed, b.Claimed), cmp.Compare(a.Decided, b.Decided))
	})
	return out
}
