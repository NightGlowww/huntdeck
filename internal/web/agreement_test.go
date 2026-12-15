package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Triage and your severity: every row's share is of all the decided
// reports in it, so not applicable and out of scope have one too; the
// "changed" and "unrated" rows show only when there are such reports.
func TestAgreementShares(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC)
	for _, r := range []struct{ state, sub, sev string }{
		{platform.ReportResolved, "high", "high"},
		{platform.ReportResolved, "high", "medium"},
		{platform.ReportDuplicate, "medium", "medium"},
		{platform.ReportNotApplicable, "high", "high"},
	} {
		if _, err := e.store.AddManualReport(ctx, store.ReportInput{Platform: "hackenproof", ProgramName: "Acme", Title: "Bug",
			State: r.state, SubmittedSeverity: r.sub, Severity: r.sev, SubmittedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	_, body := e.do(e.client(), "GET", "/reports/analytics?range=all", nil, nil)
	for _, tc := range []struct {
		want string
		in   bool
	}{
		{`Kept as submitted</th><td class="num">2</td><td class="num muted">50%`, true},
		{`Lowered by triage</th><td class="num">1</td><td class="num muted">25%`, true},
		{`Not comparable (NA/OOS)</th><td class="num">1</td><td class="num muted">25%`, true},
		{`class="a-na"`, true},
		{"Changed, from what not known", false},
		{"Not comparable (unrated)", false},
	} {
		if got := strings.Contains(body, tc.want); got != tc.in {
			t.Errorf("page has %q: %v, want %v", tc.want, got, tc.in)
		}
	}
}
