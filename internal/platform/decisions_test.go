package platform

import (
	"testing"
	"time"
)

func TestDecisionEvidence(t *testing.T) {
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t2.Add(time.Hour)
	rejection := ReportEvent{At: t1, Kind: EventState, From: "new", To: "rejected", Origin: "status_history"}
	later := ReportEvent{At: t3, Kind: EventState, To: "rejected", Origin: "platform_page"}
	reopen := ReportEvent{At: t2, Kind: EventState, From: "Rejected", To: "In analysis"}
	comment := ReportEvent{At: t2, Kind: EventCommentProgram}
	for _, tc := range []struct {
		name   string
		events []ReportEvent
		source string
		again  bool
	}{
		{"duplicates", []ReportEvent{rejection, later}, "", false},
		{"post-decision comment", []ReportEvent{rejection, comment}, "", false},
		{"assignment", []ReportEvent{rejection, {At: t2, Kind: EventAssignment}}, "", false},
		{"unknown transition", []ReportEvent{rejection, {At: t2, Kind: EventState}, later}, "", false},
		{"no preceding rejection", []ReportEvent{{At: t1, Kind: EventState, To: "resolved"}, comment, later}, "", false},
		{"same time", []ReportEvent{rejection, {At: t1, Kind: EventCommentProgram}, later}, "", false},
		{"ordered by time", []ReportEvent{later, reopen, rejection}, "platform", true},
		{"activity then decision", []ReportEvent{rejection, comment, later}, "", false},
		{"payment", []ReportEvent{rejection, {At: t2, Kind: EventBounty}}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DecisionHistory(tc.events)
			if d.ReopenedSource != tc.source || (d.RejectedAgainAt != nil) != tc.again || (d.ReopenedAt != nil) != (tc.source != "") {
				t.Fatalf("%+v", d)
			}
			if tc.again && (d.LastDecisionAt == nil || !d.LastDecisionAt.Equal(t3) || d.DecisionSource != "platform_page" || d.FirstRejectedAgainAt == nil || !d.FirstRejectedAgainAt.Equal(t3)) {
				t.Fatalf("wrong decision: %+v", d)
			}
		})
	}
}

func TestCompletedRejectionCycleSurvivesLaterActivity(t *testing.T) {
	now := time.Now()
	d := DecisionHistory([]ReportEvent{
		{Kind: EventState, To: "rejected", At: now},
		{Kind: EventState, From: "rejected", To: "in analysis", At: now.Add(time.Hour)},
		{Kind: EventState, To: "rejected", At: now.Add(2 * time.Hour)},
		{Kind: EventCommentProgram, At: now.Add(3 * time.Hour)},
	})
	if d.RejectedAgainAt == nil || !d.RejectedAgainAt.Equal(now.Add(2*time.Hour)) || d.ReopenedSource != "platform" || !d.ReopenedAt.Equal(now.Add(time.Hour)) || d.PostClosureAt == nil || !d.PostClosureAt.Equal(now.Add(3*time.Hour)) {
		t.Fatal("later activity hid a completed cycle")
	}
}
