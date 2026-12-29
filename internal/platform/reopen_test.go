package platform

import (
	"testing"
	"time"
)

func TestReopenSignalThreshold(t *testing.T) {
	at := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	terminal := ReportEvent{At: at, Kind: EventState, To: "rejected"}
	next := ReportEvent{At: at.Add(6 * time.Second), Kind: EventCommentProgram, AuthorRole: EventRoleTriage, Body: "message"}
	later := ReportEvent{At: at.Add(2 * time.Hour), Kind: EventState, To: "rejected"}
	d := DecisionHistory([]ReportEvent{terminal, next, later})
	if d.ReopenedAt != nil || d.RejectedAgainAt != nil || d.FirstReopenedAt != nil {
		t.Error("ordinary message generated a decision cycle")
	}
	next.Body = "Could you provide additional information about the affected version?"
	d = DecisionHistory([]ReportEvent{terminal, next, later})
	if d.ReopenedAt == nil || d.RejectedAgainAt == nil || d.ReopenedSource != "program_request" {
		t.Error("explicit follow-up request not distinguished from an ordinary reply")
	}
	for _, state := range []string{"duplicate", "spam", "unresolved (duplicate)"} {
		terminal.To = state
		if DecisionHistory([]ReportEvent{terminal, next}).ReopenedAt != nil {
			t.Errorf("reply following %s counted as a reopening", state)
		}
	}
}

func TestOnlySpecificPublicRequestsCount(t *testing.T) {
	at := time.Date(2026, 3, 3, 12, 0, 0, 0, time.UTC)
	closeEvent := ReportEvent{At: at, Kind: EventState, To: "rejected"}
	for _, tc := range []struct {
		body, kind, role, from string
		want                   bool
	}{
		{"Please send a screenshot of the version.", EventCommentProgram, EventRoleProgram, "", true},
		{"谢谢。请补充相关版本信息。", EventCommentProgram, EventRoleTriage, "", true},
		{"Could you share more details?", EventCommentProgram, EventRoleStaff, "", true},
		{"Please provide the logs.", EventCommentYou, EventRoleYou, "", false},
		{"Please send a screenshot.", EventCommentProgram, EventRoleBot, "", false},
		{"Please provide the logs.", EventCommentProgram, EventRoleTriage, CommentAutomated, false},
		{"Please submit a new report with more details.", EventCommentProgram, EventRoleTriage, "", false},
		{"> Please send the log.\nThanks!", EventCommentProgram, EventRoleStaff, "", false},
		{"If needed, please send the logs.", EventCommentProgram, EventRoleStaff, "", false},
		{"Thanks for the report", EventCommentProgram, EventRoleProgram, "", false},
		{"message", EventCommentProgram, EventRoleTriage, "", false},
		{"", EventCommentProgram, EventRoleTriage, "", false},
	} {
		e := ReportEvent{At: at.Add(7 * time.Second), Kind: tc.kind, AuthorRole: tc.role, Body: tc.body, From: tc.from}
		d := DecisionHistory([]ReportEvent{e, closeEvent})
		if (d.ReopenedAt != nil) != tc.want || (d.PostClosureAt != nil) == tc.want {
			t.Errorf("classification for %q: %+v", tc.body, d)
		}
	}
}
