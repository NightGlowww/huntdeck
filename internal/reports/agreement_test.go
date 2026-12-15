package reports

import (
	"testing"

	"github.com/mdpsec/huntdeck/internal/store"
)

func TestAgreementOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, state, sub, cur string
		changed               bool
		want                  string
	}{
		{"kept", "resolved", "high", "high", false, "match"},
		{"raised", "resolved", "medium", "high", false, "upgraded"},
		{"lowered", "duplicate", "critical", "high", false, "downgraded"},
		{"changed from unknown", "accepted", "", "low", true, "changed"},
		{"nothing submitted", "resolved", "", "low", false, ""},
		{"unrated", "duplicate", "high", "", false, ""},
		// Informative is a rating of None, whatever severity is left on it.
		{"informative keeps its severity", "informative", "high", "high", false, "downgraded"},
		{"informative unrated", "informative", "high", "", false, "downgraded"},
		{"informative submitted as none", "informative", "none", "", false, "match"},
		{"informative, nothing submitted", "informative", "", "high", false, ""},
		{"informative, changed from unknown", "informative", "", "high", true, "changed"},
		// Not applicable, out of scope and spam aren't ratings, whatever they show.
		{"not applicable unrated", "not_applicable", "high", "", false, ""},
		{"out of scope unrated", "out_of_scope", "medium", "", false, ""},
		{"not applicable keeps its severity", "not_applicable", "high", "high", false, ""},
		{"out of scope lowered", "out_of_scope", "high", "low", false, ""},
		{"spam", "spam", "high", "none", false, ""},
	} {
		r := store.MyReport{State: tc.state, SubmittedSeverity: tc.sub, Severity: tc.cur, SeverityChanged: tc.changed}
		if got := AgreementOf(r); got != tc.want {
			t.Errorf("%s: AgreementOf = %q, want %q", tc.name, got, tc.want)
		}
	}
}
