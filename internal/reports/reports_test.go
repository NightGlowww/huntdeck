package reports

import (
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A HackerOne report's state reads as HackerOne names it; other platforms',
// and one the user set by hand, have the shared name.
func TestPlatformLabel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ platform, state, raw, want string }{
		{"hackerone", platform.ReportTriaged, "pending-program-review", "Pending program review"},
		{"hackerone", platform.ReportAccepted, "triaged", "Triaged"},
		{"hackerone", platform.ReportNew, "needs-more-info", "Needs more info"},
		{"hackerone", platform.ReportResolved, "retesting", "Retesting"},
		{"hackerone", platform.ReportResolved, "resolved", "Resolved"},
		{"hackerone", platform.ReportResolved, "pending-program-review", "Resolved"}, // set by hand
		{"hackerone", platform.ReportAccepted, "", "Accepted"},                       // added by hand
		{"bugcrowd", platform.ReportTriaged, "triaged", "Triaged"},
		{"bugcrowd", platform.ReportAccepted, "unresolved", "Accepted"},
	} {
		if got := PlatformLabel(tt.platform, tt.state, tt.raw); got != tt.want {
			t.Errorf("%s %s (%s): %q, want %q", tt.platform, tt.state, tt.raw, got, tt.want)
		}
	}
	for state, want := range map[string]string{platform.ReportTriaged: "Pending program review", platform.ReportAccepted: "Triaged",
		platform.ReportNew: "New", "": ""} {
		if got := OriginalLabel(store.MyReport{Platform: "hackerone", Original: &platform.ReportOriginal{State: state}}); got != want {
			t.Errorf("original %q: %q, want %q", state, got, want)
		}
	}
}
