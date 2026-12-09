package huntqueue

import (
	"math"
	"slices"
	"testing"
)

// TestHandoffReasonSaysWhatTheScannerSaid pins the queue's first reason: a
// handed-over target used to say only "already handed to the scanner", which
// reads the same whether the scan finished, is running, or failed. The reader
// decides what to hunt from this line, so it carries the scanner's answer.
func TestHandoffReasonSaysWhatTheScannerSaid(t *testing.T) {
	cases := []struct {
		state string
		want  string
	}{
		{"done", "already scanned: the scanner finished it"},
		{"failed", "the scanner failed on it: hand it over again"},
		{"gone", "the scanner no longer has it: hand it over again"},
		{"running", "the scanner is on it now"},
		{"queued", "the scanner is on it now"},
		{"", "already handed to the scanner"},
	}
	for _, c := range cases {
		got := reasons(Inputs{HandedOff: true, ScanState: c.state})
		if len(got) == 0 {
			t.Fatalf("%q: no reasons", c.state)
		}
		if got[0].Key != c.want {
			t.Errorf("state %q: first reason = %q, want %q", c.state, got[0].Key, c.want)
		}
	}
	// Not handed over: the reason must not appear at all.
	for _, r := range reasons(Inputs{ScanState: "done"}) {
		if r.Key == "already scanned: the scanner finished it" {
			t.Error("a target that was never handed over says it was scanned")
		}
	}
}

func TestSpecificAccessRequirementReasonsAndReadiness(t *testing.T) {
	hasReason := func(rs []Reason, key string, args ...string) bool {
		return slices.ContainsFunc(rs, func(r Reason) bool {
			return r.Key == key && slices.Equal(r.Args, args)
		})
	}

	in := base()
	in.NeedsAccessReview = true
	in.ReqIDVerified = true
	in.ReqApplication = true
	in.ReqEEA = true
	in.ReqCleared = true
	in.ReqMinSignal = 5.5
	in.DisclosuresKnown = false

	res := Score(in)
	if got := readiness(in); math.Abs(got-0.15) > 1e-12 {
		t.Fatalf("readiness with specific reqs = %v, want 0.15", got)
	}
	// Specific reqs alone without NeedsAccessReview also lower readiness identically.
	inNoReview := in
	inNoReview.NeedsAccessReview = false
	if got := readiness(inNoReview); math.Abs(got-0.15) > 1e-12 {
		t.Fatalf("readiness without NeedsAccessReview = %v, want 0.15", got)
	}

	for _, want := range []struct {
		key  string
		args []string
	}{
		{"identity verification required", nil},
		{"application required before testing", nil},
		{"EEA residency required", nil},
		{"background check required", nil},
		{"minimum signal %s required", []string{"5.5"}},
		{"disclosure coverage is incomplete: absence is not low competition", nil},
	} {
		if !hasReason(res.Reasons, want.key, want.args...) {
			t.Errorf("missing reason %q %v in %+v", want.key, want.args, res.Reasons)
		}
	}
	for _, generic := range []string{
		"check the program's access requirements before testing",
		"access requirements are unknown: check the program first",
		"no additional access requirements are recorded",
	} {
		if hasReason(res.Reasons, generic) {
			t.Errorf("unexpected generic fallback %q alongside specific reqs", generic)
		}
	}

	// Whole-number signal formats without trailing decimal zeros.
	whole := base()
	whole.ReqMinSignal = 3
	if rs := Score(whole).Reasons; !hasReason(rs, "minimum signal %s required", "3") {
		t.Errorf("whole signal formatting = %+v", rs)
	}

	// NoAutomation + specific requirements emit both.
	combo := base()
	combo.NoAutomation = true
	combo.NeedsCreds = true
	combo.ReqIDVerified = true
	comboReasons := Score(combo).Reasons
	for _, k := range []string{"automation banned: hand testing only", "credentials have to be requested", "identity verification required"} {
		if !hasReason(comboReasons, k) {
			t.Errorf("combo missing %q in %+v", k, comboReasons)
		}
	}

	// Fallback cases when no specific requirements, NoAutomation, or NeedsCreds are set.
	reviewOnly := base()
	reviewOnly.NeedsAccessReview = true
	if rs := Score(reviewOnly).Reasons; !hasReason(rs, "check the program's access requirements before testing") {
		t.Errorf("review fallback = %+v", rs)
	}

	unknownAccess := base()
	unknownAccess.AccessKnown = false
	if rs := Score(unknownAccess).Reasons; !hasReason(rs, "access requirements are unknown: check the program first") {
		t.Errorf("unknown fallback = %+v", rs)
	}

	clearAccess := base()
	if rs := Score(clearAccess).Reasons; !hasReason(rs, "no additional access requirements are recorded") {
		t.Errorf("clear fallback = %+v", rs)
	}
}
