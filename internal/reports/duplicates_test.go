package reports

import (
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func dupOf(plat, submitted string, o *platform.ReportOriginal) store.MyReport {
	return store.MyReport{Platform: plat, State: platform.ReportDuplicate, SubmittedSeverity: submitted,
		SubmittedAt: time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC), Original: o}
}

func orig(sev, from string, daysBefore int) *platform.ReportOriginal {
	at := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC).AddDate(0, 0, -daysBefore)
	return &platform.ReportOriginal{Severity: sev, SeverityFrom: from, SubmittedAt: &at}
}

func withVRT(r store.MyReport, submitted, now string) store.MyReport {
	r.VRT = &platform.ReportVRT{Submitted: "A > B", SubmittedSeverity: submitted, Now: "A > C", NowSeverity: now}
	return r
}

func TestDuplicateOfURL(t *testing.T) {
	t.Parallel()
	const igURL = "https://app.intigriti.com/researcher/submissions/0f3c-acme/ACME-AAAA1111"
	for _, tc := range []struct {
		name string
		r    store.MyReport
		want string
	}{
		{"hackerone", store.MyReport{Platform: "hackerone", DuplicateOf: "4999"}, "https://hackerone.com/reports/4999"},
		{"hackerone, not a number", store.MyReport{Platform: "hackerone", DuplicateOf: "x/../y"}, ""},
		{"intigriti, same program", store.MyReport{Platform: "intigriti", URL: igURL, DuplicateOf: "ACME-ORIG0001"},
			"https://app.intigriti.com/researcher/submissions/0f3c-acme/ACME-ORIG0001"},
		{"intigriti, no address of its own", store.MyReport{Platform: "intigriti", DuplicateOf: "ACME-ORIG0001"}, ""},
		{"bugcrowd shows no ID", store.MyReport{Platform: "bugcrowd"}, ""},
		{"one of yours", store.MyReport{Platform: "intigriti", URL: igURL, DuplicateOf: "ACME-ORIG0001", OriginalURL: igURL}, igURL},
	} {
		if got := DuplicateOfURL(tc.r); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestOriginalVersus(t *testing.T) {
	t.Parallel()
	const p, b = platform.OriginalFromPlatform, platform.OriginalFromBugType
	for _, tc := range []struct {
		name string
		r    store.MyReport
		want string
	}{
		{"original lower", dupOf("hackerone", "critical", orig("high", p, 3)), OriginalLower},
		{"same", dupOf("bugcrowd", "high", orig("high", b, 3)), OriginalSame},
		{"original higher", dupOf("hackerone", "low", orig("medium", p, 3)), OriginalHigher},
		// None and N/A are their own answers, never "lower".
		{"original none", dupOf("hackerone", "high", orig("none", p, 3)), OriginalNone},
		{"original not rated", dupOf("hackerone", "high", orig("", p, 3)), OriginalNA},
		{"original's severity unknown", dupOf("bugcrowd", "high", orig("", "", 3)), ""},
		{"no original", dupOf("hackerone", "high", nil), ""},
		{"own severity unknown", dupOf("hackerone", "", orig("high", p, 3)), ""},
		// Bugcrowd: what the VRT entry submitted gives, over the severity
		// entered by hand.
		{"bugcrowd, VRT submitted", withVRT(dupOf("bugcrowd", "low", orig("high", b, 3)), "critical", "high"), OriginalLower},
		{"bugcrowd, VRT submitted unknown", withVRT(dupOf("bugcrowd", "low", orig("high", b, 3)), "", "high"), OriginalHigher},
		{"not a duplicate", store.MyReport{State: platform.ReportResolved, SubmittedSeverity: "high", Original: orig("low", p, 3)}, ""},
	} {
		if got := OriginalVersus(tc.r); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, tc := range []struct {
		was, now, want string
	}{{"critical", "high", VRTLowered}, {"low", "high", VRTRaised}, {"medium", "medium", VRTKept}, {"", "high", ""}, {"high", "", ""}} {
		if got := VRTChange(withVRT(store.MyReport{}, tc.was, tc.now)); got != tc.want {
			t.Errorf("VRT %q to %q: %q, want %q", tc.was, tc.now, got, tc.want)
		}
	}
	if got := VRTChange(store.MyReport{}); got != "" {
		t.Errorf("no VRT: %q", got)
	}
	if d := DaysBehind(dupOf("hackerone", "high", orig("high", p, 12))); d == nil || *d != 12 {
		t.Errorf("days behind %v, want 12", d)
	}
	if d := DaysBehind(dupOf("hackerone", "high", nil)); d != nil {
		t.Errorf("days behind without an original: %v", *d)
	}
}

func TestAnalyseOriginals(t *testing.T) {
	t.Parallel()
	const p, b = platform.OriginalFromPlatform, platform.OriginalFromBugType
	rs := []store.MyReport{
		dupOf("hackerone", "critical", orig("high", p, 2)),
		dupOf("hackerone", "critical", orig("none", p, 4)),
		dupOf("hackerone", "medium", orig("", p, 5)),
		dupOf("hackerone", "high", orig("high", p, 10)),
		dupOf("bugcrowd", "high", orig("critical", b, 30)),
		dupOf("bugcrowd", "", orig("medium", b, 1)),
		{Platform: "hackerone", State: platform.ReportResolved, SubmittedSeverity: "high"},
	}
	o := analyseOriginals(rs)
	if a := o.All; a.Duplicates != 6 || a.Lower != 1 || a.Same != 1 || a.Higher != 1 || a.None != 1 || a.NA != 1 || a.Unknown != 1 ||
		a.Known() != 5 || a.DaysBehind.N != 6 || a.DaysBehind.Median != 4.5 {
		t.Errorf("all: %+v", a)
	}
	if len(o.Platforms) != 2 || o.Platforms[0].Key != "hackerone" || o.Platforms[0].Duplicates != 4 || o.Platforms[1].Higher != 1 {
		t.Errorf("platforms: %+v", o.Platforms)
	}
	if len(o.Severities) != 4 || o.Severities[0].Key != "critical" || o.Severities[0].Lower != 1 || o.Severities[0].None != 1 ||
		o.Severities[1].Key != "high" || o.Severities[2].Key != "medium" || o.Severities[2].NA != 1 ||
		o.Severities[3].Key != "" || o.Severities[3].Unknown != 1 {
		t.Errorf("by severity submitted: %+v", o.Severities)
	}
}
