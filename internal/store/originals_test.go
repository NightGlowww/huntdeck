package store

import (
	"context"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// A duplicate keeps what the platform showed about its original, and
// keeps it when a later read says nothing more (Original nil).
func TestReportOriginals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	cvss := 9.1
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	dup := platform.Report{Key: "d1", ProgramName: "Acme", Title: "Dup", State: platform.ReportDuplicate, SubmittedAt: reportAt(1),
		Detailed: true, Marker: "m1", DuplicateOf: "4999", Original: &platform.ReportOriginal{Severity: platform.SeverityCritical,
			SeverityFrom: platform.OriginalFromPlatform, CVSS: &cvss, SubmittedAt: &at, State: platform.ReportAccepted}}
	plain := platform.Report{Key: "p1", ProgramName: "Acme", Title: "Plain", State: platform.ReportNew, SubmittedAt: reportAt(2)}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{dup, plain}); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		rs, err := st.MyReports(ctx, ReportFilter{})
		if err != nil || len(rs) != 2 {
			t.Fatalf("%s: %v %v", when, len(rs), err)
		}
		for _, r := range rs {
			switch r.Key {
			case "d1":
				o := r.Original
				if r.DuplicateOf != "4999" || o == nil || o.Severity != platform.SeverityCritical || o.SeverityFrom != platform.OriginalFromPlatform ||
					o.CVSS == nil || *o.CVSS != 9.1 || o.SubmittedAt == nil || !o.SubmittedAt.Equal(at) || o.State != platform.ReportAccepted {
					t.Errorf("%s: duplicate of %q, original %+v", when, r.DuplicateOf, o)
				}
			case "p1":
				if r.Original != nil {
					t.Errorf("%s: a report that isn't a duplicate has an original: %+v", when, r.Original)
				}
			}
		}
	}
	check("first read")
	dup.Original, dup.Marker = nil, "m2"
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{dup}); err != nil {
		t.Fatal(err)
	}
	check("read again without the original")
}

// A duplicate of the user's own report takes its original from that
// report as it stands (severity, state, date, earnings, address), also
// when only the duplicate is asked for; a Bugcrowd VRT is kept.
func TestOwnOriginal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	cvss := 8.2
	mine := platform.Report{Key: "o1", ProgramName: "Acme", Title: "Mine first", URL: "https://example.com/r/o1", State: platform.ReportResolved,
		Severity: platform.SeverityHigh, CVSS: &cvss, SubmittedAt: reportAt(1), Detailed: true, PaymentsKnown: true, Marker: "m",
		Payments: []platform.ReportPayment{{Ref: "a", Kind: "bounty", Amount: 500, Currency: "USD", AwardedAt: reportAt(3)},
			{Ref: "b", Kind: "bonus", Amount: 100, Currency: "USD", AwardedAt: reportAt(4)}}}
	dup := platform.Report{Key: "d2", ProgramName: "Acme", Title: "Mine again", State: platform.ReportDuplicate, SubmittedAt: reportAt(5),
		Detailed: true, Marker: "m", DuplicateOf: "o1", Original: &platform.ReportOriginal{Severity: platform.SeverityLow, SeverityFrom: platform.OriginalFromPlatform},
		VRT: &platform.ReportVRT{Submitted: "A > B", SubmittedSeverity: platform.SeverityCritical, Now: "A > C", NowSeverity: platform.SeverityHigh}}
	if _, err := st.SaveReports(ctx, "intigriti", []platform.Report{mine, dup}); err != nil {
		t.Fatal(err)
	}
	all, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(all) != 2 {
		t.Fatalf("%d %v", len(all), err)
	}
	var origID, dupID int64
	for _, r := range all {
		if r.Key == "o1" {
			origID = r.ID
		} else {
			dupID = r.ID
		}
	}
	for _, f := range []ReportFilter{{}, {IDs: []int64{dupID}}} {
		rs, err := st.MyReports(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			if r.Key != "d2" {
				if r.Original != nil || r.OriginalID != nil {
					t.Errorf("the original has an original: %+v", r.Original)
				}
				continue
			}
			o := r.Original
			if r.OriginalID == nil || *r.OriginalID != origID || r.OriginalURL != "https://example.com/r/o1" || o == nil ||
				o.SeverityFrom != platform.OriginalFromOwn || o.Severity != platform.SeverityHigh || o.CVSS == nil || *o.CVSS != 8.2 ||
				o.State != platform.ReportResolved || o.SubmittedAt == nil || !o.SubmittedAt.Equal(reportAt(1)) ||
				o.Bounty == nil || *o.Bounty != 600 || o.BountyCurrency != "USD" {
				t.Errorf("filter %+v: own original %v %q %+v", f, r.OriginalID, r.OriginalURL, o)
			}
			if v := r.VRT; v == nil || v.Submitted != "A > B" || v.SubmittedSeverity != platform.SeverityCritical || v.Now != "A > C" ||
				v.NowSeverity != platform.SeverityHigh {
				t.Errorf("VRT %+v", r.VRT)
			}
		}
	}
}
