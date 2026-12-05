package bugcrowd

import (
	"strings"
	"testing"
)

// The caps live in an attribute, so every quote arrives escaped and the object
// is nested: a plain regex on the raw page finds nothing usable. This is the
// shape measured from Bugcrowd own page on 2026-11-20.
func TestParseSubmissionCaps(t *testing.T) {
	page := `<div data-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;acceptance_rate&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:4,&quot;weeklyNextSlotAt&quot;:null,&quot;atCap&quot;:false,&quot;acceptanceRate&quot;:0.0,&quot;rateWindow&quot;:&quot;ninety_day&quot;,&quot;evaluationWindowDays&quot;:90,&quot;evaluatedCount&quot;:15,&quot;minEvaluated&quot;:5,&quot;policyVersion&quot;:3,&quot;threshold&quot;:50.0,&quot;earliestLiftAt&quot;:&quot;2026-10-15T05:17:23Z&quot;,&quot;openLimit&quot;:null},&quot;other&quot;:1}"></div>`
	caps, err := ParseSubmissionCaps(page)
	if err != nil {
		t.Fatal(err)
	}
	if caps.WeeklyCap != 6 || caps.WeeklyRemaining != 4 || caps.AtCap {
		t.Fatalf("caps = %+v", caps)
	}
	if caps.Threshold != 50 || caps.EvaluatedCount != 15 || caps.WindowDays != 90 {
		t.Fatalf("policy = %+v", caps)
	}
	if caps.EarliestLiftAt != "2026-10-15T05:17:23Z" {
		t.Fatalf("earliestLiftAt = %q", caps.EarliestLiftAt)
	}
	if caps.WeeklyNextSlotAt != "" || caps.OpenLimit != nil {
		t.Fatalf("expected empty weeklyNextSlotAt and nil openLimit, got %q / %v", caps.WeeklyNextSlotAt, caps.OpenLimit)
	}

	pageWithSlot := `<div data-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;weekly_limit&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:0,&quot;weeklyNextSlotAt&quot;:&quot;2026-10-16T12:00:00Z&quot;,&quot;atCap&quot;:true,&quot;acceptanceRate&quot;:80.0,&quot;evaluationWindowDays&quot;:90,&quot;evaluatedCount&quot;:10,&quot;minEvaluated&quot;:5,&quot;threshold&quot;:50.0,&quot;earliestLiftAt&quot;:&quot;2026-10-16T12:00:00Z&quot;,&quot;openLimit&quot;:3}}"></div>`
	caps2, err := ParseSubmissionCaps(pageWithSlot)
	if err != nil {
		t.Fatal(err)
	}
	if caps2.WeeklyNextSlotAt != "2026-10-16T12:00:00Z" {
		t.Fatalf("weeklyNextSlotAt = %q, want 2026-10-16T12:00:00Z", caps2.WeeklyNextSlotAt)
	}
	if caps2.OpenLimit == nil || *caps2.OpenLimit != 3 {
		t.Fatalf("openLimit = %v, want 3", caps2.OpenLimit)
	}
	if caps2.EarliestLiftAt != "2026-10-16T12:00:00Z" {
		t.Fatalf("earliestLiftAt = %q, want 2026-10-16T12:00:00Z", caps2.EarliestLiftAt)
	}
}

// A page without the object is an error, not a zero-valued answer an operator
// would read as "no submissions left".
func TestParseSubmissionCapsWithoutTheObject(t *testing.T) {
	if _, err := ParseSubmissionCaps(`<html><body>nothing here</body></html>`); err == nil {
		t.Fatal("a page without the caps parsed as one")
	} else if !strings.Contains(err.Error(), "submissionThrottleCaps") {
		t.Fatalf("the error does not say what was missing: %v", err)
	}
}

func TestParseSubmissionCapsRejectsNullEmptyAndNonObject(t *testing.T) {
	cases := []struct {
		name string
		page string
	}{
		{
			name: "null followed by another object",
			page: `<div data-props="{&quot;submissionThrottleCaps&quot;:null,&quot;other&quot;:{&quot;foo&quot;:&quot;bar&quot;}}"></div>`,
		},
		{
			name: "empty object",
			page: `<div data-props="{&quot;submissionThrottleCaps&quot;:{},&quot;other&quot;:1}"></div>`,
		},
		{
			name: "boolean followed by object with weeklyCap",
			page: `<div data-props="{&quot;submissionThrottleCaps&quot;:false,&quot;next&quot;:{&quot;weeklyCap&quot;:6}}"></div>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caps, err := ParseSubmissionCaps(tc.page)
			if err == nil {
				t.Fatalf("expected error for %s, got %+v", tc.name, caps)
			}
		})
	}
}

func TestParseSubmissionCapsHandlesBraceInReasonString(t *testing.T) {
	page := `<div data-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;limit } reached&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:2,&quot;atCap&quot;:false,&quot;acceptanceRate&quot;:75.0,&quot;threshold&quot;:50.0,&quot;evaluatedCount&quot;:8,&quot;minEvaluated&quot;:5,&quot;evaluationWindowDays&quot;:90}}"></div>`
	caps, err := ParseSubmissionCaps(page)
	if err != nil {
		t.Fatalf("ParseSubmissionCaps: %v", err)
	}
	if caps.Reason != "limit } reached" || caps.WeeklyCap != 6 || caps.WeeklyRemaining != 2 {
		t.Fatalf("unexpected caps = %+v", caps)
	}
}
