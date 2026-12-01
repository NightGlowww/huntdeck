package syncer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestDisclosedReportsAreKeptPerProgram(t *testing.T) {
	e := newEnv(t)
	e.seed()
	start := e.clock
	day := func(n int) time.Time { return start.Add(time.Duration(-n) * 24 * time.Hour) }
	e.fake.SetDisclosures(
		disclosure("1", "acme", "high", "XSS", day(1), 500),
		disclosure("2", "acme", "high", "XSS", day(40), 0),
		disclosure("3", "acme", "critical", "SSRF", day(90), 5000),
		disclosure("4", "acme", "low", "XSS", day(200), 0),
		disclosure("5", "acme", "", "", day(400), 0),
		disclosure("6", "globex", "medium", "IDOR", day(3), 250),
		disclosure("7", "stranger", "high", "XSS", day(2), 0), // not a known program
	)
	run := e.poll(ModeFull, 0)
	if run.DisclosuresNew != 6 || run.Status != store.RunOK {
		t.Fatalf("first poll: new=%d status=%s err=%s", run.DisclosuresNew, run.Status, run.Error)
	}
	asks := e.fake.DisclosureRequests()
	if got := strings.Join(asks, ","); got != "*,*,acme,acme,acme,globex" {
		t.Errorf("requests = %s; want two feed pages then each program's history", got)
	}

	ctx := context.Background()
	acme, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	list, sum, err := e.store.ProgramDisclosures(ctx, acme.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].ReportID != "1" || list[0].URL != "https://platform.example/reports/1" || list[0].Reporter != "hunter1" {
		t.Errorf("newest three: %+v", list)
	}
	got := fmt.Sprintf("total=%d sev=%v weak=%v paid=%d bounties=%.0f latest=%v", sum.Total, sum.BySeverity, sum.Weaknesses,
		sum.Paid, sum.Bounties, sum.Latest.Equal(day(1)))
	want := "total=5 sev=[{critical 1} {high 2} {low 1} { 1}] weak=[{XSS 3} {SSRF 1}] paid=2 bounties=5500 latest=true"
	if got != want {
		t.Errorf("summary:\n got %s\nwant %s", got, want)
	}
	progs, _, err := e.store.Programs(ctx, store.ProgramFilter{Sort: "disclosed"})
	if err != nil || len(progs) != 2 || progs[0].Handle != "acme" || progs[0].Disclosed != 5 || progs[1].Disclosed != 1 {
		t.Errorf("programs by disclosed: %+v %v", progs, err)
	}

	// Later polls read only the feed, back to where the last one stopped.
	e.fake.SetDisclosures(append([]platform.Disclosure{disclosure("8", "globex", "high", "IDOR", e.clock, 0)},
		disclosure("1", "acme", "high", "XSS", day(1), 500), disclosure("6", "globex", "medium", "IDOR", day(3), 250))...)
	before := len(e.fake.DisclosureRequests())
	run = e.poll(ModeQuick, 0)
	if run.DisclosuresNew != 1 {
		t.Errorf("quick poll: new=%d, want 1", run.DisclosuresNew)
	}
	if got := e.fake.DisclosureRequests()[before:]; strings.Join(got, ",") != "*,*" {
		t.Errorf("quick poll requests = %v; want the feed only", got)
	}
	g, _ := e.store.Program(ctx, "fake", "globex")
	if _, sum, _ := e.store.ProgramDisclosures(ctx, g.ID, 10); sum.Total != 2 {
		t.Errorf("globex has %d disclosures, want 2", sum.Total)
	}
}

func TestDisclosureFailureDoesNotFailThePoll(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.fake.FailDisclosures(errors.New("hacktivity down"))
	run := e.poll(ModeFull, 0)
	if run.Status != store.RunOK || !strings.Contains(run.Error, "hacktivity down") {
		t.Errorf("status=%s error=%q; want ok with the error reported", run.Status, run.Error)
	}
	// Nothing was marked as having its history, so the next full poll retries.
	e.fake.FailDisclosures(nil)
	e.fake.SetDisclosures(disclosure("1", "acme", "low", "XSS", e.clock, 0))
	if run = e.poll(ModeFull, 0); run.DisclosuresNew != 1 {
		t.Errorf("retry: new=%d, want 1", run.DisclosuresNew)
	}
}

func TestResolutionsKeepEarliestDateAndBackfillOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	day := func(n int) time.Time { return e.clock.Add(time.Duration(n) * 24 * time.Hour) }
	sub := func(n int) *time.Time { v := day(n); return &v }
	e.fake.SetResolutions(
		platform.Resolution{ID: "11", ProgramHandle: "acme", SubmittedAt: sub(-30), ActivityAt: day(-10), Action: platform.ActionResolved},
		platform.Resolution{ID: "12", ProgramHandle: "acme", SubmittedAt: sub(-200), ActivityAt: day(-100), Action: platform.ActionResolved},
		platform.Resolution{ID: "13", ProgramHandle: "globex", SubmittedAt: sub(-9), ActivityAt: day(-5), Action: platform.ActionBounty, Bounty: ptr(500.0)},
		platform.Resolution{ID: "14", ProgramHandle: "unknown", ActivityAt: day(-1), Action: platform.ActionResolved},
	)
	run := e.poll(ModeFull, 0)
	if run.ResolutionsNew != 3 {
		t.Errorf("first full poll stored %d resolutions, want 3 (the unknown program's skipped)", run.ResolutionsNew)
	}
	asks := strings.Join(e.fake.ResolutionRequests(), ",")
	if asks != "*,*,acme,acme,globex" {
		t.Errorf("requests = %s; want two feed pages, then each program's history (acme fills a page)", asks)
	}

	// Report 11 later gets a bounty: its resolution date stays, the bounty is added.
	e.clock = day(1)
	e.fake.SetResolutions(platform.Resolution{ID: "11", ProgramHandle: "acme", SubmittedAt: sub(-31), ActivityAt: day(-1), Action: platform.ActionBounty, Bounty: ptr(1000.0)})
	run = e.poll(ModeFull, 0)
	if run.ResolutionsNew != 0 {
		t.Errorf("second poll stored %d new", run.ResolutionsNew)
	}
	if got := strings.Join(e.fake.ResolutionRequests(), ","); got != asks+",*" {
		t.Errorf("requests after the second poll = %s; history is fetched once", got)
	}
	acme, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := e.store.ProgramResolutions(ctx, acme.ID, e.clock, 12)
	if err != nil {
		t.Fatal(err)
	}
	// 11: submitted day -30, resolved day -10 → 20 days, in the last 90; 12 falls in the 90 before.
	if sum.Total != 2 || sum.Last90d != 1 || sum.Prev90d != 1 || sum.Median90d == nil || *sum.Median90d != 20 ||
		sum.MedianPrev == nil || *sum.MedianPrev != 100 || sum.Bounties90d != 1000 || sum.WithBounty != 1 || sum.HistoryFetch == nil {
		t.Errorf("summary = %+v", sum)
	}
	var months, submitted int
	for _, m := range sum.Months {
		months += m.Resolved
		submitted += m.Submitted
	}
	if len(sum.Months) != 12 || months != 2 || submitted != 2 {
		t.Errorf("months = %+v", sum.Months)
	}
}

func TestAcceptedReportsBackfillThenWeeklyRefresh(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	start := e.clock
	day := func(n int) time.Time { return start.Add(time.Duration(n) * 24 * time.Hour) }
	at := func(n int) *time.Time { v := day(n); return &v }
	since := day(-182)
	poll := func(mode string) store.Run {
		t.Helper()
		e.clock = e.clock.Add(time.Minute)
		run, err := e.sync.Poll(ctx, fake.Accepting{Platform: e.fake}, Options{Mode: mode, Trigger: "manual"})
		if err != nil {
			t.Fatalf("Poll: %v", err)
		}
		return run
	}
	reports := []platform.AcceptedReport{
		{ID: "a1", ProgramHandle: "acme", SubmittedAt: at(-6), AcceptedAt: day(-2), Priority: 3},
		{ID: "a2", ProgramHandle: "acme", SubmittedAt: at(-45), AcceptedAt: day(-40), ResolvedAt: at(-5), Priority: 1, Bounty: ptr(900.0)},
		{ID: "a3", ProgramHandle: "globex", AcceptedAt: day(-100), Priority: 4},
		{ID: "a4", ProgramHandle: "unknown", AcceptedAt: day(-1)},
	}
	e.fake.SetAccepted(since, reports...)
	run := poll(ModeFull)
	if run.AcceptedNew != 3 {
		t.Errorf("first full poll stored %d accepted reports, want 3 (the unknown program's skipped)", run.AcceptedNew)
	}
	asks := strings.Join(e.fake.AcceptedRequests(), ",")
	if asks != "*,*,*,acme,acme,globex" {
		t.Errorf("requests = %s; want the feed, then each program's own", asks)
	}
	acme, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	globex, err := e.store.Program(ctx, "fake", "globex")
	if err != nil {
		t.Fatal(err)
	}
	openOf := func(id int64) int {
		t.Helper()
		sum, err := e.store.ProgramAccepted(ctx, id, e.clock, 12)
		if err != nil {
			t.Fatal(err)
		}
		return sum.Open
	}

	// The next day a1 (on the feed's first page) and a3 (further down) are
	// resolved. The first page has nothing new, so only a1's resolution is
	// seen; the programs were read less than a week ago.
	e.clock = day(1)
	reports[0].ResolvedAt, reports[2].ResolvedAt = at(1), at(1)
	e.fake.SetAccepted(since, reports...)
	if run = poll(ModeFull); run.AcceptedNew != 0 {
		t.Errorf("second poll stored %d new", run.AcceptedNew)
	}
	if got := strings.Join(e.fake.AcceptedRequests(), ","); got != asks+",*" {
		t.Errorf("requests after the second poll = %s; want one feed page", got)
	}
	if a, g := openOf(acme.ID), openOf(globex.ID); a != 0 || g != 1 {
		t.Errorf("open reports: acme %d, globex %d; want 0 and 1", a, g)
	}
	sum, err := e.store.ProgramAccepted(ctx, acme.ID, e.clock, 12)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 2 || sum.Since == nil || !sum.Since.Equal(since) || sum.Last90d != 2 ||
		sum.Resolved90d != 2 || sum.Bounties90d != 900 || !sum.PrevKnown {
		t.Errorf("summary = %+v", sum)
	}
	// a1: 7 days from submission to resolution; a2: 40.
	if sum.MedianResolve90d == nil || *sum.MedianResolve90d != 23.5 {
		t.Errorf("median days to resolve = %v, want 23.5", sum.MedianResolve90d)
	}
	var accepted, prio1 int
	for _, m := range sum.Months {
		accepted += m.Accepted
		prio1 += m.ByPriority[1]
	}
	if accepted != 2 || prio1 != 1 {
		t.Errorf("months: %d accepted, %d P1; want 2 and 1", accepted, prio1)
	}

	// A week later quick polls still don't re-read programs; a full poll does.
	e.clock = day(9)
	poll(ModeQuick)
	if got := strings.Join(e.fake.AcceptedRequests(), ","); got != asks+",*,*" {
		t.Errorf("requests after a quick poll = %s", got)
	}
	poll(ModeFull)
	if g := openOf(globex.ID); g != 0 {
		t.Errorf("after the weekly re-read globex has %d open reports, want 0", g)
	}
}

// Reports the all-programs feed lists mark their programs as listing them
// (from the earliest one's day) before their own feeds are read, so a
// program's counts and its platform's agree; a program it never listed
// stays kept private.
func TestAcceptedFeedMarksProgramsListing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	day := func(n int) time.Time {
		return e.clock.Add(time.Duration(n) * 24 * time.Hour).UTC().Truncate(24 * time.Hour)
	}
	e.fake.SetAccepted(day(-182),
		platform.AcceptedReport{ID: "a1", ProgramHandle: "acme", AcceptedAt: day(-2)},
		platform.AcceptedReport{ID: "a2", ProgramHandle: "acme", AcceptedAt: day(-5)})
	e.clock = e.clock.Add(time.Minute)
	if _, err := e.sync.Poll(ctx, fake.Accepting{Platform: e.fake}, Options{Mode: ModeQuick, Trigger: "manual"}); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	for _, tt := range []struct {
		handle string
		want   *time.Time
	}{{"acme", ptr(day(-5))}, {"globex", nil}} {
		p, err := e.store.Program(ctx, "fake", tt.handle)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := e.store.ProgramAccepted(ctx, p.ID, e.clock, 12)
		if err != nil {
			t.Fatal(err)
		}
		if (tt.want == nil) != (sum.Since == nil) || (tt.want != nil && !sum.Since.Equal(*tt.want)) {
			t.Errorf("%s: listing since %v; want %v", tt.handle, sum.Since, tt.want)
		}
	}
}

// Disclosed reports' timelines are read once each, and date them on Paid
// by their first bounty, else their resolution, else their disclosure.
func TestTimelinesAreReadOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	day := func(n int) time.Time { return e.clock.Add(time.Duration(-n) * 24 * time.Hour) }
	e.fake.SetDisclosures(
		disclosure("1", "acme", "high", "XSS", day(1), 0), // amount hidden
		disclosure("2", "acme", "low", "XSS", day(2), 300),
		disclosure("3", "acme", "medium", "IDOR", day(3), 500), // timeline not shown
		disclosure("4", "acme", "low", "XSS", day(4), 0),       // never paid
	)
	e.fake.SetTimelines(
		platform.Timeline{ID: "1", BountyAt: ptr(day(300)), ResolvedAt: ptr(day(200)), Bounties: 2},
		platform.Timeline{ID: "2", ResolvedAt: ptr(day(50))},
		platform.Timeline{ID: "4", ResolvedAt: ptr(day(60))},
	)
	if run := e.poll(ModeQuick, 0); run.Status != store.RunOK {
		t.Fatalf("poll: %s %s", run.Status, run.Error)
	}
	if n := e.fake.TimelineAsks(); n != 4 {
		t.Errorf("asked for %d timelines, want 4", n)
	}
	ctx := context.Background()
	rows, total, err := e.store.Paid(ctx, store.PaidFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.ReportID] = fmt.Sprintf("%s by-disclosure=%v hidden=%v", r.PaidAt.Format(time.DateOnly), r.ByDisclosure, r.Bounty == nil)
	}
	want := map[string]string{
		"1": day(300).Format(time.DateOnly) + " by-disclosure=false hidden=true",
		"2": day(50).Format(time.DateOnly) + " by-disclosure=false hidden=false",
		"3": day(3).Format(time.DateOnly) + " by-disclosure=true hidden=false",
	}
	if total != 3 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("paid (%d):\n got %v\nwant %v", total, got, want)
	}

	// Read once: a later poll asks only for a newly disclosed report.
	e.fake.SetDisclosures(append([]platform.Disclosure{disclosure("5", "acme", "low", "XSS", e.clock, 0)},
		disclosure("1", "acme", "high", "XSS", day(1), 0))...)
	e.poll(ModeQuick, 0)
	if n := e.fake.TimelineAsks(); n != 5 {
		t.Errorf("asked for %d timelines in all, want 5", n)
	}
}

// A program's feed also lists older reports that were disclosed: its
// whole feed is read once, keeping them (Paid lists their bounties) but
// out of its stats, which count its window only.
func TestAcceptedOlderDisclosuresAreKeptOutOfTheWindow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	day := func(n int) time.Time { return e.clock.Add(time.Duration(n) * 24 * time.Hour) }
	since := day(-182)
	poll := func(mode string) {
		t.Helper()
		e.clock = e.clock.Add(time.Minute)
		if _, err := e.sync.Poll(ctx, fake.Accepting{Platform: e.fake}, Options{Mode: mode, Trigger: "manual"}); err != nil {
			t.Fatalf("Poll: %v", err)
		}
	}
	e.fake.SetAccepted(since,
		platform.AcceptedReport{ID: "w1", ProgramHandle: "acme", AcceptedAt: day(-3), Priority: 2, Bounty: ptr(1500.0)},
		platform.AcceptedReport{ID: "w2", ProgramHandle: "acme", AcceptedAt: day(-30), Priority: 3},
		platform.AcceptedReport{ID: "old1", ProgramHandle: "acme", AcceptedAt: day(-400), Priority: 1, Bounty: ptr(6000.0)},
		platform.AcceptedReport{ID: "old2", ProgramHandle: "acme", AcceptedAt: day(-900), Priority: 4},
	)
	poll(ModeFull)
	acme, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := e.store.ProgramAccepted(ctx, acme.ID, e.clock, 24)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 2 || sum.Since == nil || !sum.Since.Equal(since) {
		t.Errorf("stats count %d reports since %v; want the window's 2 since %v", sum.Total, sum.Since, since)
	}
	rows, _, err := e.store.Paid(ctx, store.PaidFilter{Sort: "bounty"})
	if err != nil {
		t.Fatal(err)
	}
	var paid []string
	for _, r := range rows {
		paid = append(paid, r.ReportID)
	}
	if strings.Join(paid, ",") != "old1,w1" {
		t.Errorf("paid = %v; want the older disclosure's bounty too", paid)
	}

	// Read once: later polls read the all-programs feed to the window's end
	// only, and programs' windows weekly.
	asks := len(e.fake.AcceptedRequests())
	poll(ModeQuick)
	e.clock = day(1)
	poll(ModeFull)
	if got := e.fake.AcceptedRequests()[asks:]; strings.Join(got, ",") != "*,*" {
		t.Errorf("requests after = %v; want one feed page per poll", got)
	}
}

// Took on Paid: an undisclosed report dated by its resolution took at most
// that (it was paid on or before), and sorts after reports whose payment
// date is known; a Bugcrowd report accepted the day it was submitted took
// 0 days, though its date has no time.
func TestPaidTook(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	day := func(n int) time.Time { return e.clock.Add(time.Duration(n) * 24 * time.Hour) }
	sub := func(n int) *time.Time { v := day(n); return &v }
	e.fake.SetResolutions(
		platform.Resolution{ID: "r1", ProgramHandle: "acme", SubmittedAt: sub(-2000), ActivityAt: day(-2), Action: platform.ActionResolved, Bounty: ptr(500.0)},
		platform.Resolution{ID: "r2", ProgramHandle: "acme", SubmittedAt: sub(-300), ActivityAt: day(-10), Action: platform.ActionBounty, Bounty: ptr(200.0)},
		platform.Resolution{ID: "r3", ProgramHandle: "acme", SubmittedAt: sub(-50), ActivityAt: day(-40), Action: platform.ActionBounty},
	)
	submitted := time.Date(day(-3).Year(), day(-3).Month(), day(-3).Day(), 15, 4, 0, 0, time.UTC)
	accepted := time.Date(submitted.Year(), submitted.Month(), submitted.Day(), 0, 0, 0, 0, time.UTC)
	e.fake.SetAccepted(day(-182),
		platform.AcceptedReport{ID: "a1", ProgramHandle: "acme", SubmittedAt: &submitted, AcceptedAt: accepted, Bounty: ptr(900.0)}) // no priority
	if run := e.poll(ModeFull, 0); run.Status != store.RunOK {
		t.Fatalf("poll: %s %s", run.Status, run.Error)
	}
	if _, err := e.sync.Poll(ctx, fake.Accepting{Platform: e.fake}, Options{Mode: ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := e.store.Paid(ctx, store.PaidFilter{Sort: "took"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, fmt.Sprintf("%s:%d:%v", r.ReportID, r.Days(), r.ByResolution))
	}
	if want := "r2:290:false,r3:10:false,a1:0:false,r1:1998:true"; strings.Join(got, ",") != want {
		t.Errorf("took order = %s\nwant %s", strings.Join(got, ","), want)
	}
}
