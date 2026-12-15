package bugcrowd

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func fetchReports(t *testing.T, c *Client, known map[string]string, maxDetails int) ([]platform.Report, bool, error) {
	t.Helper()
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), known, maxDetails, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	return got, complete, err
}

// Every page is read with the array-style offset; details come from the
// report's page and its activity feed; a feed on another host is refused.
// Comment bodies and actor usernames/names are synced while descriptions,
// bug URLs, and emails are never kept.
func TestFetchReports(t *testing.T) {
	f := newFake(t)
	c := f.client(t, Options{Session: goodSession})
	got, complete, err := fetchReports(t, c, nil, 10)
	if !complete || len(got) != 3 {
		t.Fatalf("complete=%v reports=%d err=%v", complete, len(got), err)
	}
	if err == nil || !strings.Contains(err.Error(), "unexpected host") {
		t.Errorf("err %v, want the foreign feed refused", err)
	}
	ato, dup, hdr := got[0], got[1], got[2]
	if ato.Key != "aaaaaaaa-0000-4000-8000-000000000003" || ato.ProgramName != "Acme Bug Bounty" || ato.State != platform.ReportAccepted ||
		ato.URL != "https://bugcrowd.com/submissions/aaaaaaaa-0000-4000-8000-000000000003" {
		t.Errorf("ato: %+v", ato)
	}
	if ato.Severity != platform.SeverityHigh || ato.SeverityLabel != "P2" || ato.SubmittedSeverity != platform.SeverityMedium || !ato.SeverityChanged {
		t.Errorf("ato severity %q %q submitted %q changed %v, want P2, submitted P3 (its VRT's)", ato.Severity, ato.SeverityLabel, ato.SubmittedSeverity, ato.SeverityChanged)
	}
	if ato.FirstResponseAt == nil || ato.FirstResponseAt.Hour() != 15 || ato.TriagedAt == nil || ato.TriagedAt.Day() != 11 || ato.WaitingOn != "" {
		t.Errorf("ato response %v triaged %v waiting %q", ato.FirstResponseAt, ato.TriagedAt, ato.WaitingOn)
	}
	if len(ato.Payments) != 1 || ato.Payments[0].Amount != 2500 || ato.Payments[0].Currency != "USD" || ato.Payments[0].Ref != "act-5" {
		t.Errorf("ato payments %+v", ato.Payments)
	}
	if len(ato.Events) != 5 {
		t.Fatalf("ato events len = %d, want 5", len(ato.Events))
	}
	wantEvents := []struct {
		extID, kind, author, role, body string
	}{
		{"act-1", platform.EventCommentYou, "researcher1", platform.EventRoleYou, "Attached steps to reproduce reset link bypass."},
		{"act-2", platform.EventSeverity, "", platform.EventRoleTriage, ""},
		{"act-3", platform.EventState, "acme-reviewer", platform.EventRoleProgram, ""},
		{"act-4", platform.EventCommentProgram, "bc-triage", platform.EventRoleTriage, "Confirmed, forwarding to Acme team."},
		{"act-5", platform.EventBounty, "Acme Security", platform.EventRoleProgram, "Valid account takeover"},
	}
	for i, w := range wantEvents {
		ev := ato.Events[i]
		if ev.ExternalID != w.extID || ev.Kind != w.kind || ev.Author != w.author || ev.AuthorRole != w.role || ev.Body != w.body {
			t.Errorf("ato.Events[%d] = %+v, want ext=%q kind=%q author=%q role=%q body=%q",
				i, ev, w.extID, w.kind, w.author, w.role, w.body)
		}
	}
	if dup.ClosedAt == nil || dup.ClosedAt.Day() != 11 {
		t.Errorf("dup closed %v, want the day it was marked a duplicate (no close date in the header)", dup.ClosedAt)
	}
	if dup.State != platform.ReportDuplicate || dup.RawState != "resolved (duplicate)" || dup.SubmittedSeverity != platform.SeverityLow ||
		dup.SeverityChanged || dup.ClosedAt == nil || len(dup.Payments) != 0 || !dup.PaymentsKnown {
		t.Errorf("dup: %+v", dup)
	}
	if o := dup.Original; o == nil || o.Severity != platform.SeverityMedium || o.SeverityFrom != platform.OriginalFromBugType ||
		o.SubmittedAt == nil || o.SubmittedAt.Format("2006-01-02 15:04") != "2026-01-27 00:25" || o.State != "" || dup.DuplicateOf != "" ||
		o.Title != "Session cookie sent over HTTP" || o.VRT != "Over HTTP" || o.Target != "Acme Web" {
		t.Errorf("dup's original %+v (duplicate of %q), want P3 from its VRT entry's default, submitted 27 Jan, its title, VRT and target, no ID", o, dup.DuplicateOf)
	}
	if ato.Original != nil {
		t.Errorf("ato isn't a duplicate, but has an original: %+v", ato.Original)
	}
	if hdr.Detailed || hdr.State != platform.ReportNew || hdr.WaitingOn != "you" {
		t.Errorf("header report (feed refused): %+v", hdr)
	}
	for _, r := range got {
		b, _ := json.Marshal(r)
		if s := string(b); strings.Contains(s, "NEVER") || strings.Contains(s, "hunter") {
			t.Errorf("%s keeps text it mustn't: %s", r.Key, s)
		}
	}
	if f.hit(vrtPath) != 1 {
		t.Errorf("VRT read %d times, want once", f.hit(vrtPath))
	}
	if f.hit("/submissions.json") != 2 {
		t.Errorf("listing pages read %d, want 2", f.hit("/submissions.json"))
	}
}

func TestFetchReportsActivityPaginationAndCatchAll(t *testing.T) {
	f := newFake(t)
	var pages []string
	f.extra = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/submissions.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"submissions": [{
					"submission_url": "/submissions/aaaaaaaa-0000-4000-8000-000000000099",
					"reference_number": "r99",
					"title": "Paginated activity test",
					"program_name": "Acme",
					"engagement_name": "Acme Bug Bounty",
					"substate": "unresolved",
					"submitted_at": "2026-03-10T10:00:00.000Z",
					"last_activity_date": "2026-03-13T10:00:00.000Z"
				}],
				"meta": {"totalHits": 1}
			}`))
			return true
		case "/submissions/aaaaaaaa-0000-4000-8000-000000000099":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"submissionHeader": {"closedAt": null},
				"submissionData": {"activityFeedUrl": "/acme/submissions/r99/activities?filter=all"}
			}`))
			return true
		case "/acme/submissions/r99/activities":
			if r.URL.Query().Get("filter") != "all" {
				t.Errorf("lost existing query param filter: %s", r.URL.RawQuery)
			}
			p := r.URL.Query().Get("page")
			if p == "" {
				p = "1"
			}
			pages = append(pages, p)
			w.Header().Set("Content-Type", "application/json")
			switch p {
			case "1":
				_, _ = w.Write([]byte(`{
					"activities": [
						{"key": "blocker.created", "uuid": "p-3", "created_at": "2026-03-13T10:00:00.000Z", "created_by_staff": true,
						 "actor": {"name": "Triage", "email": "NEVER@example.com"}, "params": {"reason": "Need domain proof"}},
						{"key": "comment.created", "uuid": "p-2", "created_at": "2026-03-12T10:00:00.000Z", "created_by_customer": true,
						 "actor": {"username": "acme-owner"}, "params": {"comment": "Looking into this"}}
					],
					"paginationMeta": {"totalPages": 2, "currentPage": 1}
				}`))
			case "2":
				_, _ = w.Write([]byte(`{
					"activities": [
						{"key": "comment.created", "uuid": "p-2", "created_at": "2026-03-12T10:00:00.000Z", "created_by_customer": true,
						 "actor": {"username": "acme-owner"}, "params": {"comment": "Looking into this"}},
						{"key": "comment.created", "uuid": "p-1", "created_at": "2026-03-11T10:00:00.000Z", "created_by_staff": false, "created_by_customer": false,
						 "actor": {"username": "researcher1"}, "params": {"message": "Initial follow-up"}}
					],
					"paginationMeta": {"totalPages": 2, "currentPage": 2}
				}`))
			}
			return true
		}
		return false
	}

	c := f.client(t, Options{Session: goodSession})
	got, complete, err := fetchReports(t, c, nil, 10)
	if err != nil || !complete || len(got) != 1 {
		t.Fatalf("got=%d complete=%v err=%v", len(got), complete, err)
	}
	if strings.Join(pages, ",") != "1,2" {
		t.Errorf("activity pages fetched = %v, want [1 2]", pages)
	}
	evs := got[0].Events
	if len(evs) != 3 {
		t.Fatalf("events len = %d (want 3 after deduplicating p-2): %+v", len(evs), evs)
	}
	if evs[0].ExternalID != "p-1" || evs[0].Kind != platform.EventCommentYou || evs[0].Body != "Initial follow-up" {
		t.Errorf("evs[0] = %+v", evs[0])
	}
	if evs[1].ExternalID != "p-2" || evs[1].Kind != platform.EventCommentProgram || evs[1].Body != "Looking into this" {
		t.Errorf("evs[1] = %+v", evs[1])
	}
	if evs[2].ExternalID != "p-3" || evs[2].Kind != platform.EventCommentProgram || evs[2].Author != "Triage" || evs[2].AuthorRole != platform.EventRoleTriage || evs[2].Body != "Need domain proof" {
		t.Errorf("evs[2] = %+v", evs[2])
	}
	b, _ := json.Marshal(got[0])
	if strings.Contains(string(b), "NEVER") {
		t.Errorf("leaked private text: %s", b)
	}
}

// Without a login or session there is nothing to read.
func TestFetchReportsPublicOnly(t *testing.T) {
	f := newFake(t)
	c := f.client(t, Options{})
	if c.ReportsConfigured() {
		t.Error("configured in public-only mode")
	}
	if _, _, err := fetchReports(t, c, nil, 10); err == nil {
		t.Error("no error in public-only mode")
	}
}

func TestBCMoney(t *testing.T) {
	for _, tt := range []struct {
		in  any
		n   float64
		cur string
		ok  bool
	}{
		{"$1,234.50", 1234.5, "USD", true},
		{"€500", 500, "EUR", true},
		{"£75", 75, "GBP", true},
		{"CHF 300", 300, "CHF", true},
		{"¤ 10", 0, "", false},
		{"$0", 0, "", false},
		{nil, 0, "", false},
		{"500", 0, "", false},
	} {
		n, cur, ok := bcMoney(tt.in)
		if n != tt.n || cur != tt.cur || ok != tt.ok {
			t.Errorf("bcMoney(%v) = %v %q %v", tt.in, n, cur, ok)
		}
	}
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	f := newFake(t)
	f.extra = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/submissions.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"submissions": [{
					"submission_url": "/submissions/aaaaaaaa-0000-4000-8000-000000000003",
					"reference_number": "r3",
					"title": "Account takeover via reset link",
					"program_name": "Acme",
					"engagement_name": "Acme Bug Bounty",
					"substate": "unresolved",
					"submitted_at": "2026-03-10T10:00:00.000Z",
					"last_activity_date": "2026-03-13T10:00:00.000Z"
				}],
				"meta": {"totalHits": 1}
			}`))
			return true
		case "/submissions/aaaaaaaa-0000-4000-8000-000000000003":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"submissionHeader": {"closedAt": null},
				"submissionData": {
					"activityFeedUrl": "/acme/submissions/r3/activities",
					"submissionDetailProps": {
						"submission": {
							"description": "## Write-up\nReset token leaked in Host header",
							"proofOfConcept": "curl -H 'Host: evil.example' https://acme.example/reset",
							"impact": "Full account takeover"
						}
					}
				}
			}`))
			return true
		case "/acme/submissions/r3/activities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"activities": [
					{"key": "comment.created", "uuid": "c-1", "created_at": "2026-03-12T10:00:00.000Z", "created_by_customer": true,
					 "actor": {"username": "acme-owner", "email": "NEVER@example.com"}, "params": {"comment": "Looking into this"}}
				],
				"paginationMeta": {"totalPages": 1, "currentPage": 1}
			}`))
			return true
		}
		return false
	}
	c := f.client(t, Options{Session: goodSession})

	ctxBody := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: true,
	})
	var res []platform.Report
	complete, err := c.FetchReports(ctxBody, nil, 10, func(_ context.Context, rs []platform.Report) error {
		res = append(res, rs...)
		return nil
	})
	if err != nil || !complete || len(res) != 1 {
		t.Fatalf("got=%d complete=%v err=%v", len(res), complete, err)
	}
	r := res[0]
	if !r.BodySynced || r.Body != "## Write-up\nReset token leaked in Host header" ||
		r.PoC != "curl -H 'Host: evil.example' https://acme.example/reset" || r.Impact != "Full account takeover" {
		t.Fatalf("unexpected write-up: %+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "NEVER@example.com") {
		t.Fatalf("leaked email: %s", b)
	}

	ctxNoComments := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var noComments []platform.Report
	if _, err := c.FetchReports(ctxNoComments, nil, 10, func(_ context.Context, rs []platform.Report) error {
		noComments = append(noComments, rs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(noComments[0].Events) != 1 || noComments[0].Events[0].Body != "" {
		t.Errorf("expected comment body omitted when IncludeComments=false: %+v", noComments[0].Events)
	}
}
