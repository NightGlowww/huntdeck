package syncer

import (
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestPartialReportReadDoesNotReplaceCompleteEvidence(t *testing.T) {
	e := newEnv(t)
	e.seed()
	ctx := t.Context()
	rp := &fake.Reporting{Platform: e.fake, Reports: []platform.Report{
		{Key: "one", ProgramHandle: "acme", Title: "first", State: platform.ReportNew, SubmittedAt: e.clock},
		{Key: "two", ProgramHandle: "acme", Title: "second", State: platform.ReportNew, SubmittedAt: e.clock},
	}}
	poll := func(want string) map[string]string {
		t.Helper()
		e.clock = e.clock.Add(time.Minute)
		run, err := e.sync.Poll(ctx, rp, Options{Mode: ModeFull, Trigger: "manual"})
		if err != nil || run.Status != store.RunOK {
			t.Fatalf("program poll was affected: %v", err)
		}
		m, err := e.store.Settings(ctx, "reports.fake.")
		if err != nil || m["reports.fake.last_result"] != want {
			t.Fatalf("report result %q, want %q", m["reports.fake.last_result"], want)
		}
		if want == "partial" && run.Error == "" {
			t.Fatal("partial report listing was silent")
		}
		return m
	}
	before := poll("ok")
	rp.Partial = true
	rp.Reports = rp.Reports[:1]
	after := poll("partial")
	if before["reports.fake.last_complete_at"] == "" || after["reports.fake.last_complete_at"] != before["reports.fake.last_complete_at"] || after["reports.fake.last_attempt_at"] == before["reports.fake.last_attempt_at"] {
		t.Fatal("failed to keep the last complete report listing separate from the partial attempt")
	}
	rs, err := e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 2 || rs[0].GoneAt != nil || rs[1].GoneAt != nil {
		t.Fatal("a partial listing erased a previous report")
	}
	rp.Partial = false
	rp.Reports = nil
	empty := poll("ok")
	if empty["reports.fake.last_complete_at"] == before["reports.fake.last_complete_at"] {
		t.Fatal("an explicitly empty complete listing was ignored")
	}
}
