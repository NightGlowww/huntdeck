package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestBacktestDoesNotTreatMissingFeedsAsZeroReturns(t *testing.T) {
	f := newBacktestFixture(t)
	f.snapshot(t, "2026-01-01", true, f.ids)
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), &out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	if !strings.Contains(body, "precision@1=[0.000,1.000]") || !strings.Contains(body, "capture/NDCG unknown") {
		t.Fatalf("unobserved programs were given zero-return labels: %s", body)
	}
}

func TestBacktestFeedMarkersDoNotInventNegativeLabels(t *testing.T) {
	f := newBacktestFixture(t)
	f.snapshot(t, "2026-01-01", true, f.ids)
	if _, err := f.d.W.ExecContext(f.ctx, `UPDATE programs SET accepted_since='2026-01-01T00:00:00Z',accepted_synced_at='2026-01-04T00:00:00Z',resolutions_synced_at='2026-01-04T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), &out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	if !strings.Contains(body, "accepted-window markers=2") || !strings.Contains(body, "resolution-history markers=2") || !strings.Contains(body, "negative labels unverified") || !strings.Contains(body, "precision@1=[0.000,1.000]") {
		t.Fatalf("single feed markers fabricated full negative outcome coverage: %s", body)
	}
}

func TestBacktestHackerOnePositiveAndUnobservedProgramRemainDistinct(t *testing.T) {
	f := newBacktestFixture(t)
	f.snapshot(t, "2026-01-01", true, []int64{f.ids[1], f.ids[0]})
	if _, err := f.d.W.ExecContext(f.ctx, `UPDATE programs SET platform='hackerone'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,'award','2026-01-02T12:00:00Z','bounty',200,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, f.ids[1]); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), &out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	for _, want := range []string{"bounty-activity=1", "coverage hackerone: eligible=2, observed=1, known-positive=1", "precision@1=[0.000,1.000]", "HuntQueue $200.00", "Validation: not established"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "captured more") {
		t.Fatalf("partial observations became a winning claim: %s", body)
	}
}
