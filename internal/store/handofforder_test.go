package store

import (
	"context"
	"testing"
	"time"
)

// TestHandoffTasksReadsTheBacklogFirst pins the order the reconciler walks: a
// finished task is not worth asking about again, and a limit over a newest-first
// list kept the pass on the same already-read tasks forever - 301 rows stayed
// unread while every pass reported success.
func TestHandoffTasksReadsTheBacklogFirst(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	// A clock we move, so the two handoffs get different created_at values: with
	// one instant for both, newest-first and backlog-first are the same query.
	clock := start
	s := newTestStore(t, func() time.Time { return clock })

	clock = start.Add(-48 * time.Hour)
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "old.example.com", Platform: "bugcrowd", Handle: "opensea"}}, "task-old"); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(-1 * time.Hour)
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "new.example.com", Platform: "bugcrowd", Handle: "opensea"}}, "task-new"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-new", "done", 3, clock); err != nil {
		t.Fatal(err)
	}

	tasks, err := s.HandoffTasks(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 {
		t.Fatalf("%d tasks, want 1", len(tasks))
	}
	if tasks[0].TaskID != "task-old" {
		t.Errorf("first task = %s, want the unread one (task-old)", tasks[0].TaskID)
	}
}

func TestHandoffTasksByIDAndRecentHandoffsFiltered(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	clock := start
	s := newTestStore(t, func() time.Time { return clock })

	add := func(offset time.Duration, id string, targets ...string) {
		clock = start.Add(offset)
		var cands []ScanCandidate
		for _, tgt := range targets {
			cands = append(cands, ScanCandidate{Target: tgt, Platform: "bugcrowd", Handle: "acme"})
		}
		if err := s.MarkHandedOff(ctx, cands, id); err != nil {
			t.Fatal(err)
		}
	}
	add(-4*time.Hour, "task-failed", "f1.example.com", "f2.example.com")
	add(-3*time.Hour, "task-paused", "p1.example.com")
	add(-2*time.Hour, "task-done", "d1.example.com")
	add(-1*time.Hour, "task-unread", "u1.example.com")

	if err := s.SetHandoffState(ctx, "task-failed", "failed", 4, start); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-paused", "paused", 2, start); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-done", "done", 3, start); err != nil {
		t.Fatal(err)
	}

	byID, err := s.HandoffTasksByID(ctx, []string{"task-failed", "task-unread", "task-missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byID) != 2 || byID["task-failed"].State != "failed" || byID["task-failed"].Targets != 2 || byID["task-unread"].State != "" {
		t.Fatalf("unexpected HandoffTasksByID: %+v", byID)
	}

	for _, tc := range []struct {
		filter string
		want   []string
	}{
		{"", []string{"task-unread", "task-done", "task-paused", "task-failed"}},
		{"failed", []string{"task-failed"}},
		{"paused", []string{"task-paused"}},
		{"unread", []string{"task-unread"}},
	} {
		batches, order, err := s.RecentHandoffsFiltered(ctx, tc.filter, 10)
		if err != nil {
			t.Fatalf("filter %q: %v", tc.filter, err)
		}
		if len(order) != len(tc.want) {
			t.Fatalf("filter %q order=%v, want %v", tc.filter, order, tc.want)
		}
		for i := range tc.want {
			if order[i] != tc.want[i] {
				t.Fatalf("filter %q order[%d]=%q, want %q", tc.filter, i, order[i], tc.want[i])
			}
		}
		if tc.filter == "failed" && len(batches["task-failed"].Targets) != 2 {
			t.Fatalf("failed batch targets=%v, want 2", batches["task-failed"].Targets)
		}
	}
}
