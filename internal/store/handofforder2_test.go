package store

import (
	"context"
	"testing"
	"time"
)

// TestHandoffTasksPrefersNeverRead pins the order that was still wrong after the
// first fix: "not finished" included tasks read a minute ago as queued, so every
// pass re-read the same eight and the 301 never-read rows were never reached.
// Never-read comes first now, whatever its age.
func TestHandoffTasksPrefersNeverRead(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	clock := start
	s := newTestStore(t, func() time.Time { return clock })

	// Finished and read, newest.
	clock = start
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "done.example.com", Platform: "bugcrowd", Handle: "opensea"}}, "task-done"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-done", "queued", 0, clock); err != nil {
		t.Fatal(err)
	}
	// Never read, older.
	clock = start.Add(-6 * time.Hour)
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "unread.example.com", Platform: "bugcrowd", Handle: "opensea"}}, "task-unread"); err != nil {
		t.Fatal(err)
	}

	tasks, err := s.HandoffTasks(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].TaskID != "task-unread" {
		t.Fatalf("first task = %+v, want the never-read one", tasks)
	}
}

func TestHandoffTasksPrioritizesQueuedOverPausedAndRotatesByCheckedAt(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	clock := start
	s := newTestStore(t, func() time.Time { return clock })

	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "q-old.example.com", Platform: "bugcrowd", Handle: "a"}}, "task-queued-old"); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(1 * time.Minute)
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "q-new.example.com", Platform: "bugcrowd", Handle: "b"}}, "task-queued-new"); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(2 * time.Minute)
	if err := s.MarkHandedOff(ctx, []ScanCandidate{{Target: "p-new.example.com", Platform: "bugcrowd", Handle: "c"}}, "task-paused-newer"); err != nil {
		t.Fatal(err)
	}

	// Mark paused last (most recent created_at) and queued ones checked at different times.
	if err := s.SetHandoffState(ctx, "task-queued-new", "queued", 1, start.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-queued-old", "queued", 1, start.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "task-paused-newer", "paused", 3, start.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}

	tasks, err := s.HandoffTasks(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 3 {
		t.Fatalf("got %d tasks, want 3", len(tasks))
	}
	// q-new was checked at +5m, q-old at +6m, paused-newer should sort after both queued tasks.
	if tasks[0].TaskID != "task-queued-new" || tasks[1].TaskID != "task-queued-old" || tasks[2].TaskID != "task-paused-newer" {
		t.Fatalf("order = [%s, %s, %s], want [task-queued-new, task-queued-old, task-paused-newer]",
			tasks[0].TaskID, tasks[1].TaskID, tasks[2].TaskID)
	}
}
