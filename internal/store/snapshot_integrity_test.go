package store

import (
	"testing"
	"time"
)

func TestQueueSnapshotReplacesWithdrawnMembersAndEmptyRun(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	write := func(rows []HuntQueueRow, now time.Time) {
		t.Helper()
		if err := q.s.Write(q.ctx, func(tx *Tx) error { return snapshotQueueHead(q.ctx, tx, rows, now, nil) }); err != nil {
			t.Fatal(err)
		}
	}
	write([]HuntQueueRow{{ProgramID: q.ids["acme"], Kind: "domain", Value: "old.example.com", Score: 95}}, at)
	write([]HuntQueueRow{{ProgramID: q.ids["globex"], Kind: "domain", Value: "new.example.net", Score: 60}}, at.Add(time.Hour))
	rows, err := q.s.QueueOn(q.ctx, "2026-11-19")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != "new.example.net" {
		t.Fatalf("latest snapshot retains withdrawn members: %+v", rows)
	}
	write(nil, at.Add(2*time.Hour))
	rows, err = q.s.QueueOn(q.ctx, "2026-11-19")
	if err != nil || len(rows) != 0 {
		t.Fatalf("empty rebuild kept old snapshot: %+v, %v", rows, err)
	}
}
