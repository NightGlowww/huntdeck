package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestDoctorReportsCandidateTruncationAndEmptyBuild(t *testing.T) {
	dir := t.TempDir()
	makeInstall(t, dir)
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	s := store.New(d, time.Now)
	if err := s.RefreshHuntQueue(ctx, s.Now()); err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	record := func(format string, args ...any) { fmt.Fprintf(&body, format+"\n", args...) }
	doctorRankings(ctx, s, record, record)
	if strings.Contains(body.String(), "never been built") || !strings.Contains(body.String(), "queue: 0 targets") {
		t.Fatalf("empty completed build was misreported: %s", body.String())
	}
	coverage := store.QueueCoverage{ComputedAt: time.Now(), Candidates: 2300, CandidatePrograms: 200, Retained: 2000, RetainedPrograms: 200, Truncated: 300}
	encoded, err := json.Marshal(coverage)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Write(ctx, func(tx *store.Tx) error { return tx.PutSetting(ctx, "huntqueue.coverage", string(encoded)) }); err != nil {
		t.Fatal(err)
	}
	body.Reset()
	doctorRankings(ctx, s, record, record)
	if !strings.Contains(body.String(), "300 outside retained head") || strings.Contains(body.String(), "nothing left out") {
		t.Fatalf("capacity exclusions disappeared: %s", body.String())
	}
	if !strings.Contains(body.String(), "not validated by snapshot counts") {
		t.Fatal("doctor must distinguish history availability from validation")
	}
}
