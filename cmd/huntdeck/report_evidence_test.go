package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestReadOnlyReportEvidence(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(t.Context(), filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Migrate(t.Context(), migrations, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, time.Now)
	if _, err = st.SaveReports(t.Context(), "gobugfree", []platform.Report{{SubmittedAt: time.Now(), Key: "fixture", State: "not_applicable", RawState: "rejected", Title: "PRIVATE", Detailed: true, Body: "PRIVATE", BodySynced: true, Raw: json.RawMessage(`{"rejectionReason":"404 not found PRIVATE"}`)}}); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "markdown"} {
		var out, stderr bytes.Buffer
		if code := reportsCmd([]string{"evidence", "--id", "1", "--data", dir, "--format", format}, &out, &stderr); code != 0 || strings.Contains(out.String(), "PRIVATE") || !strings.Contains(out.String(), "404 not found") {
			t.Errorf("%s failed, exit %d: %s", format, code, stderr.String())
		}
		if format == "json" && !json.Valid(out.Bytes()) {
			t.Error("invalid JSON")
		}
	}
	for _, name := range []string{"secret.key", "sessions"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("read created %s", name)
		}
	}
	for _, args := range [][]string{{"evidence"}, {"evidence", "--id", "0"}, {"evidence", "--id", "1", "--format", "raw"}} {
		var out, stderr bytes.Buffer
		if code := reportsCmd(args, &out, &stderr); code != 2 || out.Len() != 0 {
			t.Fatal("invalid selection did not fail closed")
		}
	}
}
