package db

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenReadOnlyCannotCreateOrChangeDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	if d, err := OpenReadOnly(t.Context(), path); err == nil {
		_ = d.Close()
		t.Fatal("read-only opening created an absent database")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only opening left a file behind")
	}
	w, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.W.ExecContext(t.Context(), "CREATE TABLE probe(value TEXT); INSERT INTO probe VALUES('unchanged')"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := r.W.ExecContext(t.Context(), "UPDATE probe SET value='changed'"); err == nil {
		t.Fatal("the operational reader accepted a write")
	}
	var got string
	if err := r.R.QueryRowContext(t.Context(), "SELECT value FROM probe").Scan(&got); err != nil || got != "unchanged" {
		t.Fatalf("read-only data was not preserved: value=%q error=%v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatal("the operational reader changed file permissions")
	}
}
