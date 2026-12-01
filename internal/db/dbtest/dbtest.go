// Package dbtest gives tests a migrated database fast. Applying every
// migration takes a second or more under the race detector, and most tests
// want a fresh database, so the migrations run once per test binary into
// a template file, and each test opens its own copy of it.
//
// A package using it calls Main from its TestMain, which removes the
// template after the tests.
package dbtest

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/db"
)

// template is the migrated database's path, built on first use. Test
// support only: set once, then read.
var template = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "huntdeck-dbtest-")
	if err != nil {
		return "", err
	}
	file := filepath.Join(dir, "template.db")
	if err := Migrate(context.Background(), file); err != nil {
		return "", err
	}
	return file, nil
})

// Migrate creates the database at file with every migration applied, and
// closes it (so the file alone holds it all, ready to copy).
func Migrate(ctx context.Context, file string) error {
	d, err := db.Open(ctx, file)
	if err != nil {
		return err
	}
	migs, err := db.Migrations()
	if err != nil {
		_ = d.Close()
		return err
	}
	if _, err := d.Migrate(ctx, migs, filepath.Dir(file), slog.New(slog.DiscardHandler)); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// Open returns a migrated database of the test's own, closed when the test
// ends.
func Open(t testing.TB) *db.DB {
	t.Helper()
	file := filepath.Join(t.TempDir(), "test.db")
	if err := CopyTemplate(file); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(context.Background(), file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// CopyTemplate writes a copy of the migrated template database to file.
func CopyTemplate(file string) error {
	tmpl, err := template()
	if err != nil {
		return err
	}
	return CopyFile(tmpl, file)
}

// CopyFile copies a closed database file.
func CopyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600) //nolint:gosec // test support: to is a test's own temporary directory
}

// Main runs the tests and removes the template, returning the exit code
// for os.Exit.
func Main(m *testing.M) int {
	code := m.Run()
	Cleanup()
	return code
}

// Cleanup removes the template, if it was built.
func Cleanup() {
	if file, err := template(); err == nil {
		_ = os.RemoveAll(filepath.Dir(file))
	}
}
