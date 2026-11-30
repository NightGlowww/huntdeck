package store_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Both repositories own the same key. Initializing application settings must
// not replace a missing notification key merely because its own table is empty.
func TestNotificationSecretsBlockReplacementKeyDuringAppInitialization(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migrations, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	if _, err := st.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "Existing encrypted notification", Kind: store.NotifyWebhook,
		Config: `{"url":"https://notify.example.com/fixture-secret"}`, Enabled: true, Instant: true}); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, secretbox.KeyFile)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	src := config.Source{LookupEnv: func(name string) (string, bool) {
		if name == "HUNTDECK_DATA_DIR" {
			return dir, true
		}
		return "", false
	}, ReadFile: os.ReadFile}
	saved := overrides.New(st, dir, src)
	if err := saved.Initialize(ctx); err == nil {
		t.Error("application initialization accepted a missing notification encryption key")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Error("application initialization created a replacement over existing notification ciphertext")
	}
	if initialized, err := saved.Initialized(ctx); err != nil || initialized {
		t.Errorf("failed key initialization was committed: initialized=%v error=%v", initialized, err)
	}
}
