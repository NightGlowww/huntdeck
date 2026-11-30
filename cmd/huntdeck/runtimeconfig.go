package main

import (
	"context"
	"path/filepath"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/store"
)

// loadReadOnlyConfig resolves the application-owned configuration without
// opening the application lifecycle. It cannot import legacy values, migrate,
// seed, mark polls abandoned, start clients or create an encryption key.
func loadReadOnlyConfig(ctx context.Context, dataDir string) (config.Config, error) {
	source := config.OSSource
	if dataDir != "" {
		source = source.Overlay(map[string]string{"HUNTDECK_DATA_DIR": dataDir})
	}
	bootstrap, err := config.Load(config.BootstrapSource(source))
	if err != nil {
		return config.Config{}, err
	}
	if dataDir == "" {
		dataDir = bootstrap.DataDir
	}
	d, err := db.OpenReadOnly(ctx, filepath.Join(dataDir, "huntdeck.db"))
	if err != nil {
		return config.Config{}, err
	}
	defer func() { _ = d.Close() }()
	return overrides.New(store.New(d, nil), dataDir, source).Config(ctx)
}
