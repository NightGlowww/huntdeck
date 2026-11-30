package store

import (
	"context"
	"reflect"
	"testing"
)

func TestApplicationImportRollsBackWhenLegacyRemovalFails(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	if err := s.Write(ctx, func(tx *Tx) error { return tx.PutSetting(ctx, "env.BC_PASSWORD", "v1:legacy-fixture") }); err != nil {
		t.Fatal(err)
	}
	before, err := s.AppSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.W.ExecContext(ctx, `CREATE TRIGGER fixture_refuse_legacy_delete BEFORE DELETE ON settings WHEN OLD.key GLOB 'env.*' BEGIN SELECT RAISE(ABORT,'fixture failure'); END`); err != nil {
		t.Fatal(err)
	}
	migrate := func(AppSettingsSnapshot) (AppSettingsUpdate, error) {
		value := "v1:new-fixture"
		return AppSettingsUpdate{Values: map[string]*string{"BC_PASSWORD": &value}, Initialize: true, DeleteLegacy: true}, nil
	}
	if err = s.UpdateAppSettings(ctx, migrate); err == nil {
		t.Fatal("failed legacy removal was reported as success")
	}
	after, err := s.AppSettings(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("failed migration committed a partial configuration")
	}
	if _, err = s.db.W.ExecContext(ctx, `DROP TRIGGER fixture_refuse_legacy_delete`); err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateAppSettings(ctx, migrate); err != nil {
		t.Fatal(err)
	}
	after, err = s.AppSettings(ctx)
	if err != nil || !after.Initialized || len(after.Values) != 1 || len(after.Legacy) != 0 {
		t.Fatal("migration did not recover atomically after storage recovered")
	}
}

func TestAppSettingsRejectPartialOrCorruptInitialization(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{{"missing-marker", "BC_PASSWORD", "v1:ciphertext"}, {"invalid-marker", AppSettingsMarker, "damaged"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := newTestStore(t, nil)
			if _, err := s.db.W.ExecContext(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?)`, tc.key, tc.value, ts(s.Now())); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AppSettings(ctx); err == nil {
				t.Fatal("partial/corrupt initialized state could be mistaken for a fresh install")
			}
		})
	}
}

func TestConcurrentApplicationUpdatesKeepBothFields(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	if err := s.UpdateAppSettings(ctx, func(AppSettingsSnapshot) (AppSettingsUpdate, error) { return AppSettingsUpdate{Initialize: true}, nil }); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	results := make(chan error, 2)
	for _, name := range []string{"HUNTDECK_AI_MODEL", "HUNTDECK_LANGUAGE"} {
		go func() {
			<-ready
			results <- s.UpdateAppSettings(ctx, func(state AppSettingsSnapshot) (AppSettingsUpdate, error) {
				if !state.Initialized {
					t.Error("initialized state disappeared")
				}
				value := "v1:fixture"
				return AppSettingsUpdate{Values: map[string]*string{name: &value}}, nil
			})
		}()
	}
	close(ready)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	state, err := s.AppSettings(ctx)
	if err != nil || len(state.Values) != 2 {
		t.Fatal("concurrent saves lost a configuration field")
	}
}

func TestSignedOutDatabaseAllowsInstanceSettingsButNotPrivateConfiguration(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	if err := s.Write(ctx, func(tx *Tx) error {
		if err := tx.PutSetting(ctx, SignedOutSetting, "1"); err != nil {
			return err
		}
		return tx.PutSetting(ctx, TimezoneSetting, "Asia/Shanghai")
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAppSettings(ctx, func(AppSettingsSnapshot) (AppSettingsUpdate, error) {
		value := "v1:fixture"
		return AppSettingsUpdate{Initialize: true, Values: map[string]*string{"HUNTDECK_PASSWORD": &value, "HUNTDECK_LANGUAGE": &value}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckSignedOut(ctx); err != nil {
		t.Fatalf("public instance's own access/display settings were rejected: %v", err)
	}
	if err := s.UpdateAppSettings(ctx, func(AppSettingsSnapshot) (AppSettingsUpdate, error) {
		value := "v1:fixture"
		return AppSettingsUpdate{Values: map[string]*string{"HUNTDECK_JEV_KEY": &value}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckSignedOut(ctx); err == nil {
		t.Fatal("public database guard accepted private decision-model configuration")
	}
}
