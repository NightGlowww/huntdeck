package scanhandoff

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/store"
)

func selectedProgram(t *testing.T, st *store.Store, handle string, targets []string) int64 {
	t.Helper()
	var id int64
	if err := st.Write(context.Background(), func(tx *store.Tx) error {
		var err error
		id, err = tx.UpsertProgram(context.Background(), "fake", platform.Program{Handle: handle, Name: handle, State: "open"})
		if err != nil {
			return err
		}
		for i, target := range targets {
			if _, err := tx.InsertEntry(context.Background(), id, fmt.Sprintf("%s-%d", handle, i), target, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: target}, true); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSelectedHandoffKeepsSharedHostInItsProgram(t *testing.T) {
	st := newHandoffStore(t)
	ctx := context.Background()
	selectedProgram(t, st, "alpha", []string{"shared.example.net"})
	selectedProgram(t, st, "beta", []string{"shared.example.net", "other.example.net"})
	if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 10}); err != nil {
		t.Fatal(err)
	}
	f := new(fakeScanner)
	srv := f.server(t)
	defer srv.Close()
	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}, true, Options{Program: "fake/beta", Targets: []string{"shared.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Tasks != 1 || sum.Targets != 1 || len(f.names) != 1 || !strings.HasPrefix(f.names[0], "huntdeck-fake-beta-") {
		t.Fatalf("wrong attribution: %+v names=%v", sum, f.names)
	}
}

func TestSelectedHandoffFindsTargetBeyondOldGlobalCap(t *testing.T) {
	st := newHandoffStore(t)
	ctx := context.Background()
	targets := []string{"selected.example.net"}
	for i := 0; i < 5000; i++ {
		targets = append(targets, fmt.Sprintf("unrelated-%d.example.net", i))
	}
	selectedProgram(t, st, "alpha", targets)
	if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 1}); err != nil {
		t.Fatal(err)
	}
	f := new(fakeScanner)
	srv := f.server(t)
	defer srv.Close()
	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}, true, Options{Targets: []string{"selected.example.net"}})
	if err != nil || sum.Targets != 1 || sum.Tasks != 1 {
		t.Fatalf("named target beyond cap: %+v %v", sum, err)
	}
}

type changeEligibilityOpinion struct {
	st *store.Store
	id int64
}

func (o changeEligibilityOpinion) Judge(ctx context.Context, _ State) (Verdict, error) {
	if err := o.st.SetIgnored(ctx, o.id, true); err != nil {
		return Verdict{}, err
	}
	return Verdict{Choice: ActProceed}, nil
}

func TestSelectedHandoffRechecksEligibilityAfterOpinion(t *testing.T) {
	st := newHandoffStore(t)
	ctx := context.Background()
	id := selectedProgram(t, st, "alpha", []string{"shared.example.net"})
	selectedProgram(t, st, "beta", []string{"shared.example.net"})
	if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 1}); err != nil {
		t.Fatal(err)
	}
	f := new(fakeScanner)
	srv := f.server(t)
	defer srv.Close()
	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}, true, Options{Program: "fake/alpha", Targets: []string{"shared.example.net"}, Opinion: changeEligibilityOpinion{st, id}})
	if !errors.Is(err, ErrSelectionUnavailable) || sum.Tasks != 0 || len(f.names) != 0 {
		t.Fatalf("stale selection escaped its program: %+v %v names=%v", sum, err, f.names)
	}
}

func TestSelectedHandoffPreservesOpinionAndAutomationGates(t *testing.T) {
	for _, choice := range []string{ActBlock, ActConfirmFirst} {
		t.Run(choice, func(t *testing.T) {
			st := newHandoffStore(t)
			ctx := context.Background()
			selectedProgram(t, st, "alpha", []string{"selected.example.net"})
			if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 1}); err != nil {
				t.Fatal(err)
			}
			f := new(fakeScanner)
			srv := f.server(t)
			defer srv.Close()
			sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}, true, Options{Program: "fake/alpha", Targets: []string{"selected.example.net"}, Opinion: fixedOpinion{choice}})
			if err == nil || sum.Tasks != 0 || len(f.names) != 0 {
				t.Fatalf("opinion bypass: %+v %v", sum, err)
			}
		})
	}
	st := newHandoffStore(t)
	ctx := context.Background()
	id := selectedProgram(t, st, "alpha", []string{"selected.example.net"})
	if err := st.Write(ctx, func(tx *store.Tx) error { return tx.SetTesting(ctx, id, platform.TestingRules{NoAutomation: true}) }); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 1}); err != nil {
		t.Fatal(err)
	}
	f := new(fakeScanner)
	srv := f.server(t)
	defer srv.Close()
	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}, true, Options{Program: "fake/alpha", Targets: []string{"selected.example.net"}})
	if !errors.Is(err, ErrSelectionUnavailable) || sum.Tasks != 0 || len(f.names) != 0 {
		t.Fatalf("no-automation bypass: %+v %v", sum, err)
	}
}

func TestSelectedHandoffRecordsCreatedTaskWithoutSecondStart(t *testing.T) {
	st := newHandoffStore(t)
	ctx := context.Background()
	selectedProgram(t, st, "alpha", []string{"selected.example.net"})
	if err := st.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 1}); err != nil {
		t.Fatal(err)
	}
	f := &fakeScanner{startErr: "start_task must not be called after create_scan_task"}
	srv := f.server(t)
	defer srv.Close()
	client := &scopesentry.Client{BaseURL: srv.URL, Key: "fixture"}
	opt := Options{Program: "fake/alpha", Targets: []string{"selected.example.net"}}
	sum, err := RunWith(ctx, st, client, true, opt)
	if err != nil {
		t.Fatalf("RunWith failed: %v", err)
	}
	if sum.Tasks != 1 || f.startCalls != 0 {
		t.Fatalf("tasks=%d startCalls=%d, want tasks=1 startCalls=0", sum.Tasks, f.startCalls)
	}
	count, _, err := st.ScanHandoffCount(ctx)
	if err != nil || count != 1 {
		t.Fatalf("created task was not recorded: count=%d %v", count, err)
	}
	if _, err := RunWith(ctx, st, client, true, opt); !errors.Is(err, ErrSelectionUnavailable) {
		t.Fatalf("already created selection returned: %v", err)
	}
	if len(f.names) != 1 {
		t.Fatalf("retry duplicated a created task: %v", f.names)
	}
}
