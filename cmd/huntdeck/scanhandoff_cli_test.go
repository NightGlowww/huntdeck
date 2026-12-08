package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/store"
)

type cliScanTask struct {
	Name    string
	Targets []string
}
type cliScanRecorder struct {
	mu     sync.Mutex
	Tasks  []cliScanTask
	Starts int
}

func (f *cliScanRecorder) serve(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/healthz") {
		_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":70}}`))
		return
	}
	var req struct {
		Params struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	answer := `{}`
	switch req.Params.Name {
	case "list_nodes":
		answer = `{"list":[{"name":"fixture-node","state":"1","queueLen":0}]}`
	case "create_scan_task":
		name, _ := req.Params.Args["name"].(string)
		targets, _ := req.Params.Args["target"].(string)
		f.mu.Lock()
		f.Tasks = append(f.Tasks, cliScanTask{name, strings.Split(targets, "\n")})
		id := len(f.Tasks)
		f.mu.Unlock()
		answer = `{"id":"fixture-task-` + strconv.Itoa(id) + `"}`
	case "start_task":
		f.mu.Lock()
		f.Starts++
		f.mu.Unlock()
		answer = `{"ok":true}`
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": answer}}}})
}

func scanHandoffCLIEnv(t *testing.T, dir, endpoint string) {
	t.Helper()
	for key, value := range map[string]string{
		"HUNTDECK_DATA_DIR": dir, "HUNTDECK_SEED_URL": "off", "HUNTDECK_SCAN_URL": endpoint, "HUNTDECK_SCAN_KEY": "ssk_fixture",
		"HUNTDECK_JEV_KEY": "", "HUNTDECK_JEV_PROXY": "", "HUNTDECK_DECISION_PROVIDER": "typesafe", "HUNTDECK_READ_ONLY": "false", "HUNTDECK_PASSWORD": "", "HUNTDECK_LOG_LEVEL": "warn",
	} {
		t.Setenv(key, value)
	}
	saved := slog.Default()
	t.Cleanup(func() { slog.SetDefault(saved) })
}

func scanHandoffCLIFixture(t *testing.T) (*cliScanRecorder, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migrations, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	s := store.New(d, time.Now)
	if err := s.Write(ctx, func(tx *store.Tx) error {
		for _, handle := range []string{"alpha", "beta"} {
			id, err := tx.UpsertProgram(ctx, "fake", platform.Program{Handle: handle, Name: handle, State: "open"})
			if err != nil {
				return err
			}
			for _, value := range []string{"shared.example.net", handle + ".example.net"} {
				if _, err := tx.InsertEntry(ctx, id, value, value, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: value}, true); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Manual remains explicit even though scheduled handoff is off.
	if err := s.SaveScanConfig(ctx, store.ScanConfig{Enabled: false, TemplateID: "fixture-template", NodeName: "fixture-node", PerTask: 50}); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	f := new(cliScanRecorder)
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	scanHandoffCLIEnv(t, dir, server.URL)
	return f, dir
}

func TestScanHandoffCLISelection(t *testing.T) {
	for _, tc := range []struct {
		name          string
		args          []string
		code, targets int
		onlyBeta      bool
	}{
		{"global", nil, 0, 3, false},
		{"program", []string{"--program", "fake/beta"}, 0, 2, true},
		{"program_target", []string{"--program", "fake/beta", "--targets", "shared.example.net"}, 0, 1, true},
		{"missing_program", []string{"--program", "fake/missing", "--targets", "shared.example.net"}, 1, 0, false},
		{"missing_target", []string{"--program", "fake/beta", "--targets", "missing.example.net"}, 1, 0, false},
		{"explicit_empty_target", []string{"--targets", ""}, 2, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := scanHandoffCLIFixture(t)
			var out, stderr bytes.Buffer
			code := scanHandoffCmd(tc.args, &out, &stderr)
			if code != tc.code {
				t.Fatalf("exit=%d want %d: %s", code, tc.code, stderr.String())
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			total := 0
			for _, task := range f.Tasks {
				total += len(task.Targets)
				if tc.onlyBeta && !strings.HasPrefix(task.Name, "huntdeck-fake-beta-") {
					t.Errorf("selected beta, got task %s", task.Name)
				}
				if tc.onlyBeta {
					for _, target := range task.Targets {
						if target == "alpha.example.net" {
							t.Error("another program entered the selected batch")
						}
					}
				}
			}
			if total != tc.targets || f.Starts != 0 {
				t.Fatalf("targets=%d starts=%d tasks=%d, want %d targets and 0 starts", total, f.Starts, len(f.Tasks), tc.targets)
			}
			if tc.code == 1 && !strings.Contains(stderr.String(), scanhandoff.ErrSelectionUnavailable.Error()) {
				t.Errorf("missing selection did not say why: %s", stderr.String())
			}
		})
	}
}

func TestScanHandoffCLIRejectsInvalidBeforeOpeningData(t *testing.T) {
	for _, args := range [][]string{{"--program", ""}, {"--program", "fake"}, {"--program", "fake/"}, {"--program", "fake/alpha/other"}, {"--program", "fake/.."}, {"--targets", ""}, {"--targets", ","}, {"--targets", "a.example.net,,b.example.net"}} {
		t.Run(strings.Join(args, "="), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "must-not-open")
			scanHandoffCLIEnv(t, dir, "http://127.0.0.1:1")
			var out, stderr bytes.Buffer
			if code := scanHandoffCmd(args, &out, &stderr); code != 2 {
				t.Errorf("invalid selector exit=%d: %s", code, stderr.String())
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Error("invalid selector opened the data directory")
			}
		})
	}
}

func TestScanHandoffCLIProgramKeepsSecondOpinion(t *testing.T) {
	for _, tc := range []struct {
		name, choice string
		targets      bool
		code         int
	}{
		{"block_named", scanhandoff.ActBlock, true, 1},
		{"confirm_named", scanhandoff.ActConfirmFirst, true, 0},
		{"confirm_program_only", scanhandoff.ActConfirmFirst, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := scanHandoffCLIFixture(t)
			var mu sync.Mutex
			calls := 0
			opinion := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"model": "fixture-model", "answers": map[string]any{"q": map[string]any{"type": "choice", "choice": tc.choice, "confidence": .99}}})
			}))
			defer opinion.Close()
			t.Setenv("HUNTDECK_JEV_URL", opinion.URL)
			t.Setenv("HUNTDECK_JEV_KEY", "fixture-opinion-key")
			args := []string{"--program", "fake/beta"}
			if tc.targets {
				args = append(args, "--targets", "shared.example.net")
			}
			var out, stderr bytes.Buffer
			if code := scanHandoffCmd(args, &out, &stderr); code != tc.code {
				t.Fatalf("exit=%d want %d: %s", code, tc.code, stderr.String())
			}
			mu.Lock()
			gotCalls := calls
			mu.Unlock()
			if gotCalls != 1 {
				t.Fatalf("opinion calls=%d, want 1", gotCalls)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if tc.code != 0 && len(f.Tasks) != 0 {
				t.Fatal("second opinion was bypassed")
			}
		})
	}
}
