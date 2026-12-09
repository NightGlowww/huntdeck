package scanhandoff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/store"
)

type projectFakeScanner struct {
	mu           sync.Mutex
	projects     []scopesentry.Project
	listErrCode  int
	createErr    string
	createdProjs []map[string]any
	createdTasks []map[string]any
}

func (f *projectFakeScanner) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":80}}`))
			return
		}
		var req struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()

		var text string
		isErr := false
		switch req.Params.Name {
		case "list_nodes":
			text = `{"list":[{"name":"node-1","state":"1","queueLen":0,"running":"0"}]}`
		case "get_console_info":
			text = `{"memFreePercent":80}`
		case "list_projects":
			if f.listErrCode != 0 {
				w.WriteHeader(f.listErrCode)
				return
			}
			groups := map[string][]map[string]any{}
			for _, p := range f.projects {
				groups[p.Tag] = append(groups[p.Tag], map[string]any{"value": p.ID, "label": p.Name})
			}
			var out []map[string]any
			for tag, kids := range groups {
				out = append(out, map[string]any{"label": tag, "value": "", "children": kids})
			}
			b, _ := json.Marshal(map[string]any{"list": out})
			text = string(b)
		case "create_project":
			if f.createErr != "" {
				isErr = true
				text = f.createErr
				break
			}
			f.createdProjs = append(f.createdProjs, req.Params.Arguments)
			name, _ := req.Params.Arguments["name"].(string)
			tag, _ := req.Params.Arguments["tag"].(string)
			id := "proj-" + slug(name)
			f.projects = append(f.projects, scopesentry.Project{ID: id, Name: name, Tag: tag})
			text = `{"success":true,"id":"` + id + `"}`
		case "create_scan_task":
			f.createdTasks = append(f.createdTasks, req.Params.Arguments)
			bp, _ := req.Params.Arguments["bindProject"].(string)
			id := "task-" + string(rune('a'+len(f.createdTasks)))
			b, _ := json.Marshal(map[string]any{"success": true, "id": id, "bindProject": bp})
			text = string(b)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"isError": isErr,
				"content": []map[string]any{{"type": "text", "text": text}},
			},
		})
	}))
}

func seedProgramWithOutOfScope(t *testing.T, st *store.Store, plat, handle, name string, inScope, outScope []string) {
	t.Helper()
	ctx := context.Background()
	if err := st.Write(ctx, func(tx *store.Tx) error {
		id, err := tx.UpsertProgram(ctx, plat, platform.Program{Handle: handle, Name: name, State: "open", OffersBounty: true})
		if err != nil {
			return err
		}
		for _, target := range inScope {
			if _, err := tx.InsertEntry(ctx, id, target, target, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: target}, true); err != nil {
				return err
			}
		}
		for _, target := range outScope {
			if _, err := tx.InsertEntry(ctx, id, target, target, platform.ScopeEntry{InScope: false, AssetType: "domain", Identifier: target}, true); err != nil {
				return err
			}
		}
		return tx.RefreshScopeCounts(ctx, id)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHandoffMatchesOrCreatesProjectAndPersistsAttribution(t *testing.T) {
	ctx := context.Background()
	st := newHandoffStore(t)
	seedProgramWithOutOfScope(t, st, "bugcrowd", "existing-co", "Existing Co", []string{"a.existing.example"}, []string{"oos.existing.example"})
	seedProgramWithOutOfScope(t, st, "hackerone", "fresh-org", "Fresh Org", []string{"app.fresh.example", "api.fresh.example"}, []string{"admin.fresh.example"})

	if err := st.SaveScanConfig(ctx, store.ScanConfig{
		Enabled:    true,
		TemplateID: "tpl-1",
		NodeName:   "node-1",
		PerTask:    1,
	}); err != nil {
		t.Fatal(err)
	}

	fake := &projectFakeScanner{
		projects: []scopesentry.Project{
			{ID: "proj-existing-1", Name: "Existing Co", Tag: "bugcrowd"},
		},
	}
	srv := fake.server(t)
	defer srv.Close()

	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "ssk_test"}, true, Options{})
	if err != nil {
		t.Fatalf("RunWith: %v", err)
	}
	if sum.Tasks != 3 || sum.ProjectsCreated != 1 {
		t.Fatalf("summary = %+v, want tasks=3 projectsCreated=1", sum)
	}
	if len(fake.createdProjs) != 1 {
		t.Fatalf("create_project calls = %d, want 1", len(fake.createdProjs))
	}
	if got := fake.createdProjs[0]["name"]; got != "Fresh Org" {
		t.Fatalf("created project name = %v, want Fresh Org", got)
	}
	if tgt, _ := fake.createdProjs[0]["target"].(string); !strings.Contains(tgt, "app.fresh.example") || !strings.Contains(tgt, "api.fresh.example") {
		t.Fatalf("created project target missing full scope: %q", tgt)
	}
	if got := fake.createdTasks[0]["bindProject"]; got != "proj-existing-1" {
		t.Fatalf("existing task bindProject = %v, want proj-existing-1", got)
	}
	if ig := fake.createdTasks[0]["ignore"]; ig != "oos.existing.example" {
		t.Fatalf("existing task ignore = %v, want oos.existing.example", ig)
	}
	for i := 1; i < len(fake.createdTasks); i++ {
		if got := fake.createdTasks[i]["bindProject"]; got != "proj-fresh-org" {
			t.Fatalf("task %d bindProject = %v, want proj-fresh-org", i, got)
		}
	}

	byTask, _, err := st.RecentHandoffsFiltered(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundExisting := false
	foundCreated := false
	for _, b := range byTask {
		if b.ProjectID == "proj-existing-1" && b.ProjectName == "Existing Co" {
			foundExisting = true
		}
		if b.ProjectID == "proj-fresh-org" && b.ProjectName == "Fresh Org" {
			foundCreated = true
		}
	}
	if !foundExisting || !foundCreated {
		t.Fatalf("expected both existing and created project attributions in %+v", byTask)
	}
}

func TestHandoffDegradesCleanlyWithoutProjectScope(t *testing.T) {
	ctx := context.Background()
	st := newHandoffStore(t)
	if err := st.SaveScanConfig(ctx, store.ScanConfig{
		Enabled:    true,
		TemplateID: "tpl-1",
		NodeName:   "node-1",
		PerTask:    10,
	}); err != nil {
		t.Fatal(err)
	}
	seed(t, st, []string{"only.example.com"})

	fake := &projectFakeScanner{listErrCode: http.StatusForbidden}
	srv := fake.server(t)
	defer srv.Close()

	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "ssk_test"}, true, Options{})
	if err != nil {
		t.Fatalf("RunWith should degrade cleanly on 403 list_projects, got: %v", err)
	}
	if sum.Tasks != 1 || sum.ProjectsCreated != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if _, hasBP := fake.createdTasks[0]["bindProject"]; hasBP {
		t.Fatalf("unexpected bindProject when list_projects forbidden: %+v", fake.createdTasks[0])
	}
}

func TestHandoffExplicitProjectOverride(t *testing.T) {
	ctx := context.Background()
	st := newHandoffStore(t)
	if err := st.SaveScanConfig(ctx, store.ScanConfig{
		Enabled:    true,
		TemplateID: "tpl-1",
		NodeName:   "node-1",
		PerTask:    10,
	}); err != nil {
		t.Fatal(err)
	}
	seed(t, st, []string{"override.example.com"})

	fake := &projectFakeScanner{
		projects: []scopesentry.Project{{ID: "proj-manual-9", Name: "Manual Target", Tag: "bugcrowd"}},
	}
	srv := fake.server(t)
	defer srv.Close()

	sum, err := RunWith(ctx, st, &scopesentry.Client{BaseURL: srv.URL, Key: "ssk_test"}, true, Options{ProjectID: "proj-manual-9"})
	if err != nil {
		t.Fatalf("RunWith: %v", err)
	}
	if sum.Tasks != 1 || sum.ProjectsCreated != 0 || len(fake.createdProjs) != 0 {
		t.Fatalf("summary=%+v createdProjs=%d", sum, len(fake.createdProjs))
	}
	if got := fake.createdTasks[0]["bindProject"]; got != "proj-manual-9" {
		t.Fatalf("bindProject = %v, want proj-manual-9", got)
	}
}
