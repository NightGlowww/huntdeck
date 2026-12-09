package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The page dropped the candidate read's error and rendered "nothing waiting",
// which reads as a quiet day over a database that could not be read.
func TestScanPageSaysWhenTheCandidatesCannotBeRead(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	// A dropped table is how the helpers ask what a page does when something is
	// unreadable; closing the pool would also fail the request, differently.
	if _, err := e.db.W.ExecContext(context.Background(), `DROP TABLE scan_handoffs`); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(c, "GET", "/scan", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scan page: %d", res.StatusCode)
	}
	if !strings.Contains(body, "could not read the candidates") {
		t.Fatalf("the page hid a failed read:\n%s", body[:min(400, len(body))])
	}
}

// The page says nothing has moved only when it has not: two hours of waiting with
// targets queued is the state that took an evening to notice by hand.
func TestStallFor(t *testing.T) {
	now := time.Date(2026, 11, 21, 4, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		last    time.Time
		waiting int
		want    time.Duration
	}{
		{"moved a minute ago", now.Add(-time.Minute), 10, 0},
		{"moved ninety minutes ago", now.Add(-90 * time.Minute), 10, 0},
		{"stuck for three hours", now.Add(-3 * time.Hour), 10, 3 * time.Hour},
		{"stuck but nothing waiting", now.Add(-3 * time.Hour), 0, 0},
		{"never handed over", time.Time{}, 10, 0},
	}
	for _, c := range cases {
		if got := scanhandoff.StalledFor(c.last, now, c.waiting); got != c.want {
			t.Errorf("%s: stallFor = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestScanBusyBannerDecodesQueueLimitWithoutRawErrBusyPrefix(t *testing.T) {
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/healthz") {
			_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":70}}`))
			return
		}
		var req struct {
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := `{}`
		switch req.Params.Name {
		case "list_scan_templates":
			text = `{"list":[{"id":"tpl","name":"Example template"}]}`
		case "list_nodes":
			text = `{"list":[{"name":"node","state":"1","queueLen":40}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}},
		})
	}))
	defer scanner.Close()

	e := newTestEnv(t, func(d *Deps) {
		d.ScanURL = scanner.URL
		d.ScanKey = config.Secret("ssk_fixture")
	})
	if err := e.store.SaveScanConfig(context.Background(), store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 50}); err != nil {
		t.Fatal(err)
	}
	res, _ := e.do(e.client(), http.MethodPost, "/scan/now", url.Values{}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("scan/now = %d", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if !strings.Contains(loc, "busy=queue-limit") {
		t.Fatalf("redirect = %q, want busy=queue-limit", loc)
	}
	_, body := e.do(e.client(), http.MethodGet, loc, nil, nil)
	if !strings.Contains(body, "Every online node is at its queue limit.") {
		t.Error("busy banner missing structured queue-limit message")
	}
	if strings.Contains(body, scanhandoff.ErrBusy.Error()) {
		t.Error("busy banner leaked raw ErrBusy prefix")
	}

	_, custom := e.do(e.client(), http.MethodGet, "/scan?busy="+url.QueryEscape("节点 node-sh-01 队列已积压"), nil, nil)
	if !strings.Contains(custom, "节点 node-sh-01 队列已积压") {
		t.Error("busy banner dropped scanner-specific busy reason")
	}
}

func TestScanPageOverhaulMarkers(t *testing.T) {
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/healthz") {
			_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":68}}`))
			return
		}
		var req struct {
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := `{}`
		switch req.Params.Name {
		case "list_scan_templates":
			text = `{"list":[{"id":"tpl","name":"Example template"}]}`
		case "list_nodes":
			text = `{"list":[{"name":"node","state":"1","version":"1.0"}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}},
		})
	}))
	defer scanner.Close()

	e := newTestEnv(t, func(d *Deps) {
		d.ScanURL = scanner.URL
		d.ScanKey = config.Secret("ssk_fixture")
	})
	ctx := t.Context()
	if err := e.store.MarkHandedOff(ctx, []store.ScanCandidate{{Target: "paused.example.com", Platform: "bugcrowd", Handle: "acme"}}, "task-paused"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetHandoffState(ctx, "task-paused", "paused", 2, time.Now()); err != nil {
		t.Fatal(err)
	}

	res, body := e.do(e.client(), http.MethodGet, "/scan", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/scan = %d", res.StatusCode)
	}
	for _, want := range []string{
		`scan-status has-mem`,
		`Scanner host`,
		`68%`,
		`<label class="toggle"><input type="checkbox" name="enabled"`,
		`class="scan-form-foot"`,
		`<table class="scan-preview-table cards">`,
		`data-copy-text=`,
		`data-select-all`,
		`data-need-selection`,
		`<span class="chip paused"`,
		`<div class="actions">`,
		`scan-nodes-grid`,
		`scan-node-card`,
		`/scan?state=paused#scan`,
		`formaction="/scan/stop"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/scan missing %q", want)
		}
	}
}

func TestScanStateFilterAndStopEndpoint(t *testing.T) {
	var stoppedIDs []string
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/healthz") {
			_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":72}}`))
			return
		}
		var req struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := `{}`
		switch req.Params.Name {
		case "list_scan_templates":
			text = `{"list":[{"id":"tpl","name":"Example template"}]}`
		case "list_nodes":
			text = `{"list":[{"name":"node-jp-01","state":"1","version":"1.9.20","running":"1","queueLen":4,"containerMem":42.5}]}`
		case "stop_task":
			if id, _ := req.Params.Arguments["id"].(string); id != "" {
				stoppedIDs = append(stoppedIDs, id)
			}
			text = `{"ok":true}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}},
		})
	}))
	defer scanner.Close()

	e := newTestEnv(t, func(d *Deps) {
		d.ScanURL = scanner.URL
		d.ScanKey = config.Secret("ssk_fixture")
	})
	ctx := t.Context()
	add := func(id, target, state string, st int) {
		if err := e.store.MarkHandedOff(ctx, []store.ScanCandidate{{Target: target, Platform: "bugcrowd", Handle: "acme"}}, id); err != nil {
			t.Fatal(err)
		}
		if state != "" {
			if err := e.store.SetHandoffState(ctx, id, state, st, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("task-q", "q.example.com", "queued", 0)
	add("task-d", "d.example.com", "done", 3)
	add("task-f", "f.example.com", "failed", 4)

	// Filtering to failed shows task-f only.
	res, filtered := e.do(e.client(), http.MethodGet, "/scan?state=failed", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /scan?state=failed = %d", res.StatusCode)
	}
	if !strings.Contains(filtered, "task-f") || strings.Contains(filtered, "task-d") || strings.Contains(filtered, "task-q") {
		t.Errorf("state=failed filter returned wrong rows")
	}

	// Stopping selected queued + done tasks only stops queued task-q and marks it paused.
	res, _ = e.do(e.client(), http.MethodPost, "/scan/stop", url.Values{"task": {"task-q", "task-d"}, "state": {"queued"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /scan/stop = %d", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if !strings.Contains(loc, "stopped=1") || !strings.Contains(loc, "state=queued") {
		t.Fatalf("unexpected stop redirect %q", loc)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "task-q" {
		t.Fatalf("stoppedIDs = %v, want [task-q]", stoppedIDs)
	}
	byID, err := e.store.HandoffTasksByID(ctx, []string{"task-q", "task-d"})
	if err != nil {
		t.Fatal(err)
	}
	if byID["task-q"].State != "paused" || byID["task-d"].State != "done" {
		t.Fatalf("states after stop = %+v", byID)
	}
}

func TestScanProjectAlignmentCacheAndQueueClearControls(t *testing.T) {
	var rateLimit atomic.Bool
	var startedIDs, stoppedIDs []string
	var createdBindProjects []string
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/healthz") {
			_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":82}}`))
			return
		}
		if rateLimit.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		var req struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := `{}`
		switch req.Params.Name {
		case "list_scan_templates":
			text = `{"list":[{"id":"tpl-1","name":"Fast Recon"}]}`
		case "list_nodes":
			text = `{"list":[{"name":"node-1","state":"1","version":"2.0.414","running":"0","queueLen":1}]}`
		case "list_projects":
			text = `{"list":[{"label":"bugcrowd","value":"","children":[{"value":"proj-1","label":"Acme"}]}]}`
		case "create_scan_task":
			bp, _ := req.Params.Arguments["bindProject"].(string)
			createdBindProjects = append(createdBindProjects, bp)
			text = `{"id":"task-created-1","bindProject":"` + bp + `"}`
		case "start_task":
			if id, _ := req.Params.Arguments["id"].(string); id != "" {
				startedIDs = append(startedIDs, id)
			}
			text = `{"ok":true}`
		case "stop_task":
			if id, _ := req.Params.Arguments["id"].(string); id != "" {
				stoppedIDs = append(stoppedIDs, id)
			}
			text = `{"ok":true}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}},
		})
	}))
	defer scanner.Close()

	e := newTestEnv(t, func(d *Deps) {
		d.ScanURL = scanner.URL
		d.ScanKey = config.Secret("ssk_fixture")
	})
	ctx := t.Context()
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		pid, err := tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "acme", Name: "Acme", State: "open", OffersBounty: true})
		if err != nil {
			return err
		}
		for _, dom := range []string{"a.acme.example", "b.acme.example"} {
			if _, err := tx.InsertEntry(ctx, pid, dom, dom, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: dom}, true); err != nil {
				return err
			}
		}
		return tx.RefreshScopeCounts(ctx, pid)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SaveScanConfig(ctx, store.ScanConfig{Enabled: true, TemplateID: "tpl-1", NodeName: "node-1", PerTask: 10, Kinds: []string{"domain"}}); err != nil {
		t.Fatal(err)
	}

	// Warm /scan: verifies project badge ("Acme") and project select render.
	res, body := e.do(e.client(), http.MethodGet, "/scan", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /scan = %d", res.StatusCode)
	}
	for _, want := range []string{`value="tpl-1" selected`, `value="node-1" selected`, "proj-1", "Acme", "/scan/clear-queue"} {
		if !strings.Contains(body, want) {
			t.Errorf("/scan missing %q", want)
		}
	}

	// Even when ScopeSentry immediately returns 429 on fresh calls, cached metadata
	// preserves template/node selects instead of blanking the configuration form.
	rateLimit.Store(true)
	res, bodyRate := e.do(e.client(), http.MethodGet, "/scan?state=queued", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /scan under 429 = %d", res.StatusCode)
	}
	if !strings.Contains(bodyRate, `value="tpl-1" selected`) || !strings.Contains(bodyRate, `value="node-1" selected`) {
		t.Errorf("rate-limited /scan lost saved template/node options")
	}
	rateLimit.Store(false)

	// Dismiss one target from waiting queue, then restore it, then clear the entire queue.
	res, _ = e.do(e.client(), http.MethodPost, "/scan/dismiss", url.Values{"target": {"a.acme.example"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "dismissed=1") {
		t.Fatalf("dismiss redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	waiting, err := e.store.ScanBacklog(ctx, []string{"domain"}, 10)
	if err != nil || len(waiting) != 1 || waiting[0].Target != "b.acme.example" {
		t.Fatalf("after dismiss waiting = %+v err=%v", waiting, err)
	}
	res, _ = e.do(e.client(), http.MethodPost, "/scan/restore-skipped", url.Values{}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "restored=1") {
		t.Fatalf("restore redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = e.do(e.client(), http.MethodPost, "/scan/clear-queue", url.Values{}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "cleared=2") {
		t.Fatalf("clear-queue redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if waiting, _ := e.store.ScanBacklog(ctx, []string{"domain"}, 10); len(waiting) != 0 {
		t.Fatalf("expected empty backlog after clear-queue, got %+v", waiting)
	}
	_, _ = e.store.ClearSkippedHandoffs(ctx)

	// Submit /scan/now with explicit project_id override.
	res, warmBody := e.do(e.client(), http.MethodGet, "/scan", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /scan before handoff = %d", res.StatusCode)
	}
	form := scanForm(t, warmBody, "/scan/now")
	form.Set("project_id", "proj-1")
	res, _ = e.do(e.client(), http.MethodPost, "/scan/now", form, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "created=1") {
		t.Fatalf("POST /scan/now redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if len(createdBindProjects) != 1 || createdBindProjects[0] != "proj-1" {
		t.Fatalf("createdBindProjects = %v, want [proj-1]", createdBindProjects)
	}

	// Test /scan/clear-queued and /scan/start on queued and paused tasks.
	if err := e.store.SetHandoffState(ctx, "task-created-1", "queued", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, _ = e.do(e.client(), http.MethodPost, "/scan/clear-queued", url.Values{"state": {"queued"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "stopped=1") {
		t.Fatalf("POST /scan/clear-queued = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "task-created-1" {
		t.Fatalf("stoppedIDs = %v, want [task-created-1]", stoppedIDs)
	}
	res, _ = e.do(e.client(), http.MethodPost, "/scan/start", url.Values{"task": {"task-created-1"}, "state": {"paused"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "started=1") {
		t.Fatalf("POST /scan/start = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if len(startedIDs) != 1 || startedIDs[0] != "task-created-1" {
		t.Fatalf("startedIDs = %v, want [task-created-1]", startedIDs)
	}
}
