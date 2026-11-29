package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

type contextScanner struct {
	mu      sync.Mutex
	targets []string
	starts  int
}

func (f *contextScanner) serve(w http.ResponseWriter, r *http.Request) {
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
	text := `{}`
	switch req.Params.Name {
	case "list_scan_templates":
		text = `{"list":[{"id":"tpl","name":"Example template"}]}`
	case "list_nodes":
		text = `{"list":[{"name":"node","state":"1"}]}`
	case "create_scan_task":
		f.mu.Lock()
		targets, _ := req.Params.Args["target"].(string)
		f.targets = append(f.targets, strings.Split(targets, "\n")...)
		f.mu.Unlock()
		text = `{"id":"selected-task"}`
	case "start_task":
		f.mu.Lock()
		f.starts++
		f.mu.Unlock()
		text = `{"ok":true}`
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}})
}

func newScanContextEnv(t *testing.T) (*testEnv, *contextScanner) {
	t.Helper()
	f := new(contextScanner)
	scanner := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(scanner.Close)
	e := newTestEnv(t, func(d *Deps) { d.ScanURL = scanner.URL; d.ScanKey = config.Secret("ssk_fixture") })
	if err := e.store.SaveScanConfig(context.Background(), store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 50}); err != nil {
		t.Fatal(err)
	}
	return e, f
}

func TestScanSelectionPreviewKeepsProgramAndTarget(t *testing.T) {
	e, f := newScanContextEnv(t)
	q := url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}, "from": {"/queue?platform=fake&page=2"}}
	res, body := e.do(e.client(), http.MethodGet, "/scan?"+q.Encode(), nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d", res.StatusCode)
	}
	if strings.Contains(body, "app.evil.example") || strings.Contains(body, "192.0.2.0/24") {
		t.Error("selected preview includes another program")
	}
	if !strings.Contains(body, `name="program" value="fake/acme"`) || !strings.Contains(body, `name="target" value="*.acme.example"`) || !strings.Contains(body, `name="exact" value="1"`) {
		t.Error("handoff form lost the selected program/target")
	}
	if !strings.Contains(body, `href="/queue?platform=fake&amp;page=2"`) {
		t.Error("preview lost the return filter and page")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.targets) != 0 || f.starts != 0 {
		t.Fatal("opening the preview started a scan")
	}
}

func TestScanSelectionSubmissionNeverFallsBackToGlobal(t *testing.T) {
	for _, target := range []string{"*.acme.example", "not-listed.example.net"} {
		t.Run(target, func(t *testing.T) {
			e, f := newScanContextEnv(t)
			res, _ := e.do(e.client(), http.MethodPost, "/scan/now", url.Values{"program": {"fake/acme"}, "target": {target}}, nil)
			if res.StatusCode != http.StatusSeeOther {
				t.Fatalf("submit: %d", res.StatusCode)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if target == "*.acme.example" {
				if len(f.targets) != 1 || f.targets[0] != target {
					t.Fatalf("selected %q, scanner got %v", target, f.targets)
				}
			} else if len(f.targets) != 0 || f.starts != 0 {
				t.Fatalf("unmatched selection fell back to %v", f.targets)
			}
			redirect, _ := url.Parse(res.Header.Get("Location"))
			if redirect.Query().Get("program") != "fake/acme" || redirect.Query().Get("target") != target {
				t.Error("result redirect lost the selection")
			}
		})
	}
}

func TestScanSelectionRejectsMalformedAndEmptyRequests(t *testing.T) {
	e, f := newScanContextEnv(t)
	for _, query := range []string{"program=", "program=fake", "program=fake/acme/other", "target=", "target=a.example%0Ab.example", "selected=1", "program=fake/acme&exact=1", "program=fake/acme&from=https://example.com/", "program=fake/acme&from=//example.com/", "program=fake/acme&from=/settings"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := "/scan?" + query
			var form url.Values
			if method == http.MethodPost {
				path = "/scan/now"
				form, _ = url.ParseQuery(query)
			}
			res, _ := e.do(e.client(), method, path, form, nil)
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %s: %d", method, query, res.StatusCode)
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.targets) != 0 || f.starts != 0 {
		t.Fatal("invalid requests created tasks")
	}
}

func TestScanSelectionPreviewWithoutScannerIsReadOnly(t *testing.T) {
	e := newTestEnv(t)
	res, body := e.do(e.client(), http.MethodGet, "/scan?program=fake/acme&target=api.acme.example", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "https://api.acme.example/v2") {
		t.Fatal("unconfigured preview lost its selection")
	}
	if strings.Contains(body, `action="/scan/now"`) {
		t.Fatal("unconfigured preview exposes a handoff form")
	}
}

func TestScanSelectionEligibilityChangedAfterPreview(t *testing.T) {
	e, f := newScanContextEnv(t)
	q := url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}}
	e.do(e.client(), http.MethodGet, "/scan?"+q.Encode(), nil, nil)
	ids, err := e.store.ProgramIDs(context.Background(), "fake")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetIgnored(context.Background(), ids["acme"], true); err != nil {
		t.Fatal(err)
	}
	q.Set("selected", "1")
	q.Set("exact", "1")
	res, _ := e.do(e.client(), http.MethodPost, "/scan/now", q, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("changed selection: %d", res.StatusCode)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.targets) != 0 || f.starts != 0 {
		t.Fatal("stale preview started a scan")
	}
}

func TestScanSelectionConfigurationSavePreservesContext(t *testing.T) {
	e, _ := newScanContextEnv(t)
	form := url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}, "from": {"/queue?one=1&page=2#list"}, "template_id": {"tpl"}, "node_name": {"node"}, "per_task": {"1"}}
	res, _ := e.do(e.client(), http.MethodPost, "/scan/save", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", res.StatusCode)
	}
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"program", "target", "from"} {
		if location.Query().Get(key) != form.Get(key) {
			t.Errorf("save lost %s", key)
		}
	}
	cfg, err := e.store.ScanConfigRow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TemplateID != "tpl" || cfg.NodeName != "node" || cfg.PerTask != 1 {
		t.Fatalf("configuration not saved: %+v", cfg)
	}
}
