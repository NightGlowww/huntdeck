package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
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
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/scan missing %q", want)
		}
	}
}
