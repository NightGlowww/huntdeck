package web

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The queue API used to answer a different question than the page: the chips'
// filters were accepted and ignored. These pin that they now apply, and that a
// boolean written the way a script writes it is understood.
func TestQueueAPIAppliesTheChips(t *testing.T) {
	e := newTestEnv(t, func(*Deps) {})
	if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	get := func(q string) (int, apiQueueJSON) {
		res, body := e.do(e.client(), http.MethodGet, "/api/v1/queue?"+q, nil, nil)
		var out apiQueueJSON
		if res.StatusCode == http.StatusOK {
			if err := json.Unmarshal([]byte(body), &out); err != nil {
				t.Fatal(err)
			}
		}
		return res.StatusCode, out
	}

	code, all := get("limit=50")
	if code != http.StatusOK || len(all.Rows) == 0 {
		t.Fatalf("unfiltered queue: %d, %d rows", code, len(all.Rows))
	}
	// one=1 keeps one row per program.
	_, one := get("limit=50&one=true")
	seen := map[string]bool{}
	for _, r := range one.Rows {
		key := r.Platform + "/" + r.Handle
		if seen[key] {
			t.Errorf("%s appears twice under one=1", key)
		}
		seen[key] = true
	}
	if len(one.Rows) > len(all.Rows) {
		t.Errorf("one=1 returned more rows (%d) than unfiltered (%d)", len(one.Rows), len(all.Rows))
	}
	// ready=1 and artex=1 are parsed without error and accepted alongside other filters.
	if code, _ := get("ready=1&one=true"); code != http.StatusOK {
		t.Errorf("ready=1&one=true: %d, want 200", code)
	}
	res, raw := e.do(e.client(), http.MethodGet, "/api/v1/queue?artex=1&one=true", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Errorf("artex=1&one=true: %d, want 200", res.StatusCode)
	}
	var artexOut apiQueueJSON
	if err := json.Unmarshal([]byte(raw), &artexOut); err != nil {
		t.Fatalf("artex=1 invalid JSON: %v", err)
	}
	for _, row := range artexOut.Rows {
		if !row.ArtexReady {
			t.Errorf("artex=1 returned row %s/%s %s with artex_ready=false", row.Platform, row.Handle, row.Value)
		}
	}
	// Programs API (v1 and v2) exposes v8 testability fields and never emits null for authorized_roots or authorized_hosts_and_paths.
	for _, path := range []string{"/api/v1/programs/fake/acme", "/api/v2/programs/fake/acme"} {
		prRes, prBody := e.do(e.client(), http.MethodGet, path, nil, nil)
		if prRes.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, prRes.StatusCode)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(prBody), &doc); err != nil {
			t.Fatalf("%s: invalid JSON: %v", path, err)
		}
		tb, ok := doc["testability"].(map[string]any)
		if !ok {
			t.Fatalf("%s: missing testability object", path)
		}
		for _, k := range []string{"staging_only_scope", "verified_payout_90d", "zero_valid_history", "artex_ready"} {
			if _, ok := tb[k].(bool); !ok {
				t.Errorf("%s: testability.%s missing or not bool: %T", path, k, tb[k])
			}
		}
		if _, ok := tb["authorized_roots"].([]any); !ok {
			t.Errorf("%s: testability.authorized_roots must be array, got %T", path, tb["authorized_roots"])
		}
		if _, ok := tb["authorized_hosts_and_paths"].([]any); !ok {
			t.Errorf("%s: testability.authorized_hosts_and_paths must be array, got %T", path, tb["authorized_hosts_and_paths"])
		}
	}
	// A window that does not parse is a 400, not a silently ignored filter.
	if code, _ := get("added=abc"); code != http.StatusBadRequest {
		t.Errorf("added=abc: %d, want 400", code)
	}
}
