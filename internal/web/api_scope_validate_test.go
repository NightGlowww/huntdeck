package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

func validateBatch(t *testing.T, e *testEnv, body string, want int) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/api/v1/scope/validate", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		t.Fatalf("scope validation: got %d (%v), want %d: %.250s", res.StatusCode, err, want, b)
	}
	if !json.Valid(b) {
		t.Fatal("invalid JSON")
	}
	return string(b)
}

func TestScopeValidation(t *testing.T) {
	e := newTestEnv(t)
	poll := func(entries ...platform.ScopeEntry) {
		t.Helper()
		e.fake.SetScope("evil", entries...)
		if _, err := e.syncer.Poll(t.Context(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
			t.Fatal(err)
		}
	}
	keep := platform.ScopeEntry{PlatformID: "5", InScope: true, AssetType: scope.AssetCIDR, Identifier: "192.0.2.0/24"}
	gone := platform.ScopeEntry{PlatformID: "3", InScope: true, AssetType: scope.AssetDomain, Identifier: "shop.acme.example"}
	exclude := platform.ScopeEntry{PlatformID: "6", InScope: true, AssetType: scope.AssetDomain, Identifier: "off.example.net"}
	poll(keep, gone, exclude)
	exclude.InScope = false
	poll(keep, exclude)
	p, err := e.store.Program(t.Context(), "fake", "evil")
	if err != nil || p.ScopeCheckedAt == nil {
		t.Fatalf("seed: %v", err)
	}
	var removed *time.Time
	for _, en := range p.Entries {
		if en.Identifier == gone.Identifier {
			removed = en.RemovedAt
		}
	}
	if removed == nil {
		t.Fatal("seed did not record removal")
	}
	body := validateBatch(t, e, `{"program":"fake/evil","hosts":["shop.acme.example","192.0.2.7","off.example.net","new.example.net","shop.acme.example","https://user:do-not-echo@example.net",""]}`, 200)
	if strings.Contains(body, "do-not-echo") {
		t.Fatal("echoed invalid user information")
	}
	var response struct {
		All     bool `json:"all_in_scope"`
		Results []struct {
			Program, Status, Via string
			In                   bool       `json:"in_scope"`
			Removed              *time.Time `json:"removed_at"`
			Checked              *time.Time `json:"scope_checked_at"`
		}
	}
	want := []string{"removed", "in_scope", "excluded", "unknown", "removed", "invalid", "invalid"}
	if err := json.Unmarshal([]byte(body), &response); err != nil || response.All || len(response.Results) != len(want) {
		t.Fatalf("batch: %v %s", err, body)
	}
	for i, v := range response.Results {
		if v.Status != want[i] || v.In != (i == 1) || v.Program != "fake/evil" || v.Checked == nil || !v.Checked.Equal(*p.ScopeCheckedAt) {
			t.Errorf("%d: %+v", i, v)
		}
		if v.Status == "removed" && (v.Removed == nil || !removed.Equal(*v.Removed) || v.Via != gone.Identifier) {
			t.Errorf("lost removal evidence: %+v", v)
		}
		if v.Status == "excluded" && v.Removed == nil {
			t.Error("lost in-place revocation time")
		}
		if v.Status == "unknown" && v.Removed != nil {
			t.Error("invented a removal")
		}
	}
	poll(keep, gone, exclude)
	body = validateBatch(t, e, `{"program":"fake/evil","hosts":["shop.acme.example"]}`, 200)
	if !strings.Contains(body, `"all_in_scope": true`) || !strings.Contains(body, `"removed_at": null`) {
		t.Fatalf("revival: %s", body)
	}
	if err := e.store.Write(t.Context(), func(tx *store.Tx) error { return tx.MarkScopeUnavailable(t.Context(), p.ID) }); err != nil {
		t.Fatal(err)
	}
	body = validateBatch(t, e, `{"program":"fake/evil","hosts":["shop.acme.example"]}`, 200)
	if !strings.Contains(body, `"status": "unavailable"`) || strings.Contains(body, `"in_scope": true`) {
		t.Fatalf("unavailable: %s", body)
	}
}

func TestScopeValidationBoundaries(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"hosts":["shop.acme.example"]}`, 400},
		{`{"program":"fake/acme","hosts":[]}`, 400},
		{`{"program":"fake/acme","hosts":["x.example"]}` + strings.Repeat(" ", 4<<20), 413},
		{`{"program":"fake/acme","hosts":["x.example"],"unrecognized":true}`, 400},
		{`{"program":"fake/acme","hosts":["x.example"]}{}`, 400},
		{`{"program":"fake/missing","hosts":["x.example"]}`, 404},
		{`{"program":"fake/acme","hosts":["x.example"],"max_age_seconds":-1}`, 400},
		{`{"program":"fake/acme","hosts":[` + strings.Repeat(`"a.example",`, 5000) + `"a.example"]}`, 413},
	} {
		validateBatch(t, e, tc.body, tc.status)
	}
	if len(e.poller.calls) != 0 {
		t.Fatal("validation started a poll")
	}
}

func TestScopeValidationMCP(t *testing.T) {
	e := newTestEnv(t)
	const rpc = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_scope_validate","arguments":{"program":"fake/acme","hosts":["shop.acme.example","admin.acme.example","shop.acme.example"]}}}`
	status, body := mcpRequest(t, e.client(), e.srv.URL+"/mcp/rpc", rpc, "", nil)
	var reply struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if status != 200 || json.Unmarshal([]byte(body), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 {
		t.Fatalf("MCP: %d %.300s", status, body)
	}
	var b struct{ Results []struct{ Status string } }
	if err := json.Unmarshal([]byte(reply.Result.Content[0].Text), &b); err != nil || len(b.Results) != 3 || b.Results[0].Status != "in_scope" || b.Results[1].Status != "excluded" || b.Results[2].Status != "in_scope" {
		t.Fatalf("MCP response: %v %+v", err, b)
	}
}

func TestScopeValidationWithdrawnPath(t *testing.T) {
	e := newTestEnv(t)
	// Retain the wildcard but withdraw a narrower URL. The hostname and
	// unrelated path must not inherit that withdrawal.
	e.fake.SetScope("acme",
		platform.ScopeEntry{PlatformID: "1", InScope: true, AssetType: scope.AssetWildcard, Identifier: "*.acme.example"},
		platform.ScopeEntry{PlatformID: "2", AssetType: scope.AssetURL, Identifier: "admin.acme.example"})
	if _, err := e.syncer.Poll(t.Context(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	body := validateBatch(t, e, `{"program":"fake/acme","hosts":["https://api.acme.example/v2/me?x=do-not-echo","api.acme.example/v20","api.acme.example","admin.acme.example","api.acme.example/%2e%2e/admin","a.acme.example:bad","https://api.acme.example/v2%2fsecret","ftp://api.acme.example"]}`, 200)
	var b struct {
		Results []struct {
			Status    string
			RemovedAt *time.Time `json:"removed_at"`
		}
	}
	want := []string{"review", "in_scope", "in_scope", "excluded", "invalid", "invalid", "invalid", "invalid"}
	if json.Unmarshal([]byte(body), &b) != nil || len(b.Results) != len(want) || strings.Contains(body, "do-not-echo") {
		t.Fatalf("unsafe or incomplete response")
	}
	for i, v := range b.Results {
		if v.Status != want[i] || (v.RemovedAt != nil) != (i == 0) {
			t.Errorf("input %d: %+v", i, v)
		}
	}
}

func TestScopeValidationAgeAndProgramState(t *testing.T) {
	e := newTestEnv(t)
	p, err := e.store.Program(t.Context(), "fake", "acme")
	if err != nil || p.ScopeCheckedAt == nil {
		t.Fatalf("seed: %v", err)
	}
	// Simulate an old check without making time pass or editing a real database.
	old := store.New(e.db, func() time.Time { return time.Now().Add(-72 * time.Hour) })
	if err := old.Write(t.Context(), func(tx *store.Tx) error { return tx.MarkScopeChecked(t.Context(), p.ID) }); err != nil {
		t.Fatal(err)
	}
	const q = `{"program":"fake/acme","hosts":["shop.acme.example"],"max_age_seconds":3600}`
	var b struct {
		Results []struct {
			Status string
			In     bool       `json:"in_scope"`
			At     *time.Time `json:"removed_at"`
		}
	}
	check := func(status string, removed bool) {
		t.Helper()
		body := validateBatch(t, e, q, 200)
		if json.Unmarshal([]byte(body), &b) != nil || len(b.Results) != 1 || b.Results[0].Status != status || b.Results[0].In || (b.Results[0].At != nil) != removed {
			t.Fatal(body)
		}
	}
	check("stale", false)
	if err := e.store.Write(t.Context(), func(tx *store.Tx) error { return tx.MarkProgramRemoved(t.Context(), p.ID) }); err != nil {
		t.Fatal(err)
	}
	check("program_removed", true)
}

// The generic sample's status "ok" is a server health value. An inventory
// example must show how a withdrawn item affects the batch.
func TestScopeValidationExample(t *testing.T) {
	o, err := loadOpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/scope/validate"
	op := o.spec.Paths[path]["post"]
	if op == nil {
		t.Fatal("missing inventory operation")
	}
	rendered := o.docOp(http.MethodPost, path, op, "http://127.0.0.1", "fake", "acme", true)
	var example apiScopeValidationJSON
	if err := json.Unmarshal([]byte(rendered.Sample), &example); err != nil {
		t.Fatal(err)
	}
	if example.AllInScope || len(example.Results) != 2 || example.Results[0].InScope || example.Results[0].Status != "removed" || example.Results[0].RemovedAt == nil || !example.Results[1].InScope || example.Results[1].RemovedAt != nil {
		t.Fatalf("misleading scope example: %s", rendered.Sample)
	}
}
