package web

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/mcpserver"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

const fixtureTriageRequest = `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"huntdeck_triage","arguments":{"title":"Synthetic finding","impact":"Synthetic impact","in_scope":"Fixture scope","evidence":"Fixture only"}}}`

type savedMCPModel struct {
	server                          *httptest.Server
	calls                           atomic.Int32
	provider, model, key, workspace string
}

func newSavedMCPModel(t *testing.T, provider, model, key, workspace string) *savedMCPModel {
	t.Helper()
	f := &savedMCPModel{provider: provider, model: model, key: key, workspace: workspace}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := "/v1/systemone"
		if provider == "bailian" {
			path = "/"
		}
		var body struct {
			Model string `json:"model"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || r.URL.Path != path || body.Model != model || r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("X-Bailian-Workspace-Id") != workspace {
			http.Error(w, "wrong applied model configuration", 400)
			return
		}
		f.calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"model": model, "answers": map[string]any{"accept": map[string]any{"type": "noul", "noul": .8}, "evidence": map[string]any{"type": "noul", "noul": .9}}})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func TestHTTPMCPUsesSavedConfigurationAfterNewServerLifecycle(t *testing.T) {
	first := newSavedMCPModel(t, "typesafe", "saved-model-first", "fixture-secret-first", "")
	second := newSavedMCPModel(t, "bailian", "saved-model-second", "fixture-secret-second", "fixture-workspace")
	legacy := newSavedMCPModel(t, "typesafe", "ignored-environment-model", "fixture-secret-legacy", "")
	const accessPassword = "fixture-mcp-lifecycle-password"
	env := map[string]string{"HUNTDECK_PASSWORD": accessPassword}
	source := config.Source{LookupEnv: func(key string) (string, bool) { value, ok := env[key]; return value, ok }, ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }}
	var saved *overrides.Saved
	restarts := &fakeRestarter{}
	bootstrap := newTestEnv(t, func(d *Deps) {
		saved = overrides.New(d.Store, t.TempDir(), source)
		if err := saved.Initialize(t.Context()); err != nil {
			t.Fatal(err)
		}
		d.Accounts = saved
		d.Restart = restarts
		d.Password = accessPassword
	})
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if res, _ := bootstrap.do(client, http.MethodPost, "/login", url.Values{"password": {accessPassword}, "next": {"/settings"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("fixture login: %d", res.StatusCode)
	}
	saveModel := func(model *savedMCPModel) {
		t.Helper()
		form := url.Values{"group": {"jev"}, "HUNTDECK_JEV_URL": {model.server.URL}, "HUNTDECK_JEV_KEY": {model.key}, "HUNTDECK_JEV_MODEL": {model.model}, "HUNTDECK_DECISION_PROVIDER": {model.provider}, "HUNTDECK_BAILIAN_WORKSPACE_ID": {model.workspace}, "HUNTDECK_JEV_PROXY": {""}}
		res, _ := bootstrap.do(client, http.MethodPost, "/settings/accounts", form, nil)
		if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "accounts-saved") {
			t.Fatalf("model save was not accepted: HTTP %d", res.StatusCode)
		}
	}
	startSaved := func() http.Handler {
		t.Helper()
		cfg, err := saved.Config(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		handler, err := NewHandler(Deps{Store: bootstrap.store, DB: pinger{}, Log: slog.New(slog.DiscardHandler), Version: "fixture", Accounts: saved,
			Password: cfg.Password.Reveal(), ReadOnly: cfg.ReadOnly, JevURL: cfg.JevURL, JevKey: cfg.JevKey, JevModel: cfg.JevModel, JevProxy: cfg.JevProxy, JevProvider: cfg.JevProvider, JevAccountID: cfg.JevAccountID, JevWorkspaceID: cfg.JevWorkspaceID})
		if err != nil {
			t.Fatal(err)
		}
		return handler
	}
	type appliedHandler struct{ handler http.Handler }
	var current atomic.Pointer[appliedHandler]
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current.Load().handler.ServeHTTP(w, r)
	}))
	t.Cleanup(endpoint.Close)
	adapter := mcpserver.New(endpoint.URL, accessPassword, "fixture", true)
	adapter.RemoteDecisions = true
	ask := func(want string) {
		t.Helper()
		var out bytes.Buffer
		if err := adapter.Run(t.Context(), strings.NewReader(fixtureTriageRequest+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, want) || strings.Contains(text, `"isError":true`) {
			t.Fatalf("MCP did not use the applied saved model %s: %s", want, text)
		}
		for _, model := range []*savedMCPModel{first, second, legacy} {
			if strings.Contains(text, model.key) {
				t.Error("model credential reached the stdio client")
			}
		}
	}
	saveModel(first)
	current.Store(&appliedHandler{handler: startSaved()})
	ask(first.model)
	// Environment changes after initialization cannot reconfigure application
	// features. Saving the second model has to survive this stale environment.
	env["HUNTDECK_JEV_URL"] = legacy.server.URL
	env["HUNTDECK_JEV_KEY"] = legacy.key
	env["HUNTDECK_JEV_MODEL"] = legacy.model
	saveModel(second)
	ask(first.model) // still applied until the requested restart
	current.Store(&appliedHandler{handler: startSaved()})
	ask(second.model) // the same stdio client and URL use the new applied model
	if first.calls.Load() != 2 || second.calls.Load() != 1 || legacy.calls.Load() != 0 {
		t.Fatalf("model calls first/second/legacy=%d/%d/%d", first.calls.Load(), second.calls.Load(), legacy.calls.Load())
	}
	if len(restarts.asked) != 2 {
		t.Fatalf("saving did not request both configuration restarts: %v", restarts.asked)
	}
}
