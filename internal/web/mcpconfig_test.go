package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/mcpserver"
)

func TestHTTPMCPUsesTheAppliedConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, provider, path, model, key, workspace string
	}{
		{"first", "typesafe", "/v1/systemone", "fixture-model-first", "fixture-key-first", ""},
		{"after settings restart", "bailian", "/", "fixture-model-second", "fixture-key-second", "fixture-workspace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Model string `json:"model"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Model != tc.model || r.URL.Path != tc.path ||
					r.Header.Get("Authorization") != "Bearer "+tc.key || r.Header.Get("X-Bailian-Workspace-Id") != tc.workspace {
					http.Error(w, "wrong applied configuration", http.StatusBadRequest)
					return
				}
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"model":%q,"answers":{"accept":{"type":"noul","noul":0.8},"evidence":{"type":"noul","noul":0.9}}}`, tc.model)
			}))
			defer model.Close()
			s := &server{Deps: Deps{JevURL: model.URL, JevKey: config.Secret(tc.key), JevModel: tc.model, JevProvider: tc.provider, JevWorkspaceID: tc.workspace}}
			for range 2 {
				r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_triage","arguments":{"title":"Synthetic finding","impact":"Synthetic impact","target":"example.com","evidence":"Fixture only"}}}`))
				r = withMCPLocalAddr(r, model.Listener.Addr())
				w := httptest.NewRecorder()
				s.mcpRPC(w, r)
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.model) || strings.Contains(w.Body.String(), `"isError":true`) {
					t.Fatalf("HTTP MCP did not use this running configuration: %s", w.Body.String())
				}
			}
			if calls.Load() != 2 {
				t.Fatal("the configured fixture did not receive both requests")
			}
		})
	}
}

func TestHTTPMCPKeepsToolBudgetAcrossRequests(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"version":"fixture"}`))
	}))
	defer api.Close()
	s := &server{}
	for i := range 121 {
		r := httptest.NewRequest(http.MethodPost, api.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_status","arguments":{}}}`))
		r = withMCPLocalAddr(r, api.Listener.Addr())
		w := httptest.NewRecorder()
		s.mcpRPC(w, r)
		limited := strings.Contains(w.Body.String(), "too many calls")
		if limited != (i == 120) {
			t.Fatalf("request %d did not share the documented 120-call budget", i+1)
		}
	}
	if calls.Load() != 120 {
		t.Fatalf("loopback received %d calls; the refusal must precede a request", calls.Load())
	}
}

// New stdio processes do not get fresh server-side model budgets: the expensive
// calls all terminate in this running HTTP instance's shared MCP state.
func TestHTTPMCPDecisionBudgetIsSharedByStdioClients(t *testing.T) {
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"model":"budget-fixture-model","answers":{"accept":{"type":"noul","noul":0.8},"evidence":{"type":"noul","noul":0.9}}}`))
	}))
	defer model.Close()
	s := &server{Deps: Deps{JevURL: model.URL, JevKey: config.Secret("fixture-budget-key"), JevModel: "budget-fixture-model"}}
	endpoint := httptest.NewServer(http.HandlerFunc(s.mcpRPC))
	defer endpoint.Close()
	for i := range 121 {
		adapter := mcpserver.New(endpoint.URL, "", "fixture", true)
		adapter.RemoteDecisions = true
		var out bytes.Buffer
		if err := adapter.Run(t.Context(), strings.NewReader(fixtureTriageRequest+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		limited := strings.Contains(out.String(), "too many calls")
		if limited != (i == 120) {
			t.Fatalf("stdio client %d did not share the server budget", i+1)
		}
		if i < 120 && !strings.Contains(out.String(), "budget-fixture-model") {
			t.Fatalf("client %d did not reach the configured model", i+1)
		}
	}
	if calls.Load() != 120 {
		t.Fatalf("model received %d requests, want 120", calls.Load())
	}
}
