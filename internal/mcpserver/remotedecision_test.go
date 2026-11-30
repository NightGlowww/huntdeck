package mcpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRemoteDecisionToolsUseInstanceProtocolNotLocalModel(t *testing.T) {
	var localCalls, rpcCalls atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		localCalls.Add(1)
		http.Error(w, "local model must not be called", 500)
	}))
	defer local.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/mcp/rpc" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-transport" || strings.Contains(string(body), "private-local-model-key") {
			http.Error(w, "wrong delegation", 400)
			return
		}
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(body, &req) != nil || req.Method != "tools/call" {
			http.Error(w, "bad RPC", 400)
			return
		}
		if req.Params.Name != "huntdeck_triage" && req.Params.Name != "huntdeck_policy_check" {
			http.Error(w, "wrong tool", 400)
			return
		}
		rpcCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": req.Params.Name + ": instance model"}}}})
	}))
	defer api.Close()
	for _, key := range []string{"", "private-local-model-key"} {
		s := New(api.URL, "", "fixture", true)
		s.Token = "fixture-transport"
		s.RemoteDecisions = true
		s.JevURL = local.URL
		s.JevKey = key
		for _, name := range []string{"huntdeck_triage", "huntdeck_policy_check"} {
			out, err := s.callTool(t.Context(), name, map[string]any{"title": "Synthetic finding", "impact": "Fixture only", "platform": "fake", "handle": "example", "plan": "Fixture plan"})
			if err != nil || out != name+": instance model" {
				t.Fatalf("%s did not delegate: %v", name, err)
			}
		}
	}
	if localCalls.Load() != 0 || rpcCalls.Load() != 4 {
		t.Fatalf("local calls=%d, RPC calls=%d", localCalls.Load(), rpcCalls.Load())
	}
}

func TestRemoteDecisionRefusesMalformedOrFailedAnswers(t *testing.T) {
	for _, body := range []string{
		`not JSON`,
		`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"wrong id"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"configuration unavailable"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"Configure the model in Settings."}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`,
	} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		s := New(api.URL, "", "fixture", false)
		s.RemoteDecisions = true
		if _, err := s.callTool(t.Context(), "huntdeck_triage", map[string]any{"title": "Fixture", "impact": "Fixture"}); err == nil {
			t.Error("invalid/failed remote response became a successful decision")
		}
		api.Close()
	}
}

func TestDecisionModelKeyNeverAppearsInToolAnswers(t *testing.T) {
	const key = "fixture-private-model-key"
	for _, failed := range []bool{false, true} {
		model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if failed {
				http.Error(w, "provider echoed "+key, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"model": key, "answers": map[string]any{"accept": map[string]any{"type": "noul", "noul": .8}, "evidence": map[string]any{"type": "noul", "noul": .9}}})
		}))
		s := New("http://127.0.0.1:1", "", "fixture", false)
		s.JevURL = model.URL
		s.JevKey = key
		out, err := s.callTool(t.Context(), "huntdeck_triage", map[string]any{"title": "Synthetic finding", "impact": "Fixture only"})
		if strings.Contains(out, key) || (err != nil && strings.Contains(err.Error(), key)) {
			t.Fatal("configured model key escaped in a tool answer")
		}
		if failed && err == nil {
			t.Error("provider failure became success")
		}
		if !failed && (err != nil || out == "") {
			t.Fatalf("successful provider returned no decision: %v", err)
		}
		model.Close()
	}
}

func TestDecisionToolDescriptionsUseServerSettings(t *testing.T) {
	wanted := map[string]bool{"huntdeck_triage": false, "huntdeck_policy_check": false}
	for _, tool := range tools {
		if _, ok := wanted[tool.Name]; !ok {
			continue
		}
		wanted[tool.Name] = true
		if strings.Contains(tool.Description, "HUNTDECK_") || !strings.Contains(tool.Description, "saved in HuntDeck Settings") {
			t.Errorf("%s still directs clients to repeat application model setup", tool.Name)
		}
	}
	for name, seen := range wanted {
		if !seen {
			t.Errorf("decision tool %s disappeared", name)
		}
	}
}
