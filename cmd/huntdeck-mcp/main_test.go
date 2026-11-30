package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

// The helper runs the actual stdio entry point, not a second constructor in the
// test. Restoring the old environment-model path must change real HTTP calls.
func TestStdioUsesTheInstanceDecisionConfiguration(t *testing.T) {
	if os.Getenv("HD_MCP_TEST_CHILD") == "1" {
		// The test binary consumes its own flags. Only arguments after the
		// separator belong to the real CLI entry point under test.
		var cliArgs []string
		for i, arg := range os.Args[1:] {
			if arg == "--" {
				cliArgs = os.Args[i+2:]
				break
			}
		}
		os.Args = append([]string{os.Args[0]}, cliArgs...)
		main()
		os.Exit(0)
	}
	for _, mode := range []string{"token", "password"} {
		t.Run(mode, func(t *testing.T) {
			var legacyCalls, rpcCalls, logins atomic.Int32
			legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				legacyCalls.Add(1)
				_, _ = w.Write([]byte(`{"model":"wrong-environment-model","answers":{"accept":{"type":"noul","noul":0.8},"evidence":{"type":"noul","noul":0.9}}}`))
			}))
			defer legacy.Close()
			instance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login" {
					logins.Add(1)
					_ = r.ParseForm()
					if mode != "password" || r.PostFormValue("password") != "fixture-access-password" {
						http.Error(w, "bad login", http.StatusUnauthorized)
						return
					}
					http.SetCookie(w, &http.Cookie{Name: "hd_session", Value: "fixture-session", Path: "/"})
					w.WriteHeader(http.StatusSeeOther)
					return
				}
				if r.URL.Path != "/mcp/rpc" || r.Method != http.MethodPost {
					http.Error(w, "wrong endpoint", 404)
					return
				}
				cookie, _ := r.Cookie("hd_session")
				if (mode == "token" && r.Header.Get("Authorization") != "Bearer fixture-transport-key") || (mode == "password" && (cookie == nil || cookie.Value != "fixture-session")) {
					http.Redirect(w, r, "/login", http.StatusSeeOther)
					return
				}
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Params struct {
						Name      string         `json:"name"`
						Arguments map[string]any `json:"arguments"`
					} `json:"params"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "tools/call" || req.Params.Name != "huntdeck_triage" || req.Params.Arguments["title"] != "Synthetic finding" {
					http.Error(w, "wrong delegated request", 400)
					return
				}
				rpcCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": "instance-saved-model-result"}}}})
			}))
			defer instance.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestStdioUsesTheInstanceDecisionConfiguration$")
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "HUNTDECK_") && !strings.HasPrefix(entry, "HD_MCP_TEST_CHILD=") {
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "HD_MCP_TEST_CHILD=1", "HUNTDECK_URL="+instance.URL, "HUNTDECK_MCP_READONLY=1", "HUNTDECK_JEV_URL="+legacy.URL, "HUNTDECK_JEV_KEY=fixture-legacy-model-key", "HUNTDECK_JEV_MODEL=wrong-environment-model", "HUNTDECK_DECISION_PROVIDER=typesafe")
			if mode == "token" {
				cmd.Env = append(cmd.Env, "HUNTDECK_TOKEN=fixture-transport-key")
			} else {
				cmd.Env = append(cmd.Env, "HUNTDECK_PASSWORD=fixture-access-password")
			}
			cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"huntdeck_triage","arguments":{"title":"Synthetic finding","impact":"Fixture impact","in_scope":"Fixture scope","evidence":"Fixture only"}}}` + "\n")
			var out, stderr bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("stdio process: %v: %s", err, stderr.String())
			}
			if legacyCalls.Load() != 0 || rpcCalls.Load() != 1 || !strings.Contains(out.String(), "instance-saved-model-result") {
				t.Errorf("stdio did not delegate to saved server configuration: legacy calls=%d, RPC calls=%d", legacyCalls.Load(), rpcCalls.Load())
			}
			if strings.Contains(out.String(), "fixture-legacy-model-key") {
				t.Error("model secret reached the client output")
			}
			wantLogins := int32(0)
			if mode == "password" {
				wantLogins = 1
			}
			if logins.Load() != wantLogins {
				t.Errorf("login calls=%d, want %d", logins.Load(), wantLogins)
			}
			var result map[string]any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatalf("stdio output is not JSON-RPC: %v", err)
			}
			if fmt.Sprint(result["id"]) != "7" {
				t.Error("stdio changed the caller's request id")
			}
		})
	}
}
