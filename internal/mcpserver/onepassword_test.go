package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOnePasswordTools(t *testing.T) {
	var gotStatusMethod, gotStatusPath string
	var gotVerifyMethod, gotVerifyPath, gotVerifyContentType, gotVerifyBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/1password/status":
			gotStatusMethod = r.Method
			gotStatusPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"configured":true,"provider":"service_account","connected":true,"default_vault_set":true,"creds_vault_set":false,"environment_set":true,"auto_sync_creds":false,"browser_extension":true,"bindings":3,"local_secret_groups":1,"held_test_cred_programs":2,"startup_errors":[],"groups":[]}`)
		case "/api/v1/1password/verify":
			gotVerifyMethod = r.Method
			gotVerifyPath = r.URL.Path
			gotVerifyContentType = r.Header.Get("Content-Type")
			b, _ := io.ReadAll(r.Body)
			gotVerifyBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"total":3,"passed":3,"failed":0,"results":[{"scope":"settings","group":"hackerone","field":"H1_TOKEN","ok":true}]}`)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Both tools must be listed even on a read-only MCP server (Write: false).
	s := New(srv.URL, "", "test", true)
	got := session(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(got["1"], &list); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tl := range list.Tools {
		seen[tl.Name] = true
	}
	for _, want := range []string{"huntdeck_onepassword_status", "huntdeck_onepassword_verify"} {
		if !seen[want] {
			t.Errorf("tools/list missing %s", want)
		}
	}

	statusOut, err := s.callTool(context.Background(), "huntdeck_onepassword_status", nil)
	if err != nil {
		t.Fatalf("huntdeck_onepassword_status: %v", err)
	}
	if gotStatusMethod != http.MethodGet || gotStatusPath != "/api/v1/1password/status" {
		t.Errorf("status request = %s %s", gotStatusMethod, gotStatusPath)
	}
	var statusJSON map[string]any
	if err := json.Unmarshal([]byte(statusOut), &statusJSON); err != nil {
		t.Fatalf("status output not valid JSON: %v", err)
	}
	if statusJSON["configured"] != true || statusJSON["provider"] != "service_account" {
		t.Errorf("unexpected status payload: %v", statusJSON)
	}

	verifyOut, err := s.callTool(context.Background(), "huntdeck_onepassword_verify", nil)
	if err != nil {
		t.Fatalf("huntdeck_onepassword_verify: %v", err)
	}
	if gotVerifyMethod != http.MethodPost || gotVerifyPath != "/api/v1/1password/verify" {
		t.Errorf("verify request = %s %s", gotVerifyMethod, gotVerifyPath)
	}
	if gotVerifyContentType != "application/json" || gotVerifyBody != "{}" {
		t.Errorf("verify content-type=%q body=%q, want application/json and {}", gotVerifyContentType, gotVerifyBody)
	}
	var verifyJSON map[string]any
	if err := json.Unmarshal([]byte(verifyOut), &verifyJSON); err != nil {
		t.Fatalf("verify output not valid JSON: %v", err)
	}
	if verifyJSON["ok"] != true || verifyJSON["total"] != float64(3) {
		t.Errorf("unexpected verify payload: %v", verifyJSON)
	}
}
