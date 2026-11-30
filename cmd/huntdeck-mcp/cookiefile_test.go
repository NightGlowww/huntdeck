package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStdioCookieFileAuthenticationAndNoFallback(t *testing.T) {
	for _, mode := range []string{"session", "gateoff", "gateoff_on_protected", "rejected", "missing", "public", "malformed", "wrong_origin", "empty_path"} {
		t.Run(mode, func(t *testing.T) {
			value := fmt.Sprintf("v1|%d|fixture_cookie_nonce.fixture_cookie_signature", time.Now().Unix())
			var requests, authorized, tokens, logins, rpc atomic.Int32
			instance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == "/login" {
					logins.Add(1)
					http.SetCookie(w, &http.Cookie{Name: "hd_session", Value: value, Path: "/"})
					w.WriteHeader(303)
					return
				}
				bearer := r.Header.Get("Authorization")
				if bearer != "" {
					tokens.Add(1)
				}
				cookie, _ := r.Cookie("hd_session")
				accepted := mode == "gateoff" || (mode != "rejected" && cookie != nil && cookie.Value == value) || bearer == "Bearer fixture-legacy-token"
				if !accepted {
					http.Error(w, "refused", http.StatusUnauthorized)
					return
				}
				authorized.Add(1)
				switch r.URL.Path {
				case "/api/v1/status":
					_, _ = w.Write([]byte(`{"version":"cookie-file-fixture","platforms":[]}`))
				case "/mcp/rpc":
					rpc.Add(1)
					var req struct {
						ID     json.RawMessage `json:"id"`
						Params struct {
							Name string `json:"name"`
						} `json:"params"`
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil || req.Params.Name != "huntdeck_triage" {
						http.Error(w, "wrong delegation", 400)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": "cookie-file-server-model"}}}})
				default:
					http.Error(w, "wrong route", 404)
				}
			}))
			defer instance.Close()
			base, _ := url.Parse(instance.URL)
			path := filepath.Join(t.TempDir(), "private-cookie-input")
			body := fmt.Sprintf("# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: yes\n#HttpOnly_%s\tFALSE\t/\tFALSE\t%d\thd_session\t%s\n", base.Hostname(), time.Now().Unix()+3600, value)
			switch mode {
			case "gateoff", "gateoff_on_protected":
				body = "# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: no\n"
			case "malformed":
				body = "private-file-contents-must-not-appear"
			case "wrong_origin":
				body = strings.Replace(body, base.Hostname(), "different.example", 1)
			}
			if mode != "missing" && mode != "empty_path" {
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "public" {
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "empty_path" {
				path = ""
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestStdioUsesTheInstanceDecisionConfiguration$")
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "HUNTDECK_") && !strings.HasPrefix(entry, "HD_MCP_TEST_CHILD=") {
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "HD_MCP_TEST_CHILD=1", "HUNTDECK_URL="+instance.URL, "HUNTDECK_COOKIE_FILE="+path, "HUNTDECK_TOKEN=fixture-legacy-token", "HUNTDECK_PASSWORD=fixture-legacy-password")
			cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_status","arguments":{}}}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"huntdeck_triage","arguments":{"title":"Fixture","impact":"Fixture"}}}` + "\n")
			var out, stderr bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &stderr
			err := cmd.Run()
			invalid := mode != "session" && mode != "gateoff" && mode != "gateoff_on_protected" && mode != "rejected"
			if invalid {
				if err == nil || requests.Load() != 0 || out.Len() != 0 {
					t.Fatalf("invalid cookie file reached the instance or answered successfully: requests=%d", requests.Load())
				}
			} else {
				if err != nil {
					t.Fatalf("valid-format file stopped stdio: %v", err)
				}
				if mode == "rejected" || mode == "gateoff_on_protected" {
					if authorized.Load() != 0 || !strings.Contains(out.String(), `"isError":true`) {
						t.Fatal("rejected file authenticated with legacy credentials")
					}
				} else {
					if authorized.Load() != 2 || rpc.Load() != 1 || strings.Contains(out.String(), `"isError":true`) || !strings.Contains(out.String(), "cookie-file-server-model") {
						t.Fatal("cookie file did not authenticate both REST and delegated model calls")
					}
				}
			}
			if tokens.Load() != 0 || logins.Load() != 0 {
				t.Fatal("explicit cookie file used an old token or password")
			}
			for _, secret := range []string{value, "private-file-contents-must-not-appear", "fixture-legacy-password", "fixture-legacy-token"} {
				if strings.Contains(out.String()+stderr.String(), secret) {
					t.Fatal("stdio echoed credential input")
				}
			}
		})
	}
}
