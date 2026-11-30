package mcpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSerializedToolSchemasHaveValidRequiredProperties(t *testing.T) {
	const listRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, transport := range []string{"stdio", "http"} {
		t.Run(transport, func(t *testing.T) {
			s := New("http://127.0.0.1:1", "", "fixture", false)
			var body []byte
			if transport == "stdio" {
				var out bytes.Buffer
				if err := s.Run(t.Context(), strings.NewReader(listRequest+"\n"), &out); err != nil {
					t.Fatal(err)
				}
				body = out.Bytes()
			} else {
				w := httptest.NewRecorder()
				s.HTTPHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://fixture.example/mcp/rpc", strings.NewReader(listRequest)))
				if w.Code != http.StatusOK {
					t.Fatalf("tools/list HTTP %d", w.Code)
				}
				body = w.Body.Bytes()
			}
			var response struct {
				Result struct {
					Tools []struct {
						Name        string                     `json:"name"`
						InputSchema map[string]json.RawMessage `json:"inputSchema"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(body, &response); err != nil {
				t.Fatal(err)
			}
			if len(response.Result.Tools) != len(tools) || len(response.Result.Tools) == 0 {
				t.Fatal("serialized list did not cover the whole registry")
			}
			optional := map[string]bool{"huntdeck_queue": false, "huntdeck_stats": false}
			for _, tool := range response.Result.Tools {
				var properties map[string]json.RawMessage
				if err := json.Unmarshal(tool.InputSchema["properties"], &properties); err != nil || properties == nil {
					t.Errorf("%s has no properties object", tool.Name)
					continue
				}
				var required []string
				if raw, exists := tool.InputSchema["required"]; exists {
					if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &required) != nil {
						t.Errorf("%s required is not a string array", tool.Name)
						continue
					}
				}
				for _, name := range required {
					if name == "" {
						t.Errorf("%s serialized an empty required property", tool.Name)
					}
					if _, exists := properties[name]; !exists {
						t.Errorf("%s requires undeclared property %q", tool.Name, name)
					}
				}
				if _, wanted := optional[tool.Name]; wanted {
					optional[tool.Name] = true
					if len(required) != 0 {
						t.Errorf("%s must keep all arguments optional, got required=%v", tool.Name, required)
					}
				}
			}
			for name, seen := range optional {
				if !seen {
					t.Errorf("optional tool %s was missing from tools/list", name)
				}
			}
		})
	}
}

func TestOptionalQueueAndStatsAcceptEmptyArguments(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			http.Error(w, "empty arguments unexpectedly gained filters", http.StatusBadRequest)
			return
		}
		mu.Lock()
		calls[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/queue":
			_, _ = w.Write([]byte(`{"rows":[]}`))
		case "/api/v1/stats":
			_, _ = w.Write([]byte(`{"totals":[]}`))
		default:
			http.Error(w, "unexpected endpoint", http.StatusNotFound)
		}
	}))
	defer api.Close()
	s := New(api.URL, "", "fixture", false)
	for _, name := range []string{"huntdeck_queue", "huntdeck_stats"} {
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": map[string]any{}}})
		var out bytes.Buffer
		if err := s.Run(t.Context(), bytes.NewReader(append(payload, '\n')), &out); err != nil {
			t.Fatal(err)
		}
		var response struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out.Bytes(), &response); err != nil || response.Result.IsError || len(response.Result.Content) != 1 {
			t.Fatalf("%s rejected {}", name)
		}
		if !json.Valid([]byte(response.Result.Content[0].Text)) {
			t.Errorf("%s returned invalid business data", name)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls["/api/v1/queue"] != 1 || calls["/api/v1/stats"] != 1 {
		t.Fatalf("empty arguments did not reach both business endpoints: %v", calls)
	}
}
