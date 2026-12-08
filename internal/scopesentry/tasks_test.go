package scopesentry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsBusyRecognisesAllScopeSentryRefusals(t *testing.T) {
	cases := []string{
		"同前缀「h1-example」的队列里已有 15 个任务，为避免单一来源占满队列，请等待其中部分完成再继续创建",
		"容器内存已用 91.2%，接近上限，已拒绝启动扫描任务",
		"主机可用内存 10% 低于阈值，已拒绝启动扫描任务",
		"磁盘可用空间 1.2 GB 不足，已拒绝启动扫描任务",
	}
	for _, msg := range cases {
		if !IsBusy(errors.New(msg)) {
			t.Errorf("IsBusy(%q) = false, want true", msg)
		}
	}
}

func TestNodeRunningCountAndJSONFields(t *testing.T) {
	var n Node
	err := json.Unmarshal([]byte(`{
		"name": "node-jp-01",
		"state": "1",
		"running": "2",
		"queueLen": 18,
		"containerMem": 84.5,
		"stalled": true
	}`), &n)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !n.Online() || n.RunningCount() != 2 || n.QueueLen != 18 || !n.Stalled || n.ContainerMem != 84.5 {
		t.Fatalf("unexpected decoded node: %+v", n)
	}
}

func TestCreateTaskWithOptionsScanProfile(t *testing.T) {
	var seenArgs map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenArgs = req.Params.Arguments
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": `{"id":"task-123"}`},
				},
			},
		})
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
	id, err := c.CreateTaskWithOptions(context.Background(), "h1-acme-1", "tpl-1", "node-1", []string{"example.com"}, CreateOptions{ScanProfile: "recon"})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	if id != "task-123" {
		t.Fatalf("id = %q, want task-123", id)
	}
	if got, _ := seenArgs["scanProfile"].(string); got != "recon" {
		t.Fatalf("scanProfile = %q, want recon (args=%v)", got, seenArgs)
	}

	seenArgs = nil
	if _, err := c.CreateTask(context.Background(), "h1-acme-2", "tpl-1", "node-1", []string{"example.com"}); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, ok := seenArgs["scanProfile"]; ok {
		t.Fatalf("CreateTask unexpectedly sent scanProfile: %v", seenArgs)
	}
}

func TestStateUnknownAndStoppedByUser(t *testing.T) {
	t.Run("deleted task error maps to ErrUnknownTask", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"isError": true,
					"content": []map[string]any{
						{"type": "text", "text": "任务不存在"},
					},
				},
			})
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
		_, err := c.State(context.Background(), "missing-id")
		if !errors.Is(err, ErrUnknownTask) {
			t.Fatalf("err = %v, want ErrUnknownTask", err)
		}
	})

	t.Run("stoppedByUser maps active status to paused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": `{"id":"t-1","name":"n","status":1,"progress":40,"stoppedByUser":true}`},
					},
				},
			})
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
		st, err := c.State(context.Background(), "t-1")
		if err != nil {
			t.Fatalf("State: %v", err)
		}
		if st.Status != 2 || StateReading(st.Status) != "paused" {
			t.Fatalf("status = %d (%s), want 2 (paused)", st.Status, StateReading(st.Status))
		}
	})

	t.Run("terminal status stays terminal even with stoppedByUser", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": `{"id":"t-2","name":"n","status":3,"progress":100,"stoppedByUser":true}`},
					},
				},
			})
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
		st, err := c.State(context.Background(), "t-2")
		if err != nil {
			t.Fatalf("State: %v", err)
		}
		if st.Status != 3 {
			t.Fatalf("status = %d, want 3", st.Status)
		}
	})
}

func TestStopTask(t *testing.T) {
	t.Run("stops task via stop_task MCP tool", func(t *testing.T) {
		var seenTool string
		var seenID string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Params struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			seenTool = req.Params.Name
			seenID, _ = req.Params.Arguments["id"].(string)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": `{"ok":true,"id":"t-stop-1"}`}},
				},
			})
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
		if err := c.StopTask(context.Background(), "t-stop-1"); err != nil {
			t.Fatalf("StopTask: %v", err)
		}
		if seenTool != "stop_task" || seenID != "t-stop-1" {
			t.Fatalf("called tool=%q id=%q, want stop_task / t-stop-1", seenTool, seenID)
		}
	})

	t.Run("maps missing task to ErrUnknownTask", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": "任务不存在"}},
				},
			})
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
		if err := c.StopTask(context.Background(), "missing-id"); !errors.Is(err, ErrUnknownTask) {
			t.Fatalf("StopTask missing err = %v, want ErrUnknownTask", err)
		}
	})
}
