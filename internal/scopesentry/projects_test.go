package scopesentry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProjectsGroupedAndEmpty(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":` + mustJSON(body) + `}]}}`))
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Key: "ssk_test"}

	body = `{"list":[{"label":"hackerone","value":"","children":[{"value":"6711a1b2c3d4e5f607182930","label":"Acme Corp"}]},{"label":"","value":"","children":[{"value":"6711a1b2c3d4e5f607182931","label":"Unlabeled"}]}]}`
	got, err := c.Projects(context.Background())
	if err != nil {
		t.Fatalf("Projects grouped: %v", err)
	}
	if len(got) != 2 || got[0].ID != "6711a1b2c3d4e5f607182930" || got[0].Name != "Acme Corp" || got[0].Tag != "hackerone" {
		t.Fatalf("unexpected grouped projects: %+v", got)
	}
	if got[1].ID != "6711a1b2c3d4e5f607182931" || got[1].Tag != "" {
		t.Fatalf("unexpected second project: %+v", got[1])
	}

	body = `{"list":[]}`
	empty, err := c.Projects(context.Background())
	if err != nil {
		t.Fatalf("Projects empty: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected 0 projects, got %+v", empty)
	}

	body = `{"data":[{"id":"proj-flat","name":"Flat Proj","tag":"bugcrowd"}]}`
	flat, err := c.Projects(context.Background())
	if err != nil {
		t.Fatalf("Projects flat: %v", err)
	}
	if len(flat) != 1 || flat[0].ID != "proj-flat" || flat[0].Name != "Flat Proj" || flat[0].Tag != "bugcrowd" {
		t.Fatalf("unexpected flat project: %+v", flat)
	}
}

func TestCreateProjectAndTaskDetailed(t *testing.T) {
	var seenTool string
	var seenArgs map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenTool = req.Params.Name
		seenArgs = req.Params.Arguments
		var resp string
		switch seenTool {
		case "create_project":
			resp = `{"success":true,"id":"proj-new-1"}`
		case "create_scan_task":
			resp = `{"success":true,"id":"task-new-1","bindProject":"proj-new-1"}`
		case "assign_tasks_project":
			resp = `{"updated":1,"requested":1}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": resp}},
			},
		})
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Key: "ssk_test"}
	pid, err := c.CreateProject(context.Background(), CreateProjectRequest{
		Name:     "Acme Corp",
		Tag:      "hackerone",
		Target:   "*.acme.example\napi.acme.example",
		Ignore:   "dev.acme.example",
		Template: "tpl-1",
		Node:     []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if pid != "proj-new-1" || seenTool != "create_project" {
		t.Fatalf("pid=%q tool=%q", pid, seenTool)
	}
	if seenArgs["tag"] != "hackerone" || seenArgs["ignore"] != "dev.acme.example" {
		t.Fatalf("unexpected create_project args: %+v", seenArgs)
	}

	res, err := c.CreateTaskDetailed(context.Background(), "huntdeck-h1-acme", "tpl-1", "node-1", []string{"api.acme.example"}, CreateOptions{
		ScanProfile: "recon",
		BindProject: pid,
		Ignore:      "dev.acme.example",
	})
	if err != nil {
		t.Fatalf("CreateTaskDetailed: %v", err)
	}
	if res.ID != "task-new-1" || res.BindProject != "proj-new-1" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if seenArgs["bindProject"] != "proj-new-1" || seenArgs["ignore"] != "dev.acme.example" || seenArgs["scanProfile"] != "recon" {
		t.Fatalf("unexpected create_scan_task args: %+v", seenArgs)
	}

	if err := c.AssignTasksProject(context.Background(), []string{"task-new-1"}, pid); err != nil {
		t.Fatalf("AssignTasksProject: %v", err)
	}
	if seenTool != "assign_tasks_project" || seenArgs["projectId"] != pid {
		t.Fatalf("unexpected assign_tasks_project args: %+v", seenArgs)
	}
}

func TestIsPermissionError(t *testing.T) {
	for _, msg := range []string{
		"scopesentry: insufficient scope project:read",
		"scopesentry tools/call: HTTP 403",
		"scopesentry: 权限不足",
		"scopesentry: unknown tool: list_projects",
	} {
		if !IsPermissionError(errors.New(msg)) {
			t.Errorf("IsPermissionError(%q) = false, want true", msg)
		}
	}
	for _, err := range []error{nil, ErrRateLimited, errors.New("scopesentry: connection refused")} {
		if IsPermissionError(err) {
			t.Errorf("IsPermissionError(%v) = true, want false", err)
		}
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
