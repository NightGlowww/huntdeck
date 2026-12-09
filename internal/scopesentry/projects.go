package scopesentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Project is one ScopeSentry project returned by list_projects.
type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

// CreateProjectRequest carries the parameters for ScopeSentry's create_project MCP tool.
type CreateProjectRequest struct {
	Name     string
	Tag      string
	Target   string
	Ignore   string
	Template string
	Node     []string
}

type tagGroupJSON struct {
	Label    string `json:"label"`
	Value    string `json:"value"`
	Children []struct {
		Value string `json:"value"`
		Label string `json:"label"`
	} `json:"children"`
	// Flat fallback fields in case list returns Project objects directly.
	ID   string `json:"id"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

// Projects lists projects registered on ScopeSentry.
// ScopeSentry's list_projects returns tag groups: {"list":[{"label":"<tag>","children":[{"value":"<id>","label":"<name>"}]}]}.
// Flat project arrays are also accepted as a fallback.
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	raw, err := c.Call(ctx, "list_projects", map[string]any{})
	if err != nil {
		return nil, err
	}
	var env struct {
		List []tagGroupJSON `json:"list"`
		Data []tagGroupJSON `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		var flat []Project
		if ferr := json.Unmarshal([]byte(raw), &flat); ferr == nil {
			return flat, nil
		}
		return nil, fmt.Errorf("scopesentry: list_projects: %w", err)
	}
	items := env.List
	if len(items) == 0 && len(env.Data) > 0 {
		items = env.Data
	}
	out := make([]Project, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if len(item.Children) > 0 || (item.Value == "" && item.ID == "" && item.Name == "") {
			tag := strings.TrimSpace(item.Label)
			for _, child := range item.Children {
				id := strings.TrimSpace(child.Value)
				name := strings.TrimSpace(child.Label)
				if id == "" || seen[id] {
					continue
				}
				seen[id] = true
				out = append(out, Project{ID: id, Name: name, Tag: tag})
			}
			continue
		}
		id := strings.TrimSpace(item.ID)
		if id == "" {
			id = strings.TrimSpace(item.Value)
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = strings.TrimSpace(item.Label)
		}
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, Project{ID: id, Name: name, Tag: strings.TrimSpace(item.Tag)})
	}
	return out, nil
}

// CreateProject creates (or updates/reuses by name) a project on ScopeSentry and returns its ObjectID.
func (c *Client) CreateProject(ctx context.Context, req CreateProjectRequest) (string, error) {
	name := strings.TrimSpace(req.Name)
	target := strings.TrimSpace(req.Target)
	if name == "" || target == "" {
		return "", fmt.Errorf("scopesentry: create_project: name and target are required")
	}
	args := map[string]any{
		"name":   name,
		"target": target,
	}
	if tag := strings.TrimSpace(req.Tag); tag != "" {
		args["tag"] = tag
	}
	if ignore := strings.TrimSpace(req.Ignore); ignore != "" {
		args["ignore"] = ignore
	}
	if tpl := strings.TrimSpace(req.Template); tpl != "" {
		args["template"] = tpl
	}
	var nodes []string
	for _, n := range req.Node {
		if n = strings.TrimSpace(n); n != "" {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) > 0 {
		args["node"] = nodes
	}
	raw, err := c.Call(ctx, "create_project", args)
	if err != nil {
		return "", err
	}
	var out struct {
		ID   string `json:"id"`
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return "", fmt.Errorf("scopesentry: create_project: %w", err)
	}
	if out.ID != "" {
		return out.ID, nil
	}
	if out.Data.ID != "" {
		return out.Data.ID, nil
	}
	return "", fmt.Errorf("scopesentry: create_project answered %s", truncate(raw, 200))
}

// AssignTasksProject binds existing ScopeSentry task IDs to projectID.
func (c *Client) AssignTasksProject(ctx context.Context, taskIDs []string, projectID string) error {
	clean := make([]string, 0, len(taskIDs))
	for _, id := range taskIDs {
		if id = strings.TrimSpace(id); id != "" {
			clean = append(clean, id)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	_, err := c.Call(ctx, "assign_tasks_project", map[string]any{
		"ids":       clean,
		"projectId": strings.TrimSpace(projectID),
	})
	return err
}

// IsPermissionError reports whether err looks like an insufficient ssk_ key scope
// or unknown optional MCP tool, allowing graceful degradation for optional project calls.
func IsPermissionError(err error) bool {
	if err == nil || errors.Is(err, ErrRateLimited) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"http 403",
		"forbidden",
		"permission",
		"insufficient scope",
		"missing scope",
		"requires scope",
		"project:read",
		"project:write",
		"unauthorized",
		"not allowed",
		"unknown tool",
		"权限",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}
