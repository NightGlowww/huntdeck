package scopesentry

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Template is one scan template on the ScopeSentry side.
type Template struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Node is one scan node. ScopeSentry reports most fields as strings, and
// "state" is its online flag (1 online, 0 offline).
type Node struct {
	Name         string  `json:"name"`
	State        string  `json:"state"`
	Version      string  `json:"version"`
	Running      string  `json:"running"`
	ContainerMem float64 `json:"containerMem"`
	Stalled      bool    `json:"stalled"`
	// QueueLen is how many tasks are waiting for this node. ScopeSentry caps it
	// per node (TASK_QUEUE_MAX_PER_NODE, default 40) and refuses more.
	QueueLen int `json:"queueLen"`
}

// Online reports whether the node is up.
func (n Node) Online() bool { return n.State == "1" }

// RunningCount parses the scanner's running-task string into an integer count.
func (n Node) RunningCount() int {
	v, err := strconv.Atoi(strings.TrimSpace(n.Running))
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// Templates lists the scan templates a task can name.
func (c *Client) Templates(ctx context.Context) ([]Template, error) {
	raw, err := c.Call(ctx, "list_scan_templates", map[string]any{"pageIndex": 1, "pageSize": 100})
	if err != nil {
		return nil, err
	}
	return decodeList[Template](raw, "list", "data")
}

// Nodes lists the scan nodes.
func (c *Client) Nodes(ctx context.Context) ([]Node, error) {
	raw, err := c.Call(ctx, "list_nodes", map[string]any{})
	if err != nil {
		return nil, err
	}
	return decodeList[Node](raw, "list", "nodes", "data")
}

// CreateOptions configures optional parameters passed to create_scan_task.
type CreateOptions struct {
	ScanProfile string // "" for full template scan, "recon" for asset discovery only
	BindProject string // optional ScopeSentry project ObjectID to bind the task to
	Ignore      string // optional ignore rules (one per line)
}

// CreateTaskResult holds the created task ID and any bound project ID returned by ScopeSentry.
type CreateTaskResult struct {
	ID          string `json:"id"`
	BindProject string `json:"bindProject"`
}

// CreateTask creates a scan task for the given targets and returns its id.
// template is a template id from Templates; node is a node name from Nodes.
func (c *Client) CreateTask(ctx context.Context, name, template, node string, targets []string) (string, error) {
	return c.CreateTaskWithOptions(ctx, name, template, node, targets, CreateOptions{})
}

// CreateTaskWithOptions creates a scan task with optional profile parameters.
// Note that ScopeSentry's create_scan_task already enqueues the task immediately;
// callers should not follow it with StartTask unless resuming a paused task.
func (c *Client) CreateTaskWithOptions(ctx context.Context, name, template, node string, targets []string, opt CreateOptions) (string, error) {
	res, err := c.CreateTaskDetailed(ctx, name, template, node, targets, opt)
	return res.ID, err
}

// CreateTaskDetailed creates a scan task with full options and returns both the
// task ID and the resolved ScopeSentry project ID when returned by the server.
func (c *Client) CreateTaskDetailed(ctx context.Context, name, template, node string, targets []string, opt CreateOptions) (CreateTaskResult, error) {
	if len(targets) == 0 {
		return CreateTaskResult{}, fmt.Errorf("scopesentry: no targets")
	}
	args := map[string]any{
		"name":         name,
		"node":         []string{node},
		"template":     template,
		"target":       joinTargets(targets),
		"targetSource": "general",
	}
	if p := strings.TrimSpace(opt.ScanProfile); p != "" {
		args["scanProfile"] = p
	}
	if bp := strings.TrimSpace(opt.BindProject); bp != "" {
		args["bindProject"] = bp
	}
	if ig := strings.TrimSpace(opt.Ignore); ig != "" {
		args["ignore"] = ig
	}
	raw, err := c.Call(ctx, "create_scan_task", args)
	if err != nil {
		return CreateTaskResult{}, busy(err)
	}
	var out struct {
		ID          string `json:"id"`
		BindProject string `json:"bindProject"`
		Data        struct {
			ID          string `json:"id"`
			BindProject string `json:"bindProject"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return CreateTaskResult{}, fmt.Errorf("scopesentry: create_scan_task: %w", err)
	}
	id := out.ID
	if id == "" {
		id = out.Data.ID
	}
	if id == "" {
		return CreateTaskResult{}, fmt.Errorf("scopesentry: create_scan_task answered %s", truncate(raw, 200))
	}
	bp := out.BindProject
	if bp == "" {
		bp = out.Data.BindProject
	}
	return CreateTaskResult{ID: id, BindProject: bp}, nil
}

// StartTask queues a created task.
func (c *Client) StartTask(ctx context.Context, id string) error {
	_, err := c.Call(ctx, "start_task", map[string]any{"id": id})
	return err
}

// StopTask pauses/cancels a queued or running task on ScopeSentry.
func (c *Client) StopTask(ctx context.Context, id string) error {
	_, err := c.Call(ctx, "stop_task", map[string]any{"id": id})
	if isUnknownTaskError(err) {
		return ErrUnknownTask
	}
	return err
}

// joinTargets writes targets the way the target field expects: one per line.
func joinTargets(targets []string) string {
	out := ""
	for i, t := range targets {
		if i > 0 {
			out += "\n"
		}
		out += t
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// decodeList reads a list answer in whichever wrapper the tool used.
func decodeList[T any](raw string, keys ...string) ([]T, error) {
	var probe map[string]any
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return nil, err
	}
	for _, k := range keys {
		v, ok := probe[k]
		if !ok {
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		var out []T
		if err := json.Unmarshal(b, &out); err == nil && len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("scopesentry: no list in %s", truncate(raw, 200))
}
