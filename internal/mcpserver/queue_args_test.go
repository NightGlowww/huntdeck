package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The page's chips are the tool's arguments: a filter that never reaches the
// API would answer "what is worth hunting" with the whole queue.
func TestQueueToolPassesTheChips(t *testing.T) {
	srv := instance(t, "pw")
	s := New(srv.URL, "pw", "test", false)
	out, err := s.callTool(context.Background(), "huntdeck_queue", map[string]any{
		"limit": 1, "platform": "hackerone", "kind": "domain", "added": "7d",
		"paying": true, "bounty": true, "one": true, "program": "hackerone/acme", "scanned": "no", "offset": 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Rows []struct {
			Value string `json:"value"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Rows) == 0 {
		t.Fatalf("no rows: %.200s", out)
	}
	sent := d.Rows[0].Value
	for _, want := range []string{"platform=hackerone", "kind=domain", "added=7d", "paying=1", "bounty=1", "one=1", "program=hackerone%2Facme", "scanned=no", "offset=3"} {
		if !strings.Contains(sent, want) {
			t.Errorf("the tool did not send %q: %q", want, sent)
		}
	}
}

func TestQueueToolReadyParam(t *testing.T) {
	srv := instance(t, "pw")
	s := New(srv.URL, "pw", "test", false)
	call := func(args map[string]any) string {
		t.Helper()
		out, err := s.callTool(context.Background(), "huntdeck_queue", args)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Rows []struct {
				Value string `json:"value"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatal(err)
		}
		if len(d.Rows) == 0 {
			t.Fatalf("no rows: %.200s", out)
		}
		return d.Rows[0].Value
	}

	if sent := call(map[string]any{"ready": true}); !strings.Contains(sent, "ready=1") {
		t.Errorf("ready=true did not send ready=1: %q", sent)
	}
	if sent := call(map[string]any{"ready": false}); strings.Contains(sent, "ready=") {
		t.Errorf("ready=false unexpectedly sent ready query param: %q", sent)
	}
	if sent := call(map[string]any{}); strings.Contains(sent, "ready=") {
		t.Errorf("omitted ready unexpectedly sent ready query param: %q", sent)
	}
}

func TestQueueToolArtexParam(t *testing.T) {
	srv := instance(t, "pw")
	s := New(srv.URL, "pw", "test", false)
	call := func(args map[string]any) string {
		t.Helper()
		out, err := s.callTool(context.Background(), "huntdeck_queue", args)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Rows []struct {
				Value string `json:"value"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatal(err)
		}
		if len(d.Rows) == 0 {
			t.Fatalf("no rows: %.200s", out)
		}
		return d.Rows[0].Value
	}

	if sent := call(map[string]any{"artex": true}); !strings.Contains(sent, "artex=1") {
		t.Errorf("artex=true did not send artex=1: %q", sent)
	}
	if sent := call(map[string]any{"artex": false}); strings.Contains(sent, "artex=") {
		t.Errorf("artex=false unexpectedly sent artex query param: %q", sent)
	}
	if sent := call(map[string]any{}); strings.Contains(sent, "artex=") {
		t.Errorf("omitted artex unexpectedly sent artex query param: %q", sent)
	}
}
