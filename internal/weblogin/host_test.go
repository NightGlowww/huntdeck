package weblogin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("FAKE_WEBLOGIN_CHROME") == "1" {
		fakeWebloginChrome()
		return
	}
	os.Exit(m.Run())
}

func fakeWebloginChrome() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("Chromium 141.0.7390.54")
		return
	}
	in, out := os.NewFile(3, "in"), os.NewFile(4, "out")
	r := bufio.NewReader(in)
	nextTarget := 0
	var targets []map[string]any
	sessionToTarget := map[string]string{}
	activeTarget := ""
	pastedByTarget := map[string]string{}
	selectionByTarget := map[string]string{
		"t1": "tab-one-selection",
		"t2": "tab-two-selection",
	}
	for {
		raw, err := r.ReadBytes(0)
		if err != nil {
			return
		}
		var m struct {
			ID        int64          `json:"id"`
			Method    string         `json:"method"`
			SessionID string         `json:"sessionId"`
			Params    map[string]any `json:"params"`
		}
		_ = json.Unmarshal(bytes.TrimSuffix(raw, []byte{0}), &m)
		var result any = map[string]any{}
		switch m.Method {
		case "Browser.close":
			return
		case "Target.createTarget":
			nextTarget++
			id := fmt.Sprintf("t%d", nextTarget)
			targets = append(targets, map[string]any{
				"targetId": id,
				"type":     "page",
				"url":      "https://example.com/" + id,
			})
			if activeTarget == "" {
				activeTarget = id
			}
			result = map[string]any{"targetId": id}
		case "Target.getTargets":
			result = map[string]any{"targetInfos": targets}
		case "Target.attachToTarget":
			tid, _ := m.Params["targetId"].(string)
			sid := "s-" + tid
			sessionToTarget[sid] = tid
			result = map[string]any{"sessionId": sid}
		case "Target.activateTarget":
			tid, _ := m.Params["targetId"].(string)
			activeTarget = tid
		case "Input.insertText":
			tid := sessionToTarget[m.SessionID]
			txt, _ := m.Params["text"].(string)
			pastedByTarget[tid] += txt
		case "Runtime.evaluate":
			expr, _ := m.Params["expression"].(string)
			tid := sessionToTarget[m.SessionID]
			switch {
			case strings.Contains(expr, "document.hasFocus"):
				score := 0
				if tid == activeTarget {
					score = 2
				}
				result = map[string]any{"result": map[string]any{"value": score}}
			case strings.Contains(expr, "activeElement"):
				val := selectionByTarget[tid]
				if pastedByTarget[tid] != "" {
					val = pastedByTarget[tid]
				}
				result = map[string]any{"result": map[string]any{"value": val}}
			default:
				result = map[string]any{"result": map[string]any{"value": true}}
			}
		}
		b, _ := json.Marshal(map[string]any{"id": m.ID, "result": result})
		_, _ = out.Write(append(b, 0))
	}
}

func TestHostClipboardAndActiveTab(t *testing.T) {
	t.Setenv("FAKE_WEBLOGIN_CHROME", "1")
	ctx := context.Background()
	h := NewHost(Chrome{Path: os.Args[0], Headless: true})
	defer func() { _ = h.Close() }()

	// Closed browser returns ErrNotRunning.
	if err := h.PasteText(ctx, "123456"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("PasteText when closed = %v, want ErrNotRunning", err)
	}
	if _, err := h.CopySelection(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("CopySelection when closed = %v, want ErrNotRunning", err)
	}

	h.Register("hackerone", "", nil)
	h.Register("intigriti", "", nil)

	if err := h.Show(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	if err := h.Show(ctx, "intigriti"); err != nil {
		t.Fatal(err)
	}

	// Intigriti was activated last, so PasteText and CopySelection target intigriti (t2).
	got, err := h.CopySelection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != "tab-two-selection" {
		t.Fatalf("CopySelection on active tab = %q, want tab-two-selection", got)
	}
	if err := h.PasteText(ctx, "654321"); err != nil {
		t.Fatal(err)
	}
	got, err = h.CopySelection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != "654321" {
		t.Fatalf("after PasteText on t2, got %q, want 654321", got)
	}

	// Switch back to hackerone (t1): t1 selection is untouched and now active.
	if err := h.Show(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	got, err = h.CopySelection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != "tab-one-selection" {
		t.Fatalf("CopySelection after switching to t1 = %q, want tab-one-selection", got)
	}

	// Closing browser restores ErrNotRunning.
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.PasteText(ctx, "000000"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("PasteText after Close = %v, want ErrNotRunning", err)
	}
}

func TestCopySelectionJSGuardsPasswordInputs(t *testing.T) {
	if !strings.Contains(copySelectionJS, `'password'`) {
		t.Fatal("copySelectionJS must guard type=password")
	}
	if !strings.Contains(copySelectionJS, "selectionStart") || !strings.Contains(copySelectionJS, "getSelection") {
		t.Fatal("copySelectionJS missing input slice or window.getSelection fallback")
	}
}
