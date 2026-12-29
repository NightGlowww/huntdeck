package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A program page that scans in place. Every scanner and decision model here is
// a local httptest server and every program a synthetic fake: no test in this
// file reaches a real scanner, model or network.

// programScanner is a fake ScopeSentry that counts every request it receives
// (so "opening the page calls nobody" is a number, not a hope) and keeps the
// arguments of each task it was asked to create.
type programScanner struct {
	mu       sync.Mutex
	requests int
	creates  []map[string]any
	queueLen int
}

func (f *programScanner) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	queueLen := f.queueLen
	f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/healthz") {
		_, _ = w.Write([]byte(`{"host":{"memAvailablePercent":70}}`))
		return
	}
	var req struct {
		Params struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	text := `{}`
	switch req.Params.Name {
	case "list_scan_templates":
		text = `{"list":[{"id":"tpl","name":"Example template"}]}`
	case "list_nodes":
		b, _ := json.Marshal(map[string]any{"list": []map[string]any{{"name": "node", "state": "1", "queueLen": queueLen}}})
		text = string(b)
	case "create_scan_task":
		f.mu.Lock()
		f.creates = append(f.creates, req.Params.Args)
		f.mu.Unlock()
		text = `{"id":"program-task"}`
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}})
}

func (f *programScanner) counts() (requests, creates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, len(f.creates)
}

func newProgramScanEnv(t *testing.T, with ...func(*Deps)) (*testEnv, *programScanner) {
	t.Helper()
	f := new(programScanner)
	scanner := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(scanner.Close)
	e := newTestEnv(t, append([]func(*Deps){func(d *Deps) {
		d.ScanURL = scanner.URL
		d.ScanKey = config.Secret("ssk_fixture")
	}}, with...)...)
	if err := e.store.SaveScanConfig(context.Background(), store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: 50}); err != nil {
		t.Fatal(err)
	}
	return e, f
}

var (
	scanFormRe  = regexp.MustCompile(`(?s)<form class="scan-now-form".*?</form>`)
	hiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

// scanFormOf returns exactly what the browser would post from the program's
// Scan button, read out of the rendered page.
func scanFormOf(t *testing.T, body string) url.Values {
	t.Helper()
	form := scanFormRe.FindString(body)
	if form == "" {
		t.Fatalf("the page has no scan form:\n%s", body[:min(600, len(body))])
	}
	out := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(form, -1) {
		out.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return out
}

func acmeID(t *testing.T, e *testEnv) int64 {
	t.Helper()
	ids, err := e.store.ProgramIDs(context.Background(), "fake")
	if err != nil {
		t.Fatal(err)
	}
	return ids["acme"]
}

func handoffs(t *testing.T, e *testEnv) int {
	t.Helper()
	n, _, err := e.store.ScanHandoffCount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestProgramScanHandsOverExactTargetsAndComesBack(t *testing.T) {
	e, f := newProgramScanEnv(t)
	c := e.client()

	// Opening the page, on any tab, is database only: the scanner hears nothing.
	for _, page := range []string{"/programs/fake/acme", "/programs/fake/acme?tab=scope", "/programs/fake/acme?tab=changes"} {
		res, body := e.do(c, http.MethodGet, page, nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", page, res.StatusCode)
		}
		if !strings.Contains(body, `class="button scan-cta"`) || !strings.Contains(body, "Scan in ScopeSentry") {
			t.Fatalf("GET %s: no Scan button", page)
		}
	}
	if requests, _ := f.counts(); requests != 0 {
		t.Fatalf("opening the program page made %d calls to the scanner", requests)
	}

	_, body := e.do(c, http.MethodGet, "/programs/fake/acme?tab=scope", nil, nil)
	form := scanFormOf(t, body)
	if !strings.Contains(body, `action="/programs/fake/acme/scan"`) {
		t.Fatal("the form posts somewhere other than the program's own scan route")
	}
	wantTargets := []string{"*.acme.example", "https://api.acme.example/v2"}
	got := slices.Clone(form["target"])
	slices.Sort(got)
	want := slices.Clone(wantTargets)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("form targets = %v, want exactly %v (no out-of-scope, no other program)", got, want)
	}
	if form.Get("exact") != "1" || form.Get("program") != "fake/acme" || form.Get("return_context") == "" {
		t.Fatalf("form lost its guard fields: %v", form)
	}

	res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/scan", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST scan: %d", res.StatusCode)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if loc.Path != "/programs/fake/acme" || q.Get("scan_created") != "1" || q.Get("scan_targets") != "2" || q.Get("tab") != "scope" {
		t.Fatalf("redirect = %q, want the scope tab of the program with scan_created=1&scan_targets=2", loc)
	}

	_, creates := f.counts()
	if creates != 1 {
		t.Fatalf("the scanner was asked for %d tasks, want 1", creates)
	}
	args := f.creates[0]
	sent, _ := args["target"].(string)
	gotSent := strings.Split(sent, "\n")
	slices.Sort(gotSent)
	if !slices.Equal(gotSent, want) {
		t.Fatalf("scanner got targets %v, want %v", gotSent, want)
	}
	if ignore, _ := args["ignore"].(string); !strings.Contains(ignore, "admin.acme.example") {
		t.Fatalf("the out-of-scope entry was not sent as ignore: %v", args["ignore"])
	}
	if n, _ := e.store.ProgramScanHandoffCount(context.Background(), acmeID(t, e)); n != 2 {
		t.Fatalf("handoffs recorded for acme = %d, want 2", n)
	}

	_, after := e.do(c, http.MethodGet, res.Header.Get("Location"), nil, nil)
	if !strings.Contains(after, `class="flash ok"`) || !strings.Contains(after, "Created 1 scan task(s) for 2 target(s).") {
		t.Fatal("the program page did not say what the handoff did")
	}
	if !strings.Contains(after, `scan-done`) || !strings.Contains(after, "Handoff history <em>2</em>") || strings.Contains(after, "Scanned <em>2</em>") {
		t.Fatal("the head must show two handoffs without claiming that the scans finished")
	}
	if strings.Contains(after, `class="scan-now-form"`) {
		t.Fatal("the Scan button is still offered with nothing waiting")
	}
	// The outcome is a one-time message: it must not ride along in a link.
	if strings.Contains(after, "scan_created") || strings.Contains(after, "scan_targets") {
		t.Fatal("a flash parameter leaked into the page's links")
	}
}

// Every way of widening or damaging the reviewed selection creates nothing and
// is never turned into "scan the backlog".
func TestProgramScanRefusesAnythingButTheReviewedSelection(t *testing.T) {
	e, f := newProgramScanEnv(t)
	c := e.client()
	_, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
	good := scanFormOf(t, body)

	clone := func(mut func(url.Values)) url.Values {
		v := url.Values{}
		for k, vs := range good {
			v[k] = slices.Clone(vs)
		}
		mut(v)
		return v
	}
	cases := map[string]url.Values{
		"tampered token": clone(func(v url.Values) {
			v.Set("return_context", v.Get("return_context")[:len(v.Get("return_context"))-2]+"AA")
		}),
		"widened target list": clone(func(v url.Values) { v.Add("target", "extra.acme.example") }),
		"narrowed target list": clone(func(v url.Values) {
			v["target"] = v["target"][:1]
		}),
		"another program with this token": clone(func(v url.Values) { v.Set("program", "fake/evil") }),
		"cross program, no token":         {"program": {"fake/evil"}, "exact": {"1"}, "selected": {"1"}, "target": {"app.evil.example"}},
		"missing exact, with token":       clone(func(v url.Values) { v.Del("exact") }),
		"missing exact, no token":         {"program": {"fake/acme"}, "selected": {"1"}, "target": {"*.acme.example"}},
		"program only, no targets":        {"program": {"fake/acme"}},
		"exact with no targets":           {"program": {"fake/acme"}, "exact": {"1"}},
		"no selection at all":             {},
		"foreign return location":         clone(func(v url.Values) { v.Set("from", "https://example.com/") }),
	}
	for name, form := range cases {
		res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/scan", form, nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (Location %q)", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if res, _ := e.do(c, http.MethodPost, "/programs/fake/nobody/scan", good, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown program: %d, want 404", res.StatusCode)
	}
	if requests, creates := f.counts(); creates != 0 || requests != 0 {
		t.Fatalf("refused requests reached the scanner: %d calls, %d tasks", requests, creates)
	}
	if n := handoffs(t, e); n != 0 {
		t.Fatalf("refused requests recorded %d handoffs", n)
	}
}

func TestProgramScanButtonStates(t *testing.T) {
	t.Run("rules forbid automation", func(t *testing.T) {
		e, f := newProgramScanEnv(t)
		c := e.client()
		_, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
		form := scanFormOf(t, body)
		if _, err := e.db.W.ExecContext(context.Background(), `UPDATE programs SET test_no_automation = 1, testing_known = 1 WHERE handle = 'acme'`); err != nil {
			t.Fatal(err)
		}
		_, body = e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
		if !strings.Contains(body, `scan-cta" disabled`) || strings.Contains(body, `class="scan-now-form"`) {
			t.Fatal("a program that forbids automation must show a disabled button and no form")
		}
		// A form saved before the rule appeared must not work either.
		res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/scan", form, nil)
		if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "scan_error=") {
			t.Fatalf("stale form after the rule: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
		if requests, creates := f.counts(); creates != 0 || requests != 0 {
			t.Fatalf("a no-automation program reached the scanner: %d calls, %d tasks", requests, creates)
		}
	})
	t.Run("read only", func(t *testing.T) {
		e, f := newProgramScanEnv(t, func(d *Deps) { d.ReadOnly = true })
		c := e.client()
		res, body := e.do(c, http.MethodGet, "/programs/fake/acme?scan_error=injected+text", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("read-only page: %d", res.StatusCode)
		}
		for _, banned := range []string{"scan-cta", "scan-setup", "scan-done", "scan-now-form", "injected text"} {
			if strings.Contains(body, banned) {
				t.Errorf("a read-only copy shows %q", banned)
			}
		}
		res, _ = e.do(c, http.MethodPost, "/programs/fake/acme/scan", url.Values{"program": {"fake/acme"}, "exact": {"1"}, "target": {"*.acme.example"}}, nil)
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("read-only POST: %d, want 403", res.StatusCode)
		}
		if requests, _ := f.counts(); requests != 0 {
			t.Fatal("a read-only copy called the scanner")
		}
	})
	t.Run("ignored program", func(t *testing.T) {
		e, _ := newProgramScanEnv(t)
		if err := e.store.SetIgnored(context.Background(), acmeID(t, e), true); err != nil {
			t.Fatal(err)
		}
		_, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme", nil, nil)
		for _, banned := range []string{"scan-cta", "scan-setup", "scan-done"} {
			if strings.Contains(body, banned) {
				t.Errorf("an ignored program shows %q", banned)
			}
		}
	})
	t.Run("no scanner configured", func(t *testing.T) {
		e := newTestEnv(t)
		_, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme", nil, nil)
		if !strings.Contains(body, `scan-setup" href="/scan?`) || strings.Contains(body, `class="scan-now-form"`) {
			t.Fatal("without a scanner the head must lead to the setup, not offer a form")
		}
	})
}

// jevModel answers every question with one choice.
func jevModel(t *testing.T, choice string) *httptest.Server {
	t.Helper()
	m := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "fixture-model",
			"answers": map[string]any{"q": map[string]any{"type": "choice", "choice": choice, "confidence": 0.93}}})
	}))
	t.Cleanup(m.Close)
	return m
}

func TestProgramScanSecondOpinionAndBusyScannerCreateNothing(t *testing.T) {
	for _, choice := range []string{"block", "confirm_first"} {
		t.Run(choice, func(t *testing.T) {
			model := jevModel(t, choice)
			e, f := newProgramScanEnv(t, func(d *Deps) { d.JevURL = model.URL; d.JevKey = config.Secret("jev_fixture") })
			c := e.client()
			_, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
			res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/scan", scanFormOf(t, body), nil)
			if res.StatusCode != http.StatusSeeOther {
				t.Fatalf("POST: %d", res.StatusCode)
			}
			loc, _ := url.Parse(res.Header.Get("Location"))
			if loc.Path != "/programs/fake/acme" || !strings.Contains(loc.Query().Get("scan_error"), "decision model says "+choice) {
				t.Fatalf("redirect = %q, want scan_error naming the model's answer", loc)
			}
			if _, creates := f.counts(); creates != 0 {
				t.Fatalf("the scanner created %d tasks against the model's answer", creates)
			}
			if n := handoffs(t, e); n != 0 {
				t.Fatalf("%d handoffs recorded", n)
			}
			_, after := e.do(c, http.MethodGet, res.Header.Get("Location"), nil, nil)
			if !strings.Contains(after, `class="flash err"`) || !strings.Contains(after, "The handoff did not run") {
				t.Fatal("the page does not say the handoff did not run")
			}
			// Nothing was consumed: the targets are still waiting, and the
			// message is not copied into the form's return address.
			again := scanFormOf(t, after)
			if len(again["target"]) != 2 || strings.Contains(again.Get("from"), "scan_error") {
				t.Fatalf("after a refusal the form is %v", again)
			}
		})
	}

	t.Run("scanner busy", func(t *testing.T) {
		e, f := newProgramScanEnv(t)
		f.queueLen = 40
		c := e.client()
		_, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
		res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/scan", scanFormOf(t, body), nil)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST: %d", res.StatusCode)
		}
		loc, _ := url.Parse(res.Header.Get("Location"))
		if loc.Path != "/programs/fake/acme" || loc.Query().Get("scan_busy") != "queue-limit" {
			t.Fatalf("redirect = %q, want scan_busy=queue-limit", loc)
		}
		if _, creates := f.counts(); creates != 0 || handoffs(t, e) != 0 {
			t.Fatal("a busy scanner got a task or a handoff was recorded")
		}
		_, after := e.do(c, http.MethodGet, res.Header.Get("Location"), nil, nil)
		if !strings.Contains(after, `class="flash warn"`) || !strings.Contains(after, "Every online node is at its queue limit.") {
			t.Fatal("the page does not say the scanner is queued")
		}
	})
}

// A long scanner message is clipped to valid UTF-8 inside the redirect.
func TestProgramScanFlashIsBounded(t *testing.T) {
	long := strings.Repeat("扫", 400)
	if got := clipScanText(long); len(got) > maxScanResultText || !strings.HasSuffix(got, "...") || strings.ContainsRune(got, '\uFFFD') {
		t.Fatalf("clipScanText gave %d bytes %q", len(got), got[len(got)-12:])
	}
	f := parseScanFlash(url.Values{"scan_created": {"0"}, "scan_targets": {"-3"}})
	if !f.Zero || f.Created != 0 || f.Targets != 0 {
		t.Fatalf("a zero outcome: %+v", f)
	}
}
