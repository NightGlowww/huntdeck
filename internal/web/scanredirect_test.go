package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Read the actual form the preview rendered. A count derived from a heading
// cannot prove which exact targets the subsequent POST will send.
func scanForm(t *testing.T, body, action string) url.Values {
	t.Helper()
	formRE := regexp.MustCompile(`(?s)<form\b[^>]*action="` + regexp.QuoteMeta(action) + `"[^>]*>(.*?)</form>`)
	form := formRE.FindStringSubmatch(body)
	if len(form) != 2 {
		t.Fatalf("preview has no %s form", action)
	}
	values := url.Values{}
	inputRE := regexp.MustCompile(`<input\b[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"[^>]*>`)
	for _, field := range inputRE.FindAllStringSubmatch(form[1], -1) {
		values.Add(html.UnescapeString(field[1]), html.UnescapeString(field[2]))
	}
	return values
}

func TestScanLargeBatchKeepsCompactReturn(t *testing.T) {
	for _, count := range []int{200, 2000} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			e, scanner := newScanContextEnv(t)
			ctx := context.Background()
			handle := fmt.Sprintf("bulk%d", count)
			wanted := make(map[string]bool, count)
			if err := e.store.Write(ctx, func(tx *store.Tx) error {
				id, err := tx.UpsertProgram(ctx, "fake", platform.Program{Handle: handle, Name: handle, State: "open"})
				if err != nil {
					return err
				}
				for i := range count {
					target := fmt.Sprintf("target-%04d.scope-for-redirect-regression.example.net", i)
					wanted[target] = true
					if _, err := tx.InsertEntry(ctx, id, target, target, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: target}, true); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := e.store.SaveScanConfig(ctx, store.ScanConfig{TemplateID: "tpl", NodeName: "node", PerTask: count / 4}); err != nil {
				t.Fatal(err)
			}
			from := "/queue?program=fake%2F" + handle + "&one=1&page=2#list"
			query := url.Values{"program": {"fake/" + handle}, "from": {from}}
			res, body := e.do(e.client(), http.MethodGet, "/scan?"+query.Encode(), nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("preview: %d", res.StatusCode)
			}
			form := scanForm(t, body, "/scan/now")
			if len(form["target"]) != count {
				t.Fatalf("preview submitted %d targets, want %d", len(form["target"]), count)
			}
			res, _ = e.do(e.client(), http.MethodPost, "/scan/now", form, nil)
			if res.StatusCode != http.StatusSeeOther {
				t.Fatalf("submit: %d", res.StatusCode)
			}
			location := res.Header.Get("Location")
			t.Logf("reviewed targets=%d, Location bytes=%d", count, len(location))
			if len(location) > 4096 {
				t.Errorf("handoff completed but its redirect is too long: %d bytes", len(location))
			}
			parsed, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Path != "/scan" || parsed.Query().Get("program") != "fake/"+handle || parsed.Query().Get("from") != from {
				t.Error("result lost the original program/filter context")
			}
			if len(parsed.Query()["target"]) != 0 {
				t.Errorf("redirect copied %d execution targets instead of the original compact selection", len(parsed.Query()["target"]))
			}
			scanner.mu.Lock()
			defer scanner.mu.Unlock()
			if len(scanner.targets) != count || scanner.starts != 0 {
				t.Fatalf("scanner got %d targets and %d starts, want %d/0", len(scanner.targets), scanner.starts, count)
			}
			for _, target := range scanner.targets {
				if !wanted[target] {
					t.Errorf("unreviewed target was executed: %s", target)
				}
			}
		})
	}
}

func TestScanLongMissingReturnContextIsRejectedBeforeHandoff(t *testing.T) {
	e, scanner := newScanContextEnv(t)
	form := url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}, "selected": {"1"}, "exact": {"1"}}
	for range 200 {
		form.Add("target", strings.Repeat("long", 20)+".example.net")
	}
	res, _ := e.do(e.client(), http.MethodPost, "/scan/now", form, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("missing compact context accepted: %d", res.StatusCode)
	}
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	if len(scanner.targets) != 0 || scanner.starts != 0 {
		t.Error("tasks were created without a bounded return context")
	}
}

func cloneScanForm(values url.Values) url.Values {
	copy := url.Values{}
	for key, fields := range values {
		copy[key] = append([]string(nil), fields...)
	}
	return copy
}

// Give the parser a correctly signed but structurally invalid context too:
// signature checking must not replace bounds, field or same-origin validation.
func rewriteScanReturnForTest(t *testing.T, token string, change func(url.Values)) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		t.Fatal("preview did not render a return token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	query, err := url.ParseQuery(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	change(query)
	parts[2] = base64.RawURLEncoding.EncodeToString([]byte(query.Encode()))
	payload := strings.Join(parts[:4], ".")
	mac := hmac.New(sha256.New, []byte("ssk_fixture"))
	_, _ = mac.Write([]byte("huntdeck scan return v1\x00" + payload))
	parts[4] = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return strings.Join(parts, ".")
}

func TestScanReturnContextTamperingCreatesNothing(t *testing.T) {
	e, scanner := newScanContextEnv(t)
	query := url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}, "exact": {"1"}, "from": {"/queue?one=1&page=2"}}
	res, body := e.do(e.client(), http.MethodGet, "/scan?"+query.Encode(), nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d", res.StatusCode)
	}
	nowForm, settingsForm := scanForm(t, body, "/scan/now"), scanForm(t, body, "/scan/save")
	token := nowForm.Get("return_context")
	if token == "" {
		t.Fatal("preview omitted the compact context")
	}
	for _, test := range []struct {
		name   string
		change func(url.Values)
	}{
		{"signature", func(v url.Values) { v.Set("return_context", token+"x") }},
		{"empty", func(v url.Values) { v.Set("return_context", "") }},
		{"duplicate", func(v url.Values) { v.Add("return_context", token) }},
		{"too_long_token", func(v url.Values) { v.Set("return_context", strings.Repeat("x", 5000)) }},
		{"purpose", func(v url.Values) { v.Set("return_context", settingsForm.Get("return_context")) }},
		{"changed_execution_program", func(v url.Values) { v.Set("program", "fake/evil") }},
		{"changed_execution_targets", func(v url.Values) { v.Set("target", "https://api.acme.example/v2") }},
		{"changed_execution_mode", func(v url.Values) { v.Del("exact") }},
		{"changed_source", func(v url.Values) { v.Set("from", "/") }},
		{"nested_context", func(v url.Values) {
			v.Set("return_context", rewriteScanReturnForTest(t, token, func(q url.Values) { q.Set("return_context", token) }))
		}},
		{"external_source", func(v url.Values) {
			v.Set("return_context", rewriteScanReturnForTest(t, token, func(q url.Values) { q.Set("from", "https://outside.example.net/") }))
		}},
		{"program_mismatch", func(v url.Values) {
			v.Set("return_context", rewriteScanReturnForTest(t, token, func(q url.Values) { q.Set("program", "fake/evil") }))
		}},
		{"too_long_query", func(v url.Values) {
			v.Set("return_context", rewriteScanReturnForTest(t, token, func(q url.Values) { q.Set("from", "/queue?q="+strings.Repeat("x", 2200)) }))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			form := cloneScanForm(nowForm)
			test.change(form)
			res, _ := e.do(e.client(), http.MethodPost, "/scan/now", form, nil)
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("tampered context accepted: %d", res.StatusCode)
			}
			scanner.mu.Lock()
			defer scanner.mu.Unlock()
			if len(scanner.targets) != 0 || scanner.starts != 0 {
				t.Error("context validation happened after task creation")
			}
		})
	}
	// The valid control proves the parser did not become a gate that rejects
	// every request, which would also make all negative cases look green.
	res, _ = e.do(e.client(), http.MethodPost, "/scan/now", nowForm, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("untouched preview rejected: %d", res.StatusCode)
	}
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	if len(scanner.targets) != 1 || scanner.targets[0] != "*.acme.example" || scanner.starts != 0 {
		t.Fatalf("valid control did not execute its reviewed target safely: targets=%v starts=%d", scanner.targets, scanner.starts)
	}
}

func TestScanReturnContextDoesNotDriveExecution(t *testing.T) {
	e, scanner := newScanContextEnv(t)
	from := "/programs/fake/acme?tab=scope&target=api.acme.example&from=%2Fqueue%3Fone%3D1"
	query := url.Values{"program": {"fake/acme"}, "target": {"api.acme.example"}, "from": {from}}
	_, body := e.do(e.client(), http.MethodGet, "/scan?"+query.Encode(), nil, nil)
	form := scanForm(t, body, "/scan/now")
	if got := form["target"]; len(got) != 1 || got[0] != "https://api.acme.example/v2" {
		t.Fatalf("wrong exact preview: %v", got)
	}
	ids, err := e.store.ProgramIDs(context.Background(), "fake")
	if err != nil {
		t.Fatal(err)
	}
	// The original host alias now covers a second URL. It is navigation state,
	// not permission to include a target that was absent from the reviewed form.
	if err := e.store.Write(context.Background(), func(tx *store.Tx) error {
		value := "https://api.acme.example/new-after-preview"
		id, err := tx.InsertEntry(context.Background(), ids["acme"], "new-after-preview", value, platform.ScopeEntry{InScope: true, AssetType: "url", Identifier: value}, false)
		if err != nil {
			return err
		}
		return tx.ReplaceTargets(context.Background(), id, scope.Targets("url", value))
	}); err != nil {
		t.Fatal(err)
	}
	res, _ := e.do(e.client(), http.MethodPost, "/scan/now", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("submit: %d", res.StatusCode)
	}
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("target") != "api.acme.example" || location.Query().Get("from") != from {
		t.Error("return did not retain the original alias and source")
	}
	scanner.mu.Lock()
	defer scanner.mu.Unlock()
	if len(scanner.targets) != 1 || scanner.targets[0] != "https://api.acme.example/v2" {
		t.Fatalf("return context broadened execution: %v", scanner.targets)
	}
}

func TestScanReturnContextRejectsBeforeSavingConfiguration(t *testing.T) {
	e, _ := newScanContextEnv(t)
	_, body := e.do(e.client(), http.MethodGet, "/scan?program=fake/acme", nil, nil)
	form := scanForm(t, body, "/scan/save")
	form.Set("template_id", "tpl")
	form.Set("node_name", "node")
	form.Set("per_task", "25")
	tampered := cloneScanForm(form)
	tampered.Set("return_context", form.Get("return_context")+"x")
	res, _ := e.do(e.client(), http.MethodPost, "/scan/save", tampered, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered save: %d", res.StatusCode)
	}
	cfg, err := e.store.ScanConfigRow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PerTask != 50 {
		t.Fatal("invalid return context changed the scanner configuration")
	}
	res, _ = e.do(e.client(), http.MethodPost, "/scan/save", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid save: %d", res.StatusCode)
	}
	cfg, err = e.store.ScanConfigRow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PerTask != 25 {
		t.Fatal("valid configuration save stopped working")
	}
}

func TestScanReturnContextLegacyGlobalFormAndBounds(t *testing.T) {
	e, scanner := newScanContextEnv(t)
	res, _ := e.do(e.client(), http.MethodPost, "/scan/now", url.Values{}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("legacy global form: %d", res.StatusCode)
	}
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Path != "/scan" || location.Query().Get("program") != "" || len(location.Query()["target"]) != 0 {
		t.Error("legacy global return acquired a different selection")
	}
	scanner.mu.Lock()
	count := len(scanner.targets)
	scanner.mu.Unlock()
	if count != 4 {
		t.Fatalf("legacy global form sent %d targets, want the 4 fixture entries", count)
	}
	for _, q := range []url.Values{
		{"program": {"fake/acme"}, "from": {"/queue?q=" + strings.Repeat("x", 2200)}},
		{"program": {"fake/acme"}, "return_context": {"nested"}},
	} {
		res, _ := e.do(e.client(), http.MethodGet, "/scan?"+q.Encode(), nil, nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("unbounded/nested GET context accepted: %d", res.StatusCode)
		}
	}
}

func TestScanReturnContextBoundsScannerError(t *testing.T) {
	c := scanContext{BackURL: "/queue?q=" + strings.Repeat("x", 1900), Selection: store.ScanSelection{Program: "fake/acme"}}
	if _, err := compactScanReturn(c); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	c.redirect(recorder, httptest.NewRequest(http.MethodPost, "/scan/now", nil), "error", strings.Repeat("错误", 4000))
	location := recorder.Header().Get("Location")
	if len(location) > 4096 {
		t.Fatalf("remote error overflowed redirect budget: %d bytes", len(location))
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("program") != "fake/acme" || !strings.HasSuffix(parsed.Query().Get("error"), "...") {
		t.Error("error truncation lost selection or its truncation marker")
	}
}
