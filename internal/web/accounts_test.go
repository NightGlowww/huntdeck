package web

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/store"
)

// fakeRestarter records restarts; while pending it waits for waiting.
type fakeRestarter struct {
	mu      sync.Mutex
	asked   []bool // each Restart's now
	waiting []store.Run
}

func (f *fakeRestarter) Restart(now bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, now)
}

func (f *fakeRestarter) Pending(context.Context) (bool, []store.Run) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked) > 0, f.waiting
}

const (
	envToken = "env-token-0b7c1e"
	newToken = "saved-token-9d4f2a"
)

func newAccountsEnv(t *testing.T) (*testEnv, *overrides.Saved, *fakeRestarter) {
	t.Helper()
	env := map[string]string{"IT_TOKEN": envToken, "BC_PUBLIC_ONLY": "true"}
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	return newConfigurationEnv(t, src)
}

func newConfigurationEnv(t *testing.T, src config.Source, with ...func(*Deps)) (*testEnv, *overrides.Saved, *fakeRestarter) {
	t.Helper()
	var deps Deps
	e := newTestEnv(t, func(d *Deps) { deps = *d })
	var dbPath string
	if err := e.db.R.QueryRowContext(context.Background(), `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbPath); err != nil {
		t.Fatal(err)
	}
	saved := overrides.New(e.store, filepath.Dir(dbPath), src)
	if err := saved.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	rs := &fakeRestarter{}
	deps.Accounts, deps.Restart = saved, rs
	for _, change := range with {
		change(&deps)
	}
	h, err := NewHandler(deps)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Close()
	e.srv = httptest.NewServer(h)
	t.Cleanup(e.srv.Close)
	return e, saved, rs
}

func TestAccountsTab(t *testing.T) {
	ctx := context.Background()
	plain := newTestEnv(t)
	if _, body := plain.do(plain.client(), "GET", "/settings?tab=accounts", nil, nil); strings.Contains(body, `href="/settings?tab=accounts"`) {
		t.Error("the Accounts tab shows where settings can't be saved")
	}

	e, saved, rs := newAccountsEnv(t)
	c := e.client()
	_, body := e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	for _, want := range []string{`href="/settings?tab=accounts"`, `id="acct-hackerone"`, `id="acct-bugcrowd"`, `id="acct-vulbox"`, `id="acct-issuehunt"`, `id="acct-gobugfree"`, `id="acct-inspectiv"`, `id="acct-cyberbay"`, `id="acct-network"`,
		`name="IT_TOKEN"`, `name="VB_ACCOUNT"`, `name="VB_SESSION"`, `name="VB_AUTO_JOIN" value="true" checked`, `name="IH_API_KEY"`, `name="GBF_EMAIL"`, `name="GBF_TOKEN"`, `name="INS_EMAIL"`, `name="INS_TOKEN"`, `name="CB_EMAIL"`, `name="CB_TOKEN"`, `name="connection_method"`, `placeholder="Saved · leave blank to keep"`} {
		if !strings.Contains(body, want) {
			t.Errorf("Accounts tab lacks %s", want)
		}
	}
	if strings.Contains(body, envToken) {
		t.Fatal("the page shows a secret from the environment")
	}

	// Saving a token: encrypted, never shown, and a restart is asked for;
	// the platform is polled after it.
	res, _ := e.do(c, "POST", "/settings/accounts", url.Values{"group": {"intigriti"}, "IT_TOKEN": {newToken}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("save: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if len(rs.asked) != 1 || rs.asked[0] {
		t.Errorf("restarts asked: %v, want one, once polls finish", rs.asked)
	}
	cfg, err := saved.Config(ctx)
	if err != nil || cfg.Intigriti.Token.Reveal() != newToken {
		t.Fatalf("token not saved: %v", err)
	}
	if names, _ := saved.TakePollAfterRestart(ctx); len(names) != 1 || names[0] != "intigriti" {
		t.Errorf("polled after the restart: %v", names)
	}
	_, body = e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	if strings.Contains(body, newToken) || !strings.Contains(body, "Saved · leave blank to keep") || !strings.Contains(body, "data-restart") {
		t.Error("after saving: the token shows, or it isn't marked saved, or the restart isn't shown")
	}

	// An untouched form changes nothing: empty secrets keep theirs, and
	// the switch matching .env's isn't saved over it.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"bugcrowd"}, "BC_PUBLIC_ONLY": {"true"}, "BC_RATE": {""}}, nil)
	if !strings.Contains(res.Header.Get("Location"), "msg=accounts-unchanged") {
		t.Errorf("untouched form: %s", res.Header.Get("Location"))
	}

	// Unchecking a default-true switch submits empty via its hidden sibling and saves false.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"vulbox"}, "VB_AUTO_JOIN": {""}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("uncheck VB_AUTO_JOIN: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if cfg, err := saved.Config(ctx); err != nil || cfg.VulBox.AutoJoin {
		t.Fatalf("VB_AUTO_JOIN after uncheck: %v (err=%v), want false", cfg.VulBox.AutoJoin, err)
	}

	// An invalid one is refused, saying why without the value.
	res, body = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"bugcrowd"}, "BC_PUBLIC_ONLY": {"true"}, "BC_EMAIL": {"me@example.com"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Complete the related fields together.") {
		t.Errorf("invalid save: %d", res.StatusCode)
	}
	res, body = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"gobugfree"}, "GBF_PUBLIC_ONLY": {"true"}, "GBF_EMAIL": {"me@example.com"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Complete the related fields together.") {
		t.Errorf("invalid gobugfree save: %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"issuehunt"}, "IH_API_KEY": {newToken}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("save IH_API_KEY: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if cfg, err := saved.Config(ctx); err != nil || cfg.IssueHunt.APIKey.Reveal() != newToken {
		t.Fatalf("IH_API_KEY not saved: %v", err)
	}
	res, body = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"inspectiv"}, "INS_EMAIL": {"me@example.com"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Complete the related fields together.") {
		t.Errorf("invalid inspectiv save: %d", res.StatusCode)
	}
	res, body = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"cyberbay"}, "CB_EMAIL": {"me@example.com"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Complete the related fields together.") {
		t.Errorf("invalid cyberbay save: %d", res.StatusCode)
	}

	// Clearing and restoring defaults must never resurrect imported credentials.
	e.do(c, "POST", "/settings/accounts", url.Values{"group": {"intigriti"}, "clear_IT_TOKEN": {"1"}}, nil)
	if cfg, _ := saved.Config(ctx); cfg.Intigriti.Enabled() {
		t.Error("cleared token still counts")
	}
	e.do(c, "POST", "/settings/accounts/reset", url.Values{"group": {"intigriti"}}, nil)
	if cfg, _ := saved.Config(ctx); cfg.Intigriti.Token.Reveal() != "" {
		t.Error("reset resurrected an imported token")
	}

	// Unknown groups, and fields from another group, are ignored or refused.
	if res, _ := e.do(c, "POST", "/settings/accounts", url.Values{"group": {"server"}, "HUNTDECK_LISTEN": {":1"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown group: %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{"group": {"yeswehack"}, "IT_TOKEN": {"x"}}, nil)
	if !strings.Contains(res.Header.Get("Location"), "accounts-unchanged") {
		t.Errorf("another group's field was saved: %s", res.Header.Get("Location"))
	}

	// Restart now, and the status the page's script asks for.
	e.do(c, "POST", "/settings/restart", url.Values{}, nil)
	if last := rs.asked[len(rs.asked)-1]; !last {
		t.Error("Restart now didn't restart now")
	}
	res, body = e.do(c, "GET", "/settings/restart", nil, nil)
	var st struct{ Pending bool }
	if err := json.Unmarshal([]byte(body), &st); err != nil || res.StatusCode != http.StatusOK || !st.Pending {
		t.Errorf("restart status: %d %s", res.StatusCode, body)
	}
	// Restarting is a POST: a cross-site one is refused.
	res, _ = e.do(c, "POST", "/settings/restart", url.Values{}, http.Header{"Sec-Fetch-Site": {"cross-site"}})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site restart: %d", res.StatusCode)
	}
}

func TestRestartNowSafeReturn(t *testing.T) {
	e, saved, rs := newAccountsEnv(t)
	c := e.client()
	for _, target := range []string{"/settings?tab=application", "/settings?tab=accounts", "/settings", "/email/setup", "/llm"} {
		before := len(rs.asked)
		res, _ := e.do(c, http.MethodPost, "/settings/restart", url.Values{"return": {target}}, nil)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != target {
			t.Errorf("POST /settings/restart return=%q -> %d %q, want 303 %q", target, res.StatusCode, res.Header.Get("Location"), target)
		}
		if len(rs.asked) != before+1 || !rs.asked[len(rs.asked)-1] {
			t.Errorf("Restart(true) not recorded for %q: %v", target, rs.asked)
		}
	}
	for _, unsafe := range []string{"", "https://evil.example/", "//evil.example/settings", "/programs", "/settings?tab=application&evil=1", "/settings\r\nX-Test: 1"} {
		res, _ := e.do(c, http.MethodPost, "/settings/restart", url.Values{"return": {unsafe}}, nil)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=accounts" {
			t.Errorf("unsafe return %q -> %d %q, want default /settings?tab=accounts", unsafe, res.StatusCode, res.Header.Get("Location"))
		}
	}

	s := &server{Deps: Deps{Accounts: saved, Restart: rs, Store: e.store}}
	for _, tc := range []struct{ tab, want string }{
		{"accounts", "/settings?tab=accounts"},
		{"application", "/settings?tab=application"},
		{"email", "/email/setup"},
	} {
		data, err := s.accountsTab(context.Background(), nil, tc.tab)
		if err != nil {
			t.Fatal(err)
		}
		if data.Restart == nil || data.Restart.Return != tc.want {
			t.Errorf("accountsTab(%q).Restart.Return = %+v, want %q", tc.tab, data.Restart, tc.want)
		}
	}
	// Verify /llm renders the restart bar when a restart is pending.
	res, body := e.do(c, http.MethodGet, "/llm", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "data-restart") {
		t.Fatalf("GET /llm while restart pending = %d", res.StatusCode)
	}
}

func TestAccountsWorkbenchAndPollingSignInCSS(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	c := e.client()

	_, accounts := e.do(c, http.MethodGet, "/settings?tab=accounts", nil, nil)
	for _, want := range []string{
		`class="acct-workbench" data-acct-workbench`,
		`class="acct-rail"`,
		`data-acct-pick="hackerone"`,
		`data-acct-pick="gobugfree"`,
		`data-acct-pick="network"`,
		`data-rail-state="hackerone"`,
		`data-rail-state="network"`,
		`class="pf pf-hackerone"`,
		`class="acct-rail-head"`,
	} {
		if !strings.Contains(accounts, want) {
			t.Errorf("accounts workbench missing %s", want)
		}
	}

	doc, err := html.Parse(strings.NewReader(accounts))
	if err != nil {
		t.Fatal(err)
	}
	var picks, cards int
	walkHTML(doc, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "a" && attrVal(n, "data-acct-pick") != "" {
			picks++
		}
		if n.Data == "section" && hasClass(n, "acct") {
			cards++
		}
	})
	if picks == 0 || picks != cards {
		t.Errorf("rail nav items (%d) must match detail cards (%d)", picks, cards)
	}

	_, app := e.do(c, http.MethodGet, "/settings?tab=application", nil, nil)
	for _, want := range []string{
		`class="acct-workbench" data-acct-workbench`,
		`class="acct-rail"`,
		`data-acct-pick="access"`,
		`data-acct-pick="display"`,
		`data-acct-pick="browser"`,
		`data-acct-pick="sources"`,
		`data-acct-pick="deployment"`,
		`id="acct-confirm_HUNTDECK_PASSWORD"`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("application workbench missing %s", want)
		}
	}
	appDoc, err := html.Parse(strings.NewReader(app))
	if err != nil {
		t.Fatal(err)
	}
	var appPicks, appCards int
	var confirmFieldOK, sourcesDirectOK, logLevelDirectOK bool
	walkHTML(appDoc, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "a" && attrVal(n, "data-acct-pick") != "" {
			appPicks++
		}
		if n.Data == "section" && hasClass(n, "acct") {
			appCards++
		}
		if n.Data == "input" && attrVal(n, "id") == "acct-confirm_HUNTDECK_PASSWORD" {
			for p := n.Parent; p != nil; p = p.Parent {
				if p.Type == html.ElementNode && hasClass(p, "acct-help") {
					return
				}
				if p.Type == html.ElementNode && hasClass(p, "acct-field") {
					confirmFieldOK = true
					return
				}
			}
		}
		if (n.Data == "textarea" && attrVal(n, "name") == "HUNTDECK_SOURCES") || (n.Data == "select" && attrVal(n, "name") == "HUNTDECK_LOG_LEVEL") {
			inDetails := false
			for p := n.Parent; p != nil; p = p.Parent {
				if p.Type == html.ElementNode && p.Data == "details" {
					inDetails = true
					break
				}
			}
			if !inDetails {
				if attrVal(n, "name") == "HUNTDECK_SOURCES" {
					sourcesDirectOK = true
				} else {
					logLevelDirectOK = true
				}
			}
		}
	})
	if appPicks != 5 || appCards != 5 {
		t.Errorf("application workbench picks (%d) and cards (%d), want 5 each", appPicks, appCards)
	}
	if !confirmFieldOK || !sourcesDirectOK || !logLevelDirectOK {
		t.Errorf("application field layout checks: confirm=%v sources=%v logLevel=%v", confirmFieldOK, sourcesDirectOK, logLevelDirectOK)
	}
	_, appZh := e.do(c, http.MethodGet, "/settings?tab=application", nil, http.Header{"Accept-Language": {"zh-CN,zh;q=0.9"}})
	if !strings.Contains(appZh, "已禁用") || strings.Contains(appZh, ">Disabled</option>") {
		t.Errorf("application Chinese translation did not translate Disabled option cleanly")
	}
	if !strings.Contains(appZh, "访问密码") {
		t.Errorf("application Chinese translation missing 访问密码")
	}

	accountsCSS, err := fs.ReadFile(staticFS, "static/css/25-accounts.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(accountsCSS)
	rules := parseCSS(cssText, "25-accounts.css")
	var hasFlexSignin, hasNowrapAction, hasHiddenRule, hasFullWidthGrid bool
	for _, r := range rules {
		if strings.Contains(r.sel, "#platforms") && strings.Contains(r.sel, "> *") && r.props["text-overflow"] == "ellipsis" {
			t.Errorf("25-accounts.css must not clip %q with ellipsis", r.sel)
		}
		if r.sel == "#platforms .c-wide .signin" && r.props["display"] == "flex" && r.props["flex-wrap"] == "wrap" && r.props["white-space"] == "normal" {
			hasFlexSignin = true
		}
		if r.sel == "#platforms .c-wide .signin a.link" && r.props["white-space"] == "nowrap" && r.props["flex"] == "none" {
			hasNowrapAction = true
		}
		if r.sel == ".acct-workbench .acct[hidden]" && r.props["display"] == "none" {
			hasHiddenRule = true
		}
		if r.sel == ".acct-workbench .acct-grid" && r.props["max-width"] == "none" {
			hasFullWidthGrid = true
		}
	}
	if !hasFlexSignin || !hasNowrapAction || !hasHiddenRule || !hasFullWidthGrid {
		t.Errorf("25-accounts.css missing expected rules: flexSignin=%v nowrapAction=%v hiddenRule=%v fullWidth=%v", hasFlexSignin, hasNowrapAction, hasHiddenRule, hasFullWidthGrid)
	}

	systemCSS, err := fs.ReadFile(staticFS, "static/css/21-system.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range parseCSS(string(systemCSS), "21-system.css") {
		if r.sel == ".pv-text" {
			t.Errorf("21-system.css must scope %q to pre.pv-text so palette preview lines are not overridden", r.sel)
		}
	}
	palettesCSS, err := fs.ReadFile(staticFS, "static/css/13-palettes.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(palettesCSS), ".pv .pv-text") {
		t.Error("13-palettes.css missing scoped .pv .pv-text rule")
	}

	chipsCSS, err := fs.ReadFile(staticFS, "static/css/06-chips.css")
	if err != nil {
		t.Fatal(err)
	}
	chipsText := string(chipsCSS)
	if !strings.Contains(chipsText, ".chip.running::before") || !strings.Contains(chipsText, ".chip[data-verifying]::before") {
		t.Error("06-chips.css missing running/verifying progress indicator animations")
	}

	formsCSS, err := fs.ReadFile(staticFS, "static/css/09-forms.css")
	if err != nil {
		t.Fatal(err)
	}
	var selectStyled bool
	for _, r := range parseCSS(string(formsCSS), "09-forms.css") {
		if r.sel == "select" && r.props["appearance"] == "none" && strings.Contains(r.props["background-image"], "data:image/svg+xml") && r.props["padding"] == "0 30px 0 10px" {
			selectStyled = true
		}
	}
	if !selectStyled {
		t.Error("09-forms.css select rule missing custom appearance/background-image chevron styling")
	}
	var nfiltersOK bool
	for _, r := range parseCSS(string(systemCSS), "21-system.css") {
		if r.sel == ".nfilters select" {
			if _, hasShorthand := r.props["background"]; hasShorthand {
				t.Error("21-system.css .nfilters select must use background-color, not background shorthand")
			}
			if r.props["background-color"] == "var(--surface)" {
				nfiltersOK = true
			}
		}
	}
	if !nfiltersOK {
		t.Error("21-system.css missing .nfilters select background-color rule")
	}
	progCSS, err := fs.ReadFile(staticFS, "static/css/18-program.css")
	if err != nil {
		t.Fatal(err)
	}
	var policyFormAligned, policyBtnHeight bool
	for _, r := range parseCSS(string(progCSS), "18-program.css") {
		if r.sel == ".policy-check-form" && r.props["align-items"] == "center" {
			policyFormAligned = true
		}
		if r.sel == ".policy-check-form button" && r.props["height"] == "32px" {
			policyBtnHeight = true
		}
	}
	if !policyFormAligned || !policyBtnHeight {
		t.Errorf("18-program.css policy-check-form alignment rules: aligned=%v btnHeight=%v", policyFormAligned, policyBtnHeight)
	}

	listsCSS, err := fs.ReadFile(staticFS, "static/css/20-lists.css")
	if err != nil {
		t.Fatal(err)
	}
	var qscoreWrapOK bool
	for _, r := range parseCSS(string(listsCSS), "20-lists.css") {
		if r.sel == ".qscore-wrap" && r.props["flex-direction"] == "column" && r.props["align-items"] == "flex-start" {
			qscoreWrapOK = true
		}
	}
	decCSS, err := fs.ReadFile(staticFS, "static/css/34-decisions.css")
	if err != nil {
		t.Fatal(err)
	}
	var qscoreWidthOK bool
	for _, r := range parseCSS(string(decCSS), "34-decisions.css") {
		if r.sel == "table.qlist th.c-qscore" && r.props["width"] == "100px" {
			qscoreWidthOK = true
		}
	}
	queueTmpl, err := fs.ReadFile(templateFS, "templates/queue.html")
	if err != nil {
		t.Fatal(err)
	}
	qt := string(queueTmpl)
	scoreIdx := strings.Index(qt, `<span class="qscore">`)
	meterIdx := strings.Index(qt, `<svg class="qmeter"`)
	if !qscoreWrapOK || !qscoreWidthOK || !strings.Contains(qt, `<th class="c-qscore">`) || scoreIdx < 0 || meterIdx < 0 || scoreIdx > meterIdx {
		t.Errorf("HuntQueue score layout mismatch: wrap=%v width=%v thOK=%v scoreIdx=%d meterIdx=%d", qscoreWrapOK, qscoreWidthOK, strings.Contains(qt, `<th class="c-qscore">`), scoreIdx, meterIdx)
	}

	_, appBody := e.do(c, http.MethodGet, "/settings?tab=application", nil, nil)
	for _, want := range []string{
		`class="acct-intro"`,
		`href="/programs/independent/new"`,
		`data-sources-editor`,
		`data-sources-add`,
		`data-sources-mode`,
		`data-ival-presets="acct-HUNTDECK_SOURCES_INTERVAL"`,
		`id="custom-source-schema"`,
		`data-copy="#custom-source-schema"`,
	} {
		if !strings.Contains(appBody, want) {
			t.Errorf("application custom sources UI missing %s", want)
		}
	}
	if _, rest, ok := strings.Cut(appBody, `<pre class="code" id="custom-source-schema"><code>`); !ok {
		t.Fatal("missing custom-source-schema pre code block")
	} else if rawSchema, _, ok := strings.Cut(rest, `</code></pre>`); !ok {
		t.Fatal("unterminated custom-source-schema pre code block")
	} else {
		var schemaDoc map[string]any
		if err := json.Unmarshal([]byte(html.UnescapeString(rawSchema)), &schemaDoc); err != nil {
			t.Fatalf("custom-source-schema invalid JSON: %v", err)
		}
		if schemaDoc["version"] != float64(1) {
			t.Errorf("custom-source-schema version = %v, want 1", schemaDoc["version"])
		}
	}
	_, appZhBody := e.do(c, http.MethodGet, "/settings?tab=application", nil, http.Header{"Accept-Language": {"zh-CN,zh;q=0.9"}})
	for _, want := range []string{"手动添加项目", "添加来源", "切换纯文本编辑", "HuntDeck JSON 格式与规则说明"} {
		if !strings.Contains(appZhBody, want) {
			t.Errorf("application custom sources Chinese UI missing %q", want)
		}
	}

	var textareaMatchedInput bool
	for _, r := range parseCSS(string(formsCSS), "09-forms.css") {
		if r.sel == "textarea" && r.props["border"] == "1px solid var(--border-2)" && r.props["background"] == "var(--surface)" {
			textareaMatchedInput = true
		}
	}
	if !textareaMatchedInput {
		t.Error("09-forms.css textarea does not match var(--border-2) and var(--surface)")
	}
	var hasSrcEditor, hasAcctIntro, hasAcctFoot, hasIvalChip bool
	for _, r := range parseCSS(cssText, "25-accounts.css") {
		switch r.sel {
		case ".src-editor":
			hasSrcEditor = true
		case ".acct-intro":
			hasAcctIntro = true
		case ".acct-foot":
			hasAcctFoot = true
		case ".ival-chip":
			hasIvalChip = true
		}
	}
	if !hasSrcEditor || !hasAcctIntro || !hasAcctFoot || !hasIvalChip {
		t.Errorf("25-accounts.css missing custom sources rules: srcEditor=%v intro=%v foot=%v ivalChip=%v", hasSrcEditor, hasAcctIntro, hasAcctFoot, hasIvalChip)
	}

	if !strings.Contains(accounts, `class="acct-sec acct-more"`) || !strings.Contains(accounts, `<svg class="i chev" aria-hidden="true"><use href="#i-chev"/></svg>`) {
		t.Error("accounts.html .acct-more disclosures missing canonical #i-chev icon")
	}
	var hasScaledFeedback, hasScaledCategory, hasAccountPicker bool
	for _, r := range parseCSS(cssText, "25-accounts.css") {
		if strings.Contains(r.sel, ".acct-feedback") && strings.Contains(r.props["font-size"], "var(--fs") {
			hasScaledFeedback = true
		}
		if r.sel == ".acct-category" && strings.Contains(r.props["font-size"], "var(--fs") {
			hasScaledCategory = true
		}
		if strings.Contains(r.sel, "[aria-expanded=") && strings.Contains(r.sel, "#account-options") && r.props["display"] == "none" && strings.Contains(r.media, "959px") {
			hasAccountPicker = true
		}
	}
	if !hasScaledFeedback || !hasScaledCategory || !hasAccountPicker {
		t.Errorf("25-accounts.css missing scaled labels or the small-screen connection picker: feedback=%v category=%v picker=%v", hasScaledFeedback, hasScaledCategory, hasAccountPicker)
	}
}
