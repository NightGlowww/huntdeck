package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/i18n"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/testcreds"
)

// stubKeeper answers for program acme with one held set; claims answer err.
type stubKeeper struct {
	claimErr error
	asked    []string
}

func (k *stubKeeper) Get(_ context.Context, p, h string, refresh, ask bool) (testcreds.View, error) {
	k.asked = append(k.asked, fmt.Sprintf("get %s/%s refresh=%v ask=%v", p, h, refresh, ask))
	if h != "acme" {
		return testcreds.View{}, store.ErrNotFound
	}
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	zero := 0
	return testcreds.View{Platform: p, Handle: h, Supported: true, FetchedAt: &at, Credentials: []testcreds.Credential{{
		Scope: "https://app.example.com", ScopeID: "101", Offered: true, Held: true, Username: "hunter@example.com", Password: "pw-1",
		Values: map[string]string{"username": "hunter@example.com", "password": "pw-1", "tenant": "t-42"}, FetchedAt: at, FirstSeenAt: at, Instructions: "Reset nightly.",
		Status: testcreds.StatusHeld, Available: &zero, Action: testcreds.ActionClaimed, ActionAt: &at,
		Accounts: []testcreds.Account{{Label: "username", SourceField: "username", SourceFields: []string{"username", "password", "tenant"},
			Parsed: true, Username: "hunter@example.com", Email: "hunter@example.com", Password: "pw-1", Extra: map[string]string{"tenant": "t-42"},
			Raw: "username: hunter@example.com\npassword: pw-1\ntenant: t-42"}}}},
		Actions: []testcreds.Action{{Scope: "https://app.example.com", ScopeID: "101", Action: testcreds.ActionClaimed}}}, nil
}

func (k *stubKeeper) Stored(ctx context.Context, p, h string) (testcreds.View, error) {
	n := len(k.asked) // a stored read asks nothing
	v, err := k.Get(ctx, p, h, false, false)
	k.asked = k.asked[:n]
	v.Actions = nil
	return v, err
}

func (k *stubKeeper) Supports(string) bool { return true }

func (k *stubKeeper) Check(_ context.Context, p, h string) (testcreds.View, error) {
	k.asked = append(k.asked, fmt.Sprintf("check %s/%s", p, h))
	return testcreds.View{}, nil
}

func (k *stubKeeper) Claim(_ context.Context, p, h, scope string, another bool) (testcreds.View, error) {
	k.asked = append(k.asked, fmt.Sprintf("claim %s/%s scope=%s another=%v", p, h, scope, another))
	if k.claimErr != nil {
		return testcreds.View{}, k.claimErr
	}
	v, err := k.Get(context.Background(), p, h, true, false)
	v.Claimed = true
	return v, err
}

func TestTestCredentialsAPI(t *testing.T) {
	t.Parallel()
	k := &stubKeeper{}
	e := newTestEnv(t, func(d *Deps) { d.TestCredentials = k })
	c := e.client()
	res, body := e.do(c, http.MethodGet, "/api/v1/programs/hackerone/acme/credentials?refresh=1", nil, nil)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET: %d %q %s", res.StatusCode, res.Header.Get("Cache-Control"), body)
	}
	var out apiTestCredentialsJSON
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Credentials) != 1 || out.Credentials[0].Password != "pw-1" || out.Credentials[0].Fields["tenant"] != "t-42" ||
		out.Credentials[0].ScopeIdentifier != "https://app.example.com" || out.Credentials[0].Source != "hackerone" ||
		out.Credentials[0].Status != "held" || out.Credentials[0].Available == nil || out.Credentials[0].LastAction == nil ||
		out.Credentials[0].LastAction.Action != "claimed" || len(out.Actions) != 1 || out.Actions[0].Action != "claimed" ||
		len(out.Credentials[0].Accounts) != 1 || !out.Credentials[0].Accounts[0].Parsed || out.Credentials[0].Accounts[0].Extra["tenant"] != "t-42" ||
		!strings.Contains(body, `"parse_note": ""`) || !strings.Contains(body, `"source_fields": [`) {
		t.Errorf("GET body: %s", body)
	}
	// ask=0 reads without asking.
	if res, _ := e.do(c, http.MethodGet, "/api/v1/programs/hackerone/acme/credentials?ask=0", nil, nil); res.StatusCode != http.StatusOK {
		t.Errorf("ask=0: %d", res.StatusCode)
	}
	if res, _ := e.do(c, http.MethodGet, "/api/v1/programs/hackerone/nope/credentials", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown program: %d", res.StatusCode)
	}
	res, body = e.do(c, http.MethodPost, "/api/v1/programs/hackerone/acme/credentials/claim?scope=https://app.example.com", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"claimed": true`) {
		t.Errorf("claim: %d %s", res.StatusCode, body)
	}
	for _, tt := range []struct {
		err    error
		status int
		code   string
	}{
		{testcreds.ErrAlreadyHeld, http.StatusConflict, "already_held"},
		{fmt.Errorf("hackerone: acme: %w", platform.ErrNoneLeft), http.StatusConflict, "none_left"},
		{fmt.Errorf("x: %w", platform.ErrNotOffered), http.StatusConflict, "not_offered"},
		{testcreds.ErrNoScope, http.StatusNotFound, "no_scope"},
		{testcreds.ErrUnsupported, http.StatusNotImplemented, "unsupported"},
		{fmt.Errorf("hackerone: %w", platform.ErrNoWebLogin), http.StatusServiceUnavailable, "no_login"},
		{fmt.Errorf("hackerone: HTTP 500"), http.StatusBadGateway, "platform_error"},
	} {
		k.claimErr = tt.err
		res, body := e.do(c, http.MethodPost, "/api/v1/programs/hackerone/acme/credentials/claim", nil, nil)
		var eb apiErrorJSON
		_ = json.Unmarshal([]byte(body), &eb)
		if res.StatusCode != tt.status || eb.Code != tt.code {
			t.Errorf("%v: %d %s, want %d %s", tt.err, res.StatusCode, body, tt.status, tt.code)
		}
	}
	if want := "get hackerone/acme refresh=true ask=true|get hackerone/acme refresh=false ask=false"; strings.Join(k.asked[:2], "|") != want {
		t.Errorf("asked %v", k.asked)
	}
	// Claims are POSTs: a GET doesn't claim.
	n := len(k.asked)
	if res, _ := e.do(c, http.MethodGet, "/api/v1/programs/hackerone/acme/credentials/claim", nil, nil); res.StatusCode == http.StatusOK || len(k.asked) != n {
		t.Errorf("GET claim: %d", res.StatusCode)
	}
	// The program's own answers never carry them.
	for _, path := range []string{"/api/v1/programs/fake/acme", "/api/v2/programs/fake/acme", "/programs/fake/acme"} {
		if _, body := e.do(c, http.MethodGet, path, nil, nil); strings.Contains(body, "pw-1") {
			t.Errorf("%s shows a value", path)
		}
	}
}

// A read-only copy, and an install without a keeper, don't serve them.
func TestTestCredentialsNotServed(t *testing.T) {
	t.Parallel()
	k := &stubKeeper{}
	demo := newTestEnv(t, func(d *Deps) { d.ReadOnly, d.TestCredentials = true, k })
	plain := newTestEnv(t)
	for _, e := range []*testEnv{demo, plain} {
		c := e.client()
		for _, rq := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/programs/hackerone/acme/credentials"},
			{http.MethodPost, "/api/v1/programs/hackerone/acme/credentials/claim"},
		} {
			if res, body := e.do(c, rq.method, rq.path, nil, nil); res.StatusCode != http.StatusNotFound || strings.Contains(body, "pw-1") {
				t.Errorf("%s %s: %d %s", rq.method, rq.path, res.StatusCode, body)
			}
		}
	}
	if len(k.asked) != 0 {
		t.Errorf("a read-only copy asked the keeper: %v", k.asked)
	}
}

// A program's Credentials tab shows its test credentials as stored (the
// values only there, never cached), and Check now asks the platform.
func TestCredentialsTab(t *testing.T) {
	t.Parallel()
	k := &stubKeeper{}
	e := newTestEnv(t, func(d *Deps) { d.TestCredentials = k })
	c := e.client()
	_, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
	if !strings.Contains(body, `href="?tab=credentials"`) || strings.Contains(body, "pw-1") {
		t.Errorf("overview: the tab is missing, or shows a value")
	}
	res, body := e.do(c, http.MethodGet, "/programs/fake/acme?tab=credentials", nil, nil)
	for _, want := range []string{"https://app.example.com", `<span class="chip ok"`, ">yours<", "<code>pw-1</code>", "<code>t-42</code>",
		`data-copy-text="hunter@example.com"`, `action="/programs/fake/acme/credentials/check"`, "Claimed a set"} {
		if !strings.Contains(body, want) {
			t.Errorf("credentials tab lacks %q", want)
		}
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("credentials tab cached: %q", res.Header.Get("Cache-Control"))
	}
	if i, j := strings.Index(body, "<th>username</th>"), strings.Index(body, "<th>tenant</th>"); i < 0 || j < i {
		t.Error("the username doesn't come first")
	}
	if len(k.asked) != 0 {
		t.Errorf("opening the tab asked the platform: %v", k.asked)
	}
	// Check now reads and asks, then shows the tab.
	res, _ = e.do(c, http.MethodPost, "/programs/fake/acme/credentials/check", nil, nil)
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || loc != "/programs/fake/acme?tab=credentials&checked=1" ||
		strings.Join(k.asked, "|") != "check fake/acme" {
		t.Errorf("check now: %d %s, asked %v", res.StatusCode, loc, k.asked)
	}
	// Without a keeper (a read-only copy, or none): no tab, no check.
	plain := newTestEnv(t)
	pc := plain.client()
	if _, body := plain.do(pc, http.MethodGet, "/programs/fake/acme?tab=credentials", nil, nil); strings.Contains(body, "tab=credentials") ||
		strings.Contains(body, "Test credentials</h2>") {
		t.Error("a tab without a keeper")
	}
	if res, _ := plain.do(pc, http.MethodPost, "/programs/fake/acme/credentials/check", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("check without a keeper: %d", res.StatusCode)
	}
}

// pendingKeeper adds an entry HuntDeck answered a question for, with the
// aliases it answered with.
type pendingKeeper struct{ *stubKeeper }

func (k pendingKeeper) Stored(ctx context.Context, p, h string) (testcreds.View, error) {
	v, err := k.stubKeeper.Stored(ctx, p, h)
	asked := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	v.Credentials = append(v.Credentials, testcreds.Credential{Scope: "beta.example.com", ScopeID: "102", Offered: true,
		Status: testcreds.StatusPending, Asked: true, Action: testcreds.ActionAnswered, AskedAt: &asked,
		AskedWith: "me+acme-cred-a-1@wearehackerone.com, me+acme-cred-b-1@wearehackerone.com"})
	return v, err
}

// The mail a program sent after HuntDeck answered its question shows on
// the Credentials tab (to the aliases it answered with, or naming the
// program since), and the entry says it came.
func TestCredentialsTabMail(t *testing.T) {
	t.Parallel()
	mail := newFakeMail()
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	mail.emails = append(mail.emails,
		huntmail.Email{ID: "a1", ReceivedAt: at, To: "me@example.com", HeaderTo: "me+acme-cred-a-1@wearehackerone.com",
			HeaderFrom: "Beta <no-reply@beta.example.com>", Subject: "Complete account activation",
			LinkDetails: []huntmail.Link{{URL: "https://beta.example.com/activate?t=1", Text: "Verify"}}, ParseStatus: "ok"},
		// Programs don't always use the aliases: mail naming the program
		// since HuntDeck asked counts too, but not mail from before.
		huntmail.Email{ID: "n1", ReceivedAt: at, To: "me@example.com", HeaderTo: "me+other@wearehackerone.com",
			HeaderFrom: "ACME Cloud <no-reply@acme.example>", Subject: "Activate your account", ParseStatus: "ok"},
		huntmail.Email{ID: "x1", ReceivedAt: at.Add(-2 * time.Hour), To: "me@example.com", HeaderTo: "me@example.com",
			Subject: "Acme: about me+acme-cred-a-1@wearehackerone.com", ParseStatus: "ok"})
	e := newTestEnv(t, func(d *Deps) { d.TestCredentials, d.Mail = pendingKeeper{&stubKeeper{}}, mail })
	_, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme?tab=credentials", nil, nil)
	for _, want := range []string{"Mail since asking", `href="/email/a1"`, "Complete account activation", `href="/email/n1"`, ">mail came<"} {
		if !strings.Contains(body, want) {
			t.Errorf("credentials tab lacks %q", want)
		}
	}
	if strings.Contains(body, `href="/email/x1"`) || strings.Contains(body, `href="/email/m1"`) {
		t.Error("mail not to the aliases is listed")
	}
}

func TestCredentialsTabChinese(t *testing.T) {
	t.Parallel()
	b, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range credStatuses {
		if !b.HasMsg("zh", v[0]) {
			t.Errorf("credStatuses[%q] label %q has no zh translation", k, v[0])
		}
		if !b.HasMsg("zh", v[2]) {
			t.Errorf("credStatuses[%q] title %q has no zh translation", k, v[2])
		}
	}
	for k, v := range credActions {
		if !b.HasMsg("zh", v) {
			t.Errorf("credActions[%q] %q has no zh translation", k, v)
		}
	}
	for _, s := range []string{
		"the pool had none left",
		"claimed, but the platform shows no values: the program may send them by email",
		"no platform aliases to answer with",
		"answered with a@example.com, b@example.com",
		"no set after 7 daily tries over a week: HuntDeck stopped asking (it asks again when the platform shows more, or on Check now)",
		"the program asks a question HuntDeck can't read",
		"the program asks for more than your aliases (phone): answer it on the platform",
		"the program's question isn't about who you are: answer it on the platform",
	} {
		if credNote("zh", s) == s {
			t.Errorf("credNote(%q) was not translated to zh", s)
		}
	}

	e := newTestEnv(t, func(d *Deps) { d.TestCredentials = &stubKeeper{} })
	res, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme?tab=credentials", nil, http.Header{"Accept-Language": {"zh-CN"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{"测试凭据", "立即检查", "已有", "已领取一组凭据", "最近操作"} {
		if !strings.Contains(body, want) {
			t.Errorf("zh credentials tab lacks %q", want)
		}
	}
}
