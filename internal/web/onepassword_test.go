package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
)

type fakeOnePasswordClient struct {
	mu          sync.Mutex
	vaults      []onepassword.Vault
	items       map[string][]onepassword.ItemSummary
	full        map[string]onepassword.Item
	resolved    map[string]string
	resolveErrs map[string]error
	writeDenied bool
	created     []onepassword.ItemWriteParams
	updated     []onepassword.ItemWriteParams
	nextID      int
	err         error
	closed      int
}

func (f *fakeOnePasswordClient) ListVaults(context.Context) ([]onepassword.Vault, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.vaults, nil
}

func (f *fakeOnePasswordClient) ListItems(_ context.Context, vaultID string) ([]onepassword.ItemSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.items[vaultID], nil
}

func (f *fakeOnePasswordClient) GetItem(_ context.Context, vaultID, itemID string) (onepassword.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return onepassword.Item{}, f.err
	}
	return f.full[vaultID+"/"+itemID], nil
}

func (f *fakeOnePasswordClient) Resolve(_ context.Context, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolveErrs != nil {
		if err, ok := f.resolveErrs[ref]; ok {
			return "", err
		}
	}
	if f.resolved != nil {
		if val, ok := f.resolved[ref]; ok {
			return val, nil
		}
	}
	return "", errors.New("not found")
}

func (f *fakeOnePasswordClient) ResolveAll(ctx context.Context, refs []string) (map[string]string, map[string]error) {
	vals := map[string]string{}
	errs := map[string]error{}
	for _, r := range refs {
		v, err := f.Resolve(ctx, r)
		if err != nil {
			errs[r] = err
			continue
		}
		vals[r] = v
	}
	return vals, errs
}

func (f *fakeOnePasswordClient) CreateItem(_ context.Context, params onepassword.ItemWriteParams) (onepassword.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeDenied {
		return onepassword.Item{}, onepassword.ErrWriteDenied
	}
	f.nextID++
	id := "created-" + string(rune('0'+f.nextID))
	f.created = append(f.created, params)
	fields := make([]onepassword.ItemField, 0, len(params.Fields))
	if f.resolved == nil {
		f.resolved = map[string]string{}
	}
	for i, wf := range params.Fields {
		fid := wf.ID
		if fid == "" {
			fid = "f-" + string(rune('a'+i))
		}
		fields = append(fields, onepassword.ItemField{
			ID:           fid,
			Title:        wf.Title,
			Label:        wf.Title,
			SectionTitle: wf.SectionTitle,
			Type:         wf.Type,
			Purpose:      wf.Purpose,
			Value:        wf.Value,
		})
		if _, skip := f.resolveErrs[onepassword.BuildReference(params.VaultID, id, fid)]; !skip {
			f.resolved[onepassword.BuildReference(params.VaultID, id, fid)] = wf.Value
		}
	}
	item := onepassword.Item{
		ItemSummary: onepassword.ItemSummary{
			ID:       id,
			VaultID:  params.VaultID,
			Title:    params.Title,
			Category: params.Category,
			URLs:     params.URLs,
			Tags:     params.Tags,
		},
		Fields: fields,
	}
	if f.items == nil {
		f.items = map[string][]onepassword.ItemSummary{}
	}
	if f.full == nil {
		f.full = map[string]onepassword.Item{}
	}
	f.items[params.VaultID] = append(f.items[params.VaultID], item.ItemSummary)
	f.full[params.VaultID+"/"+id] = item
	return item, nil
}

func (f *fakeOnePasswordClient) UpdateItem(_ context.Context, vaultID, itemID string, params onepassword.ItemWriteParams) (onepassword.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeDenied {
		return onepassword.Item{}, onepassword.ErrWriteDenied
	}
	f.updated = append(f.updated, params)
	item := f.full[vaultID+"/"+itemID]
	item.Title = params.Title
	if f.resolved == nil {
		f.resolved = map[string]string{}
	}
	for i, wf := range params.Fields {
		fid := wf.ID
		if fid == "" {
			fid = "f-" + string(rune('a'+i))
		}
		item.Fields = append(item.Fields, onepassword.ItemField{
			ID:           fid,
			Title:        wf.Title,
			Label:        wf.Title,
			SectionTitle: wf.SectionTitle,
			Type:         wf.Type,
			Purpose:      wf.Purpose,
			Value:        wf.Value,
		})
		f.resolved[onepassword.BuildReference(vaultID, itemID, fid)] = wf.Value
	}
	f.full[vaultID+"/"+itemID] = item
	return item, nil
}

func (f *fakeOnePasswordClient) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return nil
}

func newOnePasswordTestEnv(t *testing.T, env map[string]string, with ...func(*Deps)) (*testEnv, *fakeRestarter) {
	t.Helper()
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	e, _, rs := newConfigurationEnv(t, src, with...)
	return e, rs
}

func TestOnePasswordAccountsUIAndErrors(t *testing.T) {
	// Unconfigured: card appears, data-op-bind does not.
	e, _ := newOnePasswordTestEnv(t, map[string]string{})
	c := e.client()
	res, body := e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings?tab=accounts = %d", res.StatusCode)
	}
	if !strings.Contains(body, `id="acct-onepassword"`) {
		t.Errorf("Accounts tab missing 1Password card")
	}
	if !strings.Contains(body, `data-op-test`) {
		t.Errorf("1Password card missing test button")
	}
	if strings.Contains(body, `data-op-bind`) {
		t.Errorf("unconfigured 1Password should not render platform bind picker")
	}

	// Configured with op:// binding and startup lookup error: picker, op-chip, and Review link appear without leaking secrets.
	const opToken = "ops_secret_never_leak_9f1a"
	const rawH1Ref = "op://vault1/item1/tokenfield"
	e2, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": opToken,
		"H1_USERNAME":              "fake-user",
		"H1_TOKEN":                 rawH1Ref,
	}, func(d *Deps) {
		d.OnePasswordErrors = map[string]string{
			"hackerone": "vault lookup failed for H1_TOKEN",
		}
	})
	res, body = e2.do(e2.client(), "GET", "/settings?tab=accounts", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET configured /settings?tab=accounts = %d", res.StatusCode)
	}
	for _, want := range []string{`data-op-bind data-group="hackerone" data-platform="hackerone"`, `data-op-sync`, `op-chip`, `Managed by 1Password · leave blank to keep`, `Review 1Password settings`, `#acct-onepassword`, `vault lookup failed for H1_TOKEN`} {
		if !strings.Contains(body, want) {
			t.Errorf("configured Accounts tab missing %q", want)
		}
	}
	if strings.Contains(body, opToken) {
		t.Errorf("Accounts tab leaked 1Password token")
	}
}

func TestOnePasswordSaveRetainReplaceClearAndDisconnect(t *testing.T) {
	const (
		tok1    = "ops_fake_token_one_1111"
		tok2    = "ops_fake_token_two_2222"
		connTok = "conn_fake_token_3333"
		connURL = "https://connect.example.com"
	)
	e, _ := newOnePasswordTestEnv(t, map[string]string{})
	c := e.client()
	h := http.Header{"Origin": {e.srv.URL}}

	// Save Service Account token + default vault.
	res, _ := e.do(c, "POST", "/settings/accounts", url.Values{
		"group":                       {"onepassword"},
		"HUNTDECK_1PASSWORD_PROVIDER": {"service_account"},
		"HUNTDECK_1PASSWORD_TOKEN":    {tok1},
		"HUNTDECK_1PASSWORD_VAULT":    {"Hunting"},
	}, h)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("save service_account = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Blank token retains saved token when updating vault.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":                       {"onepassword"},
		"HUNTDECK_1PASSWORD_PROVIDER": {"service_account"},
		"HUNTDECK_1PASSWORD_TOKEN":    {""},
		"HUNTDECK_1PASSWORD_VAULT":    {"Bounty"},
	}, h)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("retain token = %d", res.StatusCode)
	}

	// Replace with Connect settings.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":                       {"onepassword"},
		"HUNTDECK_1PASSWORD_PROVIDER": {"connect"},
		"HUNTDECK_1PASSWORD_TOKEN":    {connTok},
		"HUNTDECK_1PASSWORD_URL":      {connURL},
	}, h)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("save connect = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Check rendered page shows Configured / no secret leaks.
	_, body := e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	for _, secret := range []string{tok1, tok2, connTok} {
		if strings.Contains(body, secret) {
			t.Errorf("page leaked secret %q", secret)
		}
	}
	if !strings.Contains(body, `data-op-bind`) {
		t.Errorf("expected data-op-bind after saving connect settings")
	}

	// Save op:// reference on HackerOne.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":                    {"hackerone"},
		"connection_method":        {"api"},
		"connection_method_before": {"api"},
		"H1_USERNAME":              {"fake-user"},
		"H1_TOKEN":                 {"op://v1/i1/f1"},
	}, h)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-saved") {
		t.Fatalf("save H1 op:// ref = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	if !strings.Contains(body, `op-chip`) {
		t.Errorf("expected op-chip for H1_TOKEN op:// binding")
	}

	// Disconnecting 1Password while H1_TOKEN still uses op:// is refused (400).
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":      {"onepassword"},
		"disconnect": {"1"},
	}, h)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("disconnect while op:// bound = %d, want 400", res.StatusCode)
	}

	// Disconnect HackerOne first, then disconnect 1Password.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":      {"hackerone"},
		"disconnect": {"1"},
	}, h)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-disconnected") {
		t.Fatalf("disconnect hackerone = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Disconnect 1Password clears token, URL, and proxy.
	res, _ = e.do(c, "POST", "/settings/accounts", url.Values{
		"group":      {"onepassword"},
		"disconnect": {"1"},
	}, h)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=accounts-disconnected") {
		t.Fatalf("disconnect = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = e.do(c, "GET", "/settings?tab=accounts", nil, nil)
	if strings.Contains(body, `data-op-bind`) {
		t.Errorf("expected data-op-bind to disappear after disconnect")
	}
}

func doJSONWithHeaders(t *testing.T, c *http.Client, method, fullURL, rawBody string, hdr http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, fullURL, strings.NewReader(rawBody))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func TestOnePasswordEndpoints(t *testing.T) {
	const (
		savedTok   = "ops_saved_token_secret_abc"
		tempTok    = "ops_temp_token_secret_xyz"
		itemPass   = "SUPER_SECRET_PASSWORD_999"
		itemToken  = "SUPER_SECRET_TOKEN_888"
		itemTOTP   = "SUPER_SECRET_TOTP_777"
		badProxyPW = "PROXY_PASS_LEAK_CHECK"
	)

	liveClient := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{
			{ID: "v-personal", Title: "Personal"},
			{ID: "v-hunt", Title: "Hunting"},
		},
		items: map[string][]onepassword.ItemSummary{
			"v-hunt": {
				{ID: "i-other", VaultID: "v-hunt", Title: "GitHub", Category: "LOGIN", URLs: []string{"https://github.com"}},
				{ID: "i-h1", VaultID: "v-hunt", Title: "HackerOne Account", Category: "LOGIN", URLs: []string{"https://hackerone.com"}},
			},
		},
		full: map[string]onepassword.Item{
			"v-hunt/i-h1": {
				ItemSummary: onepassword.ItemSummary{ID: "i-h1", VaultID: "v-hunt", Title: "HackerOne Account"},
				Fields: []onepassword.ItemField{
					{ID: "f-user", Title: "username", Label: "API Username", Type: "STRING", Value: "fake-user"},
					{ID: "f-tok", Title: "token", Label: "API Token", Type: "CONCEALED", Value: itemToken},
					{ID: "f-pw", Title: "password", Label: "Password", Type: "CONCEALED", Purpose: "PASSWORD", Value: itemPass},
					{ID: "f-otp", Title: "totp", Label: "One-Time Password", Type: "OTP", Value: "otpauth://totp/x?secret=" + itemTOTP, TOTP: "123456"},
				},
			},
		},
	}

	var factoryCalls int
	var factoryErr error
	var lastFactoryCfg config.OnePassword

	e, rs := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": savedTok,
		"HUNTDECK_1PASSWORD_VAULT": "Hunting",
	}, func(d *Deps) {
		d.OnePassword = liveClient
		d.OnePasswordFactory = func(_ context.Context, cfg config.OnePassword) (onepassword.Client, error) {
			factoryCalls++
			lastFactoryCfg = cfg
			if factoryErr != nil {
				return nil, factoryErr
			}
			return &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v-temp", Title: "Temp"}}}, nil
		}
	})
	c := e.client()
	h := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}}

	// 1. POST /settings/1password/test with no overrides reuses liveClient.
	res, body := e.do(c, "POST", "/settings/1password/test", url.Values{}, h)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"ok": true`) || !strings.Contains(body, `"count": 2`) {
		t.Fatalf("test saved = %d: %s", res.StatusCode, body)
	}
	if factoryCalls != 0 {
		t.Errorf("expected saved test to reuse live client, factoryCalls=%d", factoryCalls)
	}

	// 2. POST /settings/1password/test with override token calls factory.
	jsonH := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}, "Content-Type": {"application/json"}}
	res, body = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/test", `{"HUNTDECK_1PASSWORD_TOKEN":"`+tempTok+`"}`, jsonH)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"count": 1`) || factoryCalls != 1 || lastFactoryCfg.Token.Reveal() != tempTok {
		t.Fatalf("test override = %d calls=%d body=%s", res.StatusCode, factoryCalls, body)
	}

	// 3. Redacted failure never leaks secrets.
	factoryErr = errors.New("401 unauthorized for token " + tempTok + " via " + badProxyPW)
	res, body = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/test", `{"HUNTDECK_1PASSWORD_TOKEN":"`+tempTok+`","HUNTDECK_1PASSWORD_PROXY":"http://u:`+badProxyPW+`@127.0.0.1:8080"}`, jsonH)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("test failure status = %d: %s", res.StatusCode, body)
	}
	for _, secret := range []string{tempTok, savedTok, badProxyPW} {
		if strings.Contains(body, secret) {
			t.Errorf("test error leaked secret %q: %s", secret, body)
		}
	}

	// 4. GET /settings/1password/vaults
	res, body = e.do(c, "GET", "/settings/1password/vaults", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"default_vault": "Hunting"`) || !strings.Contains(body, `"v-hunt"`) {
		t.Fatalf("vaults = %d: %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("vaults Cache-Control = %q, want no-store", res.Header.Get("Cache-Control"))
	}

	// 5. GET /settings/1password/items resolves default_vault and ranks platform match first.
	res, body = e.do(c, "GET", "/settings/1password/items?platform=hackerone", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("items = %d: %s", res.StatusCode, body)
	}
	var itemsResp onePasswordItemsResponse
	if err := json.Unmarshal([]byte(body), &itemsResp); err != nil {
		t.Fatal(err)
	}
	if itemsResp.VaultID != "v-hunt" || len(itemsResp.Items) != 2 || itemsResp.Items[0].ID != "i-h1" || !itemsResp.Items[0].Recommended || itemsResp.Items[1].Recommended {
		t.Fatalf("unexpected items ordering: %+v", itemsResp)
	}

	// Query filter.
	res, body = e.do(c, "GET", "/settings/1password/items?vault=v-hunt&platform=hackerone&q=github", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("filtered items = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &itemsResp); err != nil {
		t.Fatal(err)
	}
	if len(itemsResp.Items) != 1 || itemsResp.Items[0].ID != "i-other" {
		t.Fatalf("unexpected filtered items: %+v", itemsResp)
	}

	// 6. GET /settings/1password/item-fields returns suggestions & metadata with ZERO secret values.
	res, body = e.do(c, "GET", "/settings/1password/item-fields?vault=v-hunt&item=i-h1&platform=hackerone", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("item-fields = %d: %s", res.StatusCode, body)
	}
	for _, secret := range []string{itemPass, itemToken, itemTOTP, "123456"} {
		if strings.Contains(body, secret) {
			t.Errorf("item-fields leaked secret %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, `op://v-hunt/i-h1/f-tok`) || !strings.Contains(body, `"H1_TOKEN"`) {
		t.Errorf("item-fields missing H1_TOKEN op:// suggestion: %s", body)
	}

	// 7. POST /settings/1password/sync triggers restart (JSON and HTML redirect).
	res, body = e.do(c, "POST", "/settings/1password/sync", url.Values{}, h)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"pending": true`) {
		t.Fatalf("sync JSON = %d: %s", res.StatusCode, body)
	}
	res, _ = e.do(c, "POST", "/settings/1password/sync", url.Values{}, http.Header{"Origin": {e.srv.URL}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=accounts&msg=accounts-reconnecting#acct-onepassword" {
		t.Fatalf("sync HTML = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
	rs.mu.Lock()
	asked := len(rs.asked)
	rs.mu.Unlock()
	if asked != 2 {
		t.Errorf("expected 2 restart requests, got %d", asked)
	}
}

func TestOnePasswordSyncUnconfiguredAndReadOnly(t *testing.T) {
	e, _ := newOnePasswordTestEnv(t, map[string]string{})
	h := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}}
	if res, _ := e.do(e.client(), "POST", "/settings/1password/sync", url.Values{}, h); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unconfigured sync = %d, want 400", res.StatusCode)
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	rc := ro.client()
	for _, tc := range []struct{ method, path string }{
		{"POST", "/settings/1password/test"},
		{"POST", "/settings/1password/sync"},
		{"GET", "/settings/1password/vaults"},
		{"GET", "/settings/1password/items"},
		{"GET", "/settings/1password/item-fields"},
	} {
		if res, _ := ro.do(rc, tc.method, tc.path, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("ReadOnly %s %s = %d, want 404", tc.method, tc.path, res.StatusCode)
		}
	}
}

func TestOnePasswordTestWithEnvironments(t *testing.T) {
	// Service Account with ONLY Environment access (ListVaults fails, ListEnvironments succeeds with >= 1 env).
	envOnly := &fakeOnePasswordEnvClient{
		fakeOnePasswordClient: &fakeOnePasswordClient{err: errors.New("403 forbidden: no vault access")},
		envs: []onepassword.Environment{
			{ID: "env-1", Name: "HuntDeck Prod"},
		},
	}
	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":       "ops_env_only_token",
		"HUNTDECK_1PASSWORD_ENVIRONMENT": "HuntDeck Prod",
	}, func(d *Deps) {
		d.OnePassword = envOnly
	})
	h := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}}
	res, body := e.do(e.client(), "POST", "/settings/1password/test", url.Values{}, h)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("env-only test = %d: %s", res.StatusCode, body)
	}
	var tr onePasswordTestResponse
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		t.Fatal(err)
	}
	if !tr.OK || tr.Count != 0 || tr.EnvCount != 1 || len(tr.Environments) != 1 || tr.Environments[0].Name != "HuntDeck Prod" {
		t.Fatalf("unexpected env-only test response: %+v", tr)
	}

	// Both vault and environment accessible returns both counts.
	both := &fakeOnePasswordEnvClient{
		fakeOnePasswordClient: &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}},
		envs: []onepassword.Environment{
			{ID: "env-1", Name: "HuntDeck Prod"},
			{ID: "env-2", Name: "HuntDeck Stage"},
		},
	}
	e2, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_both_token",
	}, func(d *Deps) {
		d.OnePassword = both
	})
	res, body = e2.do(e2.client(), "POST", "/settings/1password/test", url.Values{}, http.Header{"Origin": {e2.srv.URL}, "Accept": {"application/json"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("both test = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		t.Fatal(err)
	}
	if !tr.OK || tr.Count != 1 || tr.EnvCount != 2 {
		t.Fatalf("unexpected both test response: %+v", tr)
	}
}
