package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/totp"
)

func TestIsReferenceAndBuildReference(t *testing.T) {
	if !IsReference("op://vault/item/field") {
		t.Error("expected op:// reference to be detected")
	}
	if !IsReference("  op://vault/item/field  ") {
		t.Error("expected whitespace-padded op:// reference to be detected")
	}
	if IsReference("plain-secret") || IsReference("http://example.com") || IsReference("") {
		t.Error("non-op:// string reported as reference")
	}
	got := BuildReference("v123", "i456", "f789")
	if got != "op://v123/i456/f789" {
		t.Errorf("BuildReference = %q", got)
	}
}

func TestParseReference(t *testing.T) {
	valid := []struct {
		raw  string
		want Ref
	}{
		{
			raw:  "op://Hunting/HackerOne/password",
			want: Ref{Vault: "Hunting", Item: "HackerOne", Field: "password"},
		},
		{
			raw:  "op://v1/i2/sec3/token",
			want: Ref{Vault: "v1", Item: "i2", Section: "sec3", Field: "token"},
		},
		{
			raw:  "op://v1/i2/otp?attribute=otp",
			want: Ref{Vault: "v1", Item: "i2", Field: "otp", Attribute: "otp"},
		},
		{
			raw:  "op://v1/i2/sec3/otp?attribute=TOTP",
			want: Ref{Vault: "v1", Item: "i2", Section: "sec3", Field: "otp", Attribute: "totp"},
		},
		{
			raw:  "  op://My Vault/My Item/API Token  ",
			want: Ref{Vault: "My Vault", Item: "My Item", Field: "API Token"},
		},
	}
	for _, tc := range valid {
		got, err := ParseReference(tc.raw)
		if err != nil {
			t.Errorf("ParseReference(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseReference(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"not-a-ref-secret-xyz",
		"op://",
		"op://secretvault/secretitem",
		"op://vault/item/section/field/extra",
		"op://vault//field",
		"op://vault/item/",
		"op://./item/field",
		"op://vault/../field",
		"op://vault/item/field\n",
		"op://vault/item/field\x00",
		"op://vault/item/field?",
		"op://vault/item/field?attribute=password",
		"op://vault/item/field?foo=bar",
		"op://vault/item/field?attribute=otp&attribute=totp",
		"op://vault/item/field#frag",
	}
	for _, raw := range invalid {
		if _, err := ParseReference(raw); err == nil {
			t.Errorf("ParseReference(%q) expected error, got nil", raw)
		} else if len(raw) > 6 && strings.Contains(err.Error(), raw) {
			t.Errorf("ParseReference(%q) leaked raw input in error: %v", raw, err)
		}
	}
}

func TestNewValidation(t *testing.T) {
	ctx := context.Background()
	const tok = "ops_super_secret_token_value"

	if _, err := New(ctx, Options{Provider: "bogus", Token: tok}); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("invalid provider: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok}); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("missing connect URL: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "https://user:s3cretpw@connect.example.com"}); err == nil || strings.Contains(err.Error(), "s3cretpw") {
		t.Fatalf("connect URL with userinfo: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "ftp://connect.example.com"}); err == nil {
		t.Fatalf("non-http connect URL: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "http://127.0.0.1:8081", Proxy: "bad://proxy"}); err == nil {
		t.Fatalf("bad proxy: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderServiceAccount, Token: ""}); err == nil {
		t.Fatalf("empty token: err=%v", err)
	}
}

func TestConnectClient(t *testing.T) {
	const (
		token      = "connect_bearer_secret_999"
		totpSecret = "JBSWY3DPEHPK3PXP"
	)

	var statusOverride atomic.Int32
	var bodyOverride atomic.Value
	bodyOverride.Store("")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad token ` + token + `"}`))
			return
		}
		if code := statusOverride.Load(); code != 0 {
			w.WriteHeader(int(code))
			_, _ = w.Write([]byte(`{"error":"sensitive-backend-detail-` + token + `"}`))
			return
		}
		if b := bodyOverride.Load().(string); b != "" {
			_, _ = w.Write([]byte(b))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/vaults":
			_, _ = w.Write([]byte(`[{"id":"v1","name":"HuntDeck"}]`))
		case "/v1/vaults/v1/items":
			_, _ = w.Write([]byte(`[{"id":"i1","title":"HackerOne Example","category":"LOGIN","vault":{"id":"v1"},"urls":[{"href":"https://hackerone.com"}]}]`))
		case "/v1/vaults/v1/items/i1":
			_, _ = w.Write([]byte(`{
				"id":"i1","title":"HackerOne Example","category":"LOGIN","vault":{"id":"v1"},
				"urls":[{"href":"https://hackerone.com"}],
				"sections":[{"id":"s1","label":"API"}],
				"fields":[
					{"id":"fu","type":"STRING","purpose":"USERNAME","label":"username","value":"hunter@example.com"},
					{"id":"fp","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"pw-secret-value"},
					{"id":"ft","type":"CONCEALED","label":"token","value":"api-token-value","section":{"id":"s1"}},
					{"id":"fo","type":"OTP","label":"one-time password","value":"` + totpSecret + `","totp":"111222"},
					{"id":"fo2","type":"OTP","label":"backup otp","value":"","totp":"654321"}
				]
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()

	client, err := New(context.Background(), Options{
		Provider:   ProviderConnect,
		Token:      token,
		URL:        srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New connect: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	vaults, err := client.ListVaults(ctx)
	if err != nil || len(vaults) != 1 || vaults[0].ID != "v1" || vaults[0].Title != "HuntDeck" {
		t.Fatalf("ListVaults = (%+v, %v)", vaults, err)
	}

	items, err := client.ListItems(ctx, "v1")
	if err != nil || len(items) != 1 || items[0].ID != "i1" || len(items[0].URLs) != 1 {
		t.Fatalf("ListItems = (%+v, %v)", items, err)
	}

	item, err := client.GetItem(ctx, "v1", "i1")
	if err != nil || len(item.Fields) != 5 {
		t.Fatalf("GetItem = (%+v, %v)", item, err)
	}

	// JSON serialization MUST NEVER expose secret values, TOTP codes, or fields.
	rawItem, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"pw-secret-value", "api-token-value", totpSecret, "654321", `"fields"`} {
		if strings.Contains(string(rawItem), banned) {
			t.Errorf("json.Marshal(Item) leaked %q: %s", banned, rawItem)
		}
	}
	rawField, err := json.Marshal(item.Fields[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"pw-secret-value", `"value"`, `"totp"`} {
		if strings.Contains(string(rawField), banned) {
			t.Errorf("json.Marshal(ItemField) leaked %q: %s", banned, rawField)
		}
	}

	// Resolve by IDs, by titles, by section, and by purpose.
	cases := []struct {
		ref  string
		want string
	}{
		{"op://v1/i1/fp", "pw-secret-value"},
		{"op://HuntDeck/HackerOne Example/username", "hunter@example.com"},
		{"op://huntdeck/hackerone example/PASSWORD", "pw-secret-value"},
		{"op://HuntDeck/HackerOne Example/API/token", "api-token-value"},
		{"op://v1/i1/s1/ft", "api-token-value"},
		{"op://v1/i1/fo2?attribute=otp", "654321"},
	}
	for _, tc := range cases {
		got, err := client.Resolve(ctx, tc.ref)
		if err != nil {
			t.Errorf("Resolve(%q) error: %v", tc.ref, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Resolve(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}

	// Live TOTP code generated from field.Value.
	wantCode, err := totp.Code(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gotCode, err := client.Resolve(ctx, "op://v1/i1/fo?attribute=otp")
	if err != nil || gotCode != wantCode {
		t.Errorf("Resolve otp = (%q, %v), want %q", gotCode, err, wantCode)
	}

	// Missing vault/item/field return concise errors.
	if _, err := client.Resolve(ctx, "op://missing/i1/fp"); err == nil {
		t.Error("expected vault not found error")
	}
	if _, err := client.Resolve(ctx, "op://v1/missing/fp"); err == nil {
		t.Error("expected item not found error")
	}
	if _, err := client.Resolve(ctx, "op://v1/i1/missing"); err == nil {
		t.Error("expected field not found error")
	}

	// 401/404 must redact body and token.
	statusOverride.Store(http.StatusUnauthorized)
	if _, err := client.ListVaults(ctx); err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "sensitive-backend-detail") {
		t.Errorf("401 error leaked secret or body: %v", err)
	}
	statusOverride.Store(http.StatusNotFound)
	if _, err := client.GetItem(ctx, "v1", "i1"); err == nil || strings.Contains(err.Error(), "sensitive-backend-detail") {
		t.Errorf("404 error leaked body: %v", err)
	}
	statusOverride.Store(0)

	// Malformed JSON.
	bodyOverride.Store("{not-json")
	if _, err := client.ListVaults(ctx); err == nil {
		t.Error("expected invalid JSON error")
	}
}

func TestSuggestPlatformBindingsAndKeywords(t *testing.T) {
	item := Item{
		ItemSummary: ItemSummary{ID: "item1", VaultID: "vault1", Title: "Example"},
		Fields: []ItemField{
			{ID: "f_user", Label: "API Username", Type: "STRING", Value: "api-user"},
			{ID: "f_email", Purpose: "USERNAME", Label: "Email", Type: "EMAIL", Value: "hunter@example.com"},
			{ID: "f_pw", Purpose: "PASSWORD", Label: "Password", Type: "CONCEALED", Value: "pw"},
			{ID: "f_tok", Label: "API Token", Type: "CONCEALED", Value: "tok"},
			{ID: "f_sess", Label: "Session Cookie", Type: "CONCEALED", Value: "sess"},
			{ID: "f_otp", Label: "One-time password", Type: "Totp", Value: "JBSWY3DPEHPK3PXP"},
			{ID: "f_empty", Label: "Password", Type: "CONCEALED", Value: ""},
			{ID: "", Label: "API Key", Type: "CONCEALED", Value: "ignored"},
		},
	}

	wantFields := map[string][]string{
		"hackerone": {"H1_USERNAME", "H1_EMAIL", "H1_PASSWORD", "H1_TOKEN", "H1_TOTP_SECRET"},
		"bugcrowd":  {"BC_EMAIL", "BC_PASSWORD", "BC_SESSION", "BC_TOTP_SECRET"},
		"intigriti": {"IT_EMAIL", "IT_PASSWORD", "IT_TOKEN", "IT_TOTP_SECRET"},
		"yeswehack": {"YWH_EMAIL", "YWH_PASSWORD", "YWH_TOKEN", "YWH_TOTP_SECRET"},
		"vulbox":    {"VB_ACCOUNT", "VB_PASSWORD", "VB_SESSION", "VB_TOTP_SECRET"},
		"issuehunt": {"IH_API_KEY"},
		"gobugfree": {"GBF_EMAIL", "GBF_PASSWORD", "GBF_TOKEN", "GBF_TOTP_SECRET"},
		"inspectiv": {"INS_EMAIL", "INS_PASSWORD", "INS_TOKEN"},
		"cyberbay":  {"CB_EMAIL", "CB_PASSWORD", "CB_TOKEN", "CB_TOTP_SECRET"},
	}

	for platform, want := range wantFields {
		if kw := PlatformKeyword(platform); len(kw) == 0 {
			t.Errorf("PlatformKeyword(%q) returned empty", platform)
		}
		got := SuggestPlatformBindings("vault1", item, platform)
		gotMap := map[string]FieldSuggestion{}
		for _, s := range got {
			gotMap[s.FieldName] = s
			if !strings.HasPrefix(s.OpRef, "op://vault1/item1/") {
				t.Errorf("%s suggestion %s has non-immutable ref %q", platform, s.FieldName, s.OpRef)
			}
		}
		for _, fieldName := range want {
			if _, ok := gotMap[fieldName]; !ok {
				t.Errorf("%s missing expected suggestion %s (got %+v)", platform, fieldName, got)
			}
		}
	}

	if got := SuggestPlatformBindings("vault1", item, "unknown"); len(got) != 0 {
		t.Errorf("expected empty suggestions for unknown platform, got %+v", got)
	}
}

func TestSuggestGroupBindingsAndChineseLabels(t *testing.T) {
	cases := []struct {
		group  string
		fields []ItemField
		want   map[string]string
	}{
		{
			group: "huntmail",
			fields: []ItemField{
				{ID: "u1", Label: "Worker URL", Type: "URL", Value: "https://hm.example.workers.dev/path"},
				{ID: "k1", Label: "API Key", Type: "CONCEALED", Value: "hm-key"},
			},
			want: map[string]string{"HUNTMAIL_URL": "op://v1/i1/u1", "HUNTMAIL_API_KEY": "op://v1/i1/k1"},
		},
		{
			group: "network",
			fields: []ItemField{
				{ID: "p1", Label: "住宅代理", Type: "CONCEALED", Value: "http://u:p@127.0.0.1:8080"},
			},
			want: map[string]string{"HUNTDECK_PROXY": "op://v1/i1/p1"},
		},
		{
			group: "ai",
			fields: []ItemField{
				{ID: "c1", Label: "credential", Type: "CONCEALED", Value: "sk-test"},
			},
			want: map[string]string{"HUNTDECK_AI_KEY": "op://v1/i1/c1"},
		},
		{
			group: "pojia",
			fields: []ItemField{
				{ID: "c2", Label: "Secret Value", Type: "CONCEALED", Value: "pj-key"},
			},
			want: map[string]string{"HUNTDECK_POJIA_KEY": "op://v1/i1/c2"},
		},
		{
			group: "scan",
			fields: []ItemField{
				{ID: "s1", Label: "MCP 密钥", Type: "CONCEALED", Value: "ssk_test"},
			},
			want: map[string]string{"HUNTDECK_SCAN_KEY": "op://v1/i1/s1"},
		},
		{
			group: "jev",
			fields: []ItemField{
				{ID: "jk", Label: "API Token", Type: "CONCEALED", Value: "jev-key"},
				{ID: "jp", Label: "Proxy", Type: "CONCEALED", Value: "http://127.0.0.1:8888"},
			},
			want: map[string]string{"HUNTDECK_JEV_KEY": "op://v1/i1/jk", "HUNTDECK_JEV_PROXY": "op://v1/i1/jp"},
		},
		{
			group: "notify-discord",
			fields: []ItemField{
				{ID: "w1", Label: "Webhook URL", Type: "CONCEALED", Value: "https://discord.com/api/webhooks/1/abc"},
			},
			want: map[string]string{"url": "op://v1/i1/w1"},
		},
		{
			group: "notify-telegram",
			fields: []ItemField{
				{ID: "t1", Label: "Bot Token", Type: "CONCEALED", Value: "123456:ABCDEF"},
			},
			want: map[string]string{"token": "op://v1/i1/t1"},
		},
		{
			group: "notify-webhook",
			fields: []ItemField{
				{ID: "w2", Label: "Endpoint", Type: "URL", Value: "https://hooks.example.com/in"},
				{ID: "hs", Label: "Signing Secret", Type: "CONCEALED", Value: "hmac-secret"},
			},
			want: map[string]string{"url": "op://v1/i1/w2", "secret": "op://v1/i1/hs"},
		},
		{
			group: "notify-bark",
			fields: []ItemField{
				{ID: "b1", Label: "Device Key", Type: "CONCEALED", Value: "barkkey123"},
			},
			want: map[string]string{"device_key": "op://v1/i1/b1"},
		},
		{
			group: "notify-serverchan",
			fields: []ItemField{
				{ID: "sc", Label: "SendKey", Type: "CONCEALED", Value: "SCT123456T"},
			},
			want: map[string]string{"send_key": "op://v1/i1/sc"},
		},
		{
			group: "bugcrowd",
			fields: []ItemField{
				{ID: "cu", Label: "邮箱", Type: "STRING", Value: "u@example.com"},
				{ID: "cp", Label: "密码", Type: "CONCEALED", Value: "pw"},
				{ID: "co", Label: "动态码", Type: "STRING", Value: "JBSWY3DPEHPK3PXP"},
			},
			want: map[string]string{
				"BC_EMAIL":       "op://v1/i1/cu",
				"BC_PASSWORD":    "op://v1/i1/cp",
				"BC_TOTP_SECRET": "op://v1/i1/co",
			},
		},
	}

	for _, tc := range cases {
		if kw := GroupKeywords(tc.group); len(kw) == 0 {
			t.Errorf("GroupKeywords(%q) returned empty", tc.group)
		}
		if bf := GroupBindableFields(tc.group); len(bf) == 0 {
			t.Errorf("GroupBindableFields(%q) returned empty", tc.group)
		}
		got := SuggestGroupBindings("v1", Item{
			ItemSummary: ItemSummary{ID: "i1", VaultID: "v1", Title: tc.group},
			Fields:      tc.fields,
		}, tc.group)
		gotMap := map[string]string{}
		for _, s := range got {
			gotMap[s.FieldName] = s.OpRef
		}
		for k, wantRef := range tc.want {
			if gotMap[k] != wantRef {
				t.Errorf("group %s field %s = %q, want %q (all=%+v)", tc.group, k, gotMap[k], wantRef, got)
			}
		}
	}
}

func TestConnectResolveAllMemoizationAndWriteUpsert(t *testing.T) {
	const token = "connect_rw_secret_token"
	var (
		vaultGets atomic.Int32
		itemLists atomic.Int32
		itemGets  atomic.Int32
		denyWrite atomic.Bool
		stored    map[string]any
	)

	stored = map[string]any{
		"id":       "i1",
		"title":    "Existing Item",
		"category": "LOGIN",
		"vault":    map[string]string{"id": "v1"},
		"tags":     []string{"existing-tag"},
		"urls":     []map[string]string{{"href": "https://existing.example.com"}},
		"sections": []map[string]string{{"id": "sec_user", "label": "User Notes"}},
		"fields": []map[string]any{
			{"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "old@example.com"},
			{"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "old-secret-pw"},
			{"id": "custom_passkey", "type": "UNSUPPORTED", "label": "passkey", "value": "keep-passkey"},
			{"id": "custom_note", "type": "STRING", "label": "my_custom", "value": "keep-me", "section": map[string]string{"id": "sec_user"}},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && denyWrite.Load() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"read-only vault"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults":
			vaultGets.Add(1)
			_, _ = w.Write([]byte(`[{"id":"v1","name":"HuntDeck"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/v1/items":
			itemLists.Add(1)
			_ = json.NewEncoder(w).Encode([]map[string]any{stored})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/v1/items/i1":
			itemGets.Add(1)
			_ = json.NewEncoder(w).Encode(stored)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/vaults/v1/items":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body["id"] = "i2"
			stored = body
			_ = json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/vaults/v1/items/i1":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stored = body
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := New(context.Background(), Options{
		Provider:   ProviderConnect,
		Token:      token,
		URL:        srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New connect: %v", err)
	}
	ctx := context.Background()

	// ResolveAll deduplicates refs and fetches vaults/items/item only once.
	vals, errs := ResolveAll(ctx, client, []string{
		"op://v1/i1/username",
		"op://v1/i1/password",
		"op://v1/i1/username",
		"op://v1/i1/missing",
	})
	if vals["op://v1/i1/username"] != "old@example.com" || vals["op://v1/i1/password"] != "old-secret-pw" {
		t.Fatalf("unexpected resolved values: %+v", vals)
	}
	if _, ok := errs["op://v1/i1/missing"]; !ok {
		t.Fatalf("expected error for missing field, got %+v", errs)
	}
	if vaultGets.Load() != 1 || itemLists.Load() != 1 || itemGets.Load() != 1 {
		t.Errorf("expected memoized calls (1,1,1), got (%d,%d,%d)", vaultGets.Load(), itemLists.Load(), itemGets.Load())
	}

	// UpsertItem creates when syncTag absent.
	tag := SyncTag("cred", "hackerone|acme|scope1")
	if !strings.HasPrefix(tag, "huntdeck:cred:") {
		t.Fatalf("unexpected sync tag: %q", tag)
	}
	created, wasCreated, err := UpsertItem(ctx, client, ItemWriteParams{
		VaultID: "v1",
		Title:   "Acme Test Creds",
		Tags:    []string{"huntdeck"},
		URLs:    []string{"https://app.example.com"},
		Fields: []ItemWriteField{
			{Purpose: "USERNAME", Title: "username", Type: "text", Value: "tester@example.com"},
			{Purpose: "PASSWORD", Title: "password", Type: "concealed", Value: "brand-new-secret"},
		},
	}, tag)
	if err != nil || !wasCreated || created.ID != "i2" {
		t.Fatalf("UpsertItem create = (%+v, created=%v, err=%v)", created, wasCreated, err)
	}

	// Now put the tag on i1 and verify UpdateItem preserves user custom field & passkey.
	stored["id"] = "i1"
	stored["tags"] = []string{"existing-tag", tag}
	stored["fields"] = []map[string]any{
		{"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "old@example.com"},
		{"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "old-secret-pw"},
		{"id": "custom_passkey", "type": "UNSUPPORTED", "label": "passkey", "value": "keep-passkey"},
		{"id": "custom_note", "type": "STRING", "label": "my_custom", "value": "keep-me"},
	}
	updated, wasCreated, err := UpsertItem(ctx, client, ItemWriteParams{
		VaultID: "v1",
		Title:   "Acme Test Creds Updated",
		URLs:    []string{"https://api.example.com"},
		Fields: []ItemWriteField{
			{Purpose: "PASSWORD", Title: "password", Type: "concealed", Value: "rotated-secret"},
			{SectionTitle: "Test Credentials", Title: "role", Type: "text", Value: "admin"},
		},
	}, tag)
	if err != nil || wasCreated {
		t.Fatalf("UpsertItem update = (%+v, created=%v, err=%v)", updated, wasCreated, err)
	}
	gotFields := map[string]string{}
	for _, f := range updated.Fields {
		gotFields[f.ID] = f.Value
	}
	if gotFields["password"] != "rotated-secret" || gotFields["custom_passkey"] != "keep-passkey" || gotFields["custom_note"] != "keep-me" {
		t.Errorf("UpdateItem did not preserve fields properly: %+v", gotFields)
	}

	// Write denied returns ErrWriteDenied and redacts secrets.
	denyWrite.Store(true)
	_, _, err = UpsertItem(ctx, client, ItemWriteParams{
		VaultID: "v1",
		Title:   "Should Fail",
		Fields: []ItemWriteField{
			{Purpose: "PASSWORD", Title: "password", Type: "concealed", Value: "top-secret-pw"},
		},
	}, SyncTag("cred", "other"))
	if !IsWriteDenied(err) {
		t.Fatalf("expected ErrWriteDenied, got %v", err)
	}
	if strings.Contains(err.Error(), "top-secret-pw") || strings.Contains(err.Error(), token) {
		t.Errorf("ErrWriteDenied leaked secret: %v", err)
	}
}

type fakeClient struct {
	calls  atomic.Int32
	val    string
	err    error
	lastIn string
}

func (f *fakeClient) ListVaults(context.Context) ([]Vault, error)              { return nil, nil }
func (f *fakeClient) ListItems(context.Context, string) ([]ItemSummary, error) { return nil, nil }
func (f *fakeClient) GetItem(context.Context, string, string) (Item, error)    { return Item{}, nil }
func (f *fakeClient) Close() error                                             { return nil }
func (f *fakeClient) Resolve(_ context.Context, ref string) (string, error) {
	f.calls.Add(1)
	f.lastIn = ref
	if f.err != nil {
		return "", f.err
	}
	return f.val, nil
}

func TestCachedResolver(t *testing.T) {
	ctx := context.Background()

	// Nil client returns clean error.
	nilResolve := CachedResolver(nil, time.Minute)
	if _, err := nilResolve(ctx, "op://v/i/f"); err == nil {
		t.Fatal("expected error for nil client")
	}

	fc := &fakeClient{val: "first"}
	resolve := CachedResolver(fc, 40*time.Millisecond)

	// First call populates cache; second hits cache.
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "first" {
		t.Fatalf("first resolve = (%q, %v)", v, err)
	}
	fc.val = "second"
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "first" || fc.calls.Load() != 1 {
		t.Fatalf("cache hit failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}

	// After TTL expires, fetches fresh value.
	time.Sleep(55 * time.Millisecond)
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "second" || fc.calls.Load() != 2 {
		t.Fatalf("cache expiry failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}

	// Errors are never cached.
	fc.err = errors.New("boom")
	if _, err := resolve(ctx, "op://v/i/err"); err == nil {
		t.Fatal("expected error")
	}
	fc.err = nil
	fc.val = "recovered"
	if v, err := resolve(ctx, "op://v/i/err"); err != nil || v != "recovered" || fc.calls.Load() != 4 {
		t.Fatalf("error was cached or failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}
}
