package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestNotificationCredentialKeepReplaceClearAndReload(t *testing.T) {
	for _, tc := range []struct {
		kind, field, first, replacement string
	}{
		{store.NotifyDiscord, "url", "https://discord.com/api/webhooks/123/fixture_first_secret", "https://discord.com/api/webhooks/123/fixture_second_secret"},
		{store.NotifyWebhook, "url", "https://notify.example.com/fixture-first-secret", "https://notify.example.com/fixture-second-secret"},
		{store.NotifyTelegram, "token", "123456:ABCDEFGHIJKLMNOPQRSTUVWX_first", "123456:ABCDEFGHIJKLMNOPQRSTUVWX_second"},
		{store.NotifyBark, "device_key", "fixture_first_device", "fixture_second_device"},
		{store.NotifyServerChan, "send_key", "SCTfixture_first_secret", "SCTfixture_second_secret"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			e := newTestEnv(t)
			client := e.client()
			form := url.Values{"kind": {tc.kind}, "name": {"Fixture"}, "instant": {"1"}, "enabled": {"1"}, "event_invite": {"1"}, "chat_id": {"42"}, tc.field: {tc.first}}
			res, _ := e.do(client, http.MethodPost, "/settings/notifications", form, nil)
			if res.StatusCode != http.StatusSeeOther {
				t.Fatalf("create channel: %d", res.StatusCode)
			}
			all, err := e.store.NotifyChannels(context.Background())
			if err != nil || len(all) != 1 {
				t.Fatalf("saved channel missing: %v", err)
			}
			id := all[0].ID
			path := "/settings/notifications/" + strconv.FormatInt(id, 10)
			read := func() *store.NotifyChannel {
				t.Helper()
				c, err := e.store.NotifyChannel(context.Background(), id)
				if err != nil || c.ConfigUnreadable {
					t.Fatalf("saved channel unreadable: %v", err)
				}
				return c
			}
			for _, p := range []string{path, "/settings/notifications"} {
				_, body := e.do(client, http.MethodGet, p, nil, nil)
				if strings.Contains(body, tc.first) || strings.Contains(body, "sealed:v1:") {
					t.Fatal("a page returned a saved credential or ciphertext")
				}
				if p == path {
					inputs := notificationFormInputs(body)
					if input := inputs[tc.field]; input["type"] != "password" || input["value"] != "" {
						t.Fatal("the actual form does not provide a write-only credential input")
					}
					if clear := inputs["clear_credentials"]; clear["type"] != "checkbox" || clear["value"] != "1" {
						t.Fatal("the actual form cannot submit the explicit clear action")
					}
				}
			}
			form.Set(tc.field, "")
			form.Set("name", "Renamed")
			if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusSeeOther || !strings.Contains(read().Config, tc.first) {
				t.Fatal("a blank credential did not preserve the saved value")
			}
			form.Set(tc.field, tc.replacement)
			if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusSeeOther {
				t.Fatalf("replace credential: %d", res.StatusCode)
			}
			if c := read(); strings.Contains(c.Config, tc.first) || !strings.Contains(c.Config, tc.replacement) {
				t.Fatal("credential replacement did not take effect")
			}
			form.Set(tc.field, "")
			form.Set("clear_credentials", "1")
			if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusSeeOther {
				t.Fatalf("clear credential: %d", res.StatusCode)
			}
			c := read()
			if c.Enabled || strings.Contains(c.Config, tc.replacement) || channelCredentialSet(notify.ParseConfig(c.Config), c.Kind) {
				t.Fatal("clearing a required credential did not persist a disabled empty connection")
			}
			fresh, err := store.New(e.db, nil).NotifyChannel(context.Background(), id)
			if err != nil || fresh.Enabled || channelCredentialSet(notify.ParseConfig(fresh.Config), fresh.Kind) {
				t.Fatal("the cleared credential returned after reloading its store")
			}
			_, page := e.do(client, http.MethodGet, path, nil, nil)
			if strings.Contains(page, "saved; paste a new one") || strings.Contains(page, "saved; enter a new one") {
				t.Fatal("the cleared credential is still described as saved")
			}
			_, page = e.do(client, http.MethodGet, "/settings/notifications", nil, nil)
			if !strings.Contains(page, `disabled title="Needs connection details"`) {
				t.Fatal("the cleared connection still offers a test that cannot succeed")
			}
			form.Del("clear_credentials")
			if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusBadRequest {
				t.Fatal("a cleared connection was re-enabled without new credentials")
			}
		})
	}
}

func notificationFormInputs(body string) map[string]map[string]string {
	inputs := map[string]map[string]string{}
	z := html.NewTokenizer(strings.NewReader(body))
	inside := false
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			return inputs
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken && kind != html.EndTagToken {
			continue
		}
		token := z.Token()
		attrs := map[string]string{}
		for _, a := range token.Attr {
			attrs[a.Key] = a.Val
		}
		if token.Data == "form" {
			inside = kind != html.EndTagToken && attrs["id"] == "channel"
		} else if inside && token.Data == "input" {
			inputs[attrs["name"]] = attrs
		}
	}
}

func TestNotificationOptionalSigningSecretCanBeCleared(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	id, err := e.store.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "Signed", Kind: store.NotifyWebhook,
		Config: notify.Config{URL: "https://notify.example.com/hook", Secret: "fixture-signing-secret"}.JSON(), Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	path := "/settings/notifications/" + strconv.FormatInt(id, 10)
	form := url.Values{"name": {"Signed"}, "instant": {"1"}, "enabled": {"1"}, "secret": {""}, "clear_secret": {"1"}, "event_invite": {"1"}}
	if res, _ := e.do(e.client(), http.MethodPost, path, form, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("clear signing secret: %d", res.StatusCode)
	}
	c, err := e.store.NotifyChannel(ctx, id)
	if err != nil || !c.Enabled || notify.ParseConfig(c.Config).Secret != "" || notify.ParseConfig(c.Config).URL != "https://notify.example.com/hook" {
		t.Fatalf("clearing an optional secret changed the connection itself: %v", err)
	}
}

func TestUnreadableNotificationCanBeReconfiguredWithoutDiscardingIt(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	id, err := e.store.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "Repair fixture", Kind: store.NotifyWebhook,
		Config: notify.Config{URL: "https://notify.example.com/old"}.JSON(), Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.W.ExecContext(ctx, `UPDATE notify_channels SET config='sealed:v1:damaged' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	path := "/settings/notifications/" + strconv.FormatInt(id, 10)
	client := e.client()
	for _, page := range []string{path, "/settings/notifications"} {
		res, body := e.do(client, http.MethodGet, page, nil, nil)
		if res.StatusCode != http.StatusOK || strings.Contains(body, "sealed:v1:") || !strings.Contains(body, "Repair fixture") {
			t.Fatalf("corrupt connection cannot be repaired from %s", page)
		}
	}
	_, page := e.do(client, http.MethodGet, "/settings/notifications", nil, nil)
	if !strings.Contains(page, "Needs connection details") || !strings.Contains(page, "0 enabled") || !strings.Contains(page, `disabled title="Needs connection details"`) {
		t.Fatal("the list claims an unreadable connection is usable")
	}
	form := url.Values{"name": {"Repair fixture"}, "instant": {"1"}, "event_invite": {"1"}}
	if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusBadRequest {
		t.Fatal("saving unrelated edits silently discarded the unreadable configuration")
	}
	form.Set("url", "https://notify.example.com/repaired")
	form.Set("enabled", "1")
	if res, _ := e.do(client, http.MethodPost, path, form, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("repairing the connection failed: %d", res.StatusCode)
	}
	got, err := e.store.NotifyChannel(ctx, id)
	if err != nil || got.ConfigUnreadable || !got.Enabled || notify.ParseConfig(got.Config).URL != "https://notify.example.com/repaired" {
		t.Fatal("the repaired credential did not become usable")
	}
}

func TestMissingNotificationKeyShowsRecoveryWithoutReplacingIt(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	id, err := e.store.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "Missing key", Kind: store.NotifyWebhook,
		Config: notify.Config{URL: "https://notify.example.com/old"}.JSON(), Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	var path string
	if err := e.db.R.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(filepath.Dir(path), secretbox.KeyFile)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"name": {"Missing key"}, "url": {"https://notify.example.com/replacement"}, "instant": {"1"}, "enabled": {"1"}, "event_invite": {"1"}}
	res, body := e.do(e.client(), http.MethodPost, "/settings/notifications/"+strconv.FormatInt(id, 10), form, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Restore it from a backup") || strings.Contains(body, form.Get("url")) {
		t.Fatal("missing-key recovery did not remain usable or echoed a credential")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("the recovery form replaced an encryption key behind the user's back")
	}
}
