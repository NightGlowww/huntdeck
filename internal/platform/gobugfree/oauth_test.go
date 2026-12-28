package gobugfree

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
)

func TestEncryptedSessionRenewal(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, secretbox.KeyFile)
	if _, err := secretbox.LoadOrCreate(key); err != nil {
		t.Fatal(err)
	}
	var refreshes atomic.Int32
	var revoke atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/protocol/openid-connect/token" {
			t.Error("unexpected request")
			w.WriteHeader(404)
			return
		}
		count := refreshes.Add(1)
		if count == 1 && r.FormValue("refresh_token") != "seed-grant" || count > 1 && r.FormValue("refresh_token") != "rotated-grant" {
			t.Error("wrong grant generation")
		}
		if revoke.Load() {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"contains rotated-grant"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "temporary-access", RefreshToken: "rotated-grant", ExpiresIn: 300, RefreshExpiresIn: 1800})
	}))
	defer srv.Close()
	makeClient := func() *Client {
		t.Helper()
		f, err := sessionjar.NewOAuthFile(dir, Name, "", "refresh_token=seed-grant")
		if err != nil {
			t.Fatal(err)
		}
		return newTestClient(t, Options{IDURL: srv.URL, BaseURL: srv.URL, Token: "refresh_token=seed-grant", OAuth: f})
	}
	c := makeClient()
	ctx := context.Background()
	if err := c.ensureSession(ctx); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "sessions", "gobugfree-oauth.enc")
	encrypted, err := os.ReadFile(file)
	if err != nil || len(encrypted) == 0 || strings.Contains(string(encrypted), "rotated-grant") || strings.Contains(string(encrypted), "temporary-access") {
		t.Fatal("grant not sealed")
	}
	if stat, err := os.Stat(file); err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("unsafe grant permissions")
	}
	c = makeClient()
	if a, r := c.tokens(); a != "temporary-access" || r != "rotated-grant" || c.NextSessionCheck().IsZero() {
		t.Fatal("restart lost session or expiry")
	}
	if err := c.ensureSession(ctx); err != nil || refreshes.Load() != 1 {
		t.Fatal("unexpected refresh after restart")
	}
	advance := time.Now().Add(290 * time.Second)
	c.now = func() time.Time { return advance }
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if err := c.ensureSession(ctx); err != nil {
				t.Error("renewal failed")
			}
		})
	}
	wg.Wait()
	if refreshes.Load() != 2 {
		t.Fatal("concurrent refresh not serialized")
	}
	revoke.Store(true)
	c.now = func() time.Time { return advance.Add(300 * time.Second) }
	err = c.ensureSession(ctx)
	if !errors.Is(err, ErrSessionExpired) || strings.Contains(err.Error(), "rotated-grant") {
		t.Fatal("revocation not handled safely")
	}
	if _, err = os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("revoked grant retained")
	}
}

func TestSessionOwnershipAndTamper(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, secretbox.KeyFile)
	if _, err := secretbox.LoadOrCreate(key); err != nil {
		t.Fatal(err)
	}
	f, err := sessionjar.NewOAuthFile(dir, Name, "a@example.com", "")
	if err != nil || f.Save("sample") != nil {
		t.Fatal("initial save")
	}
	file := filepath.Join(dir, "sessions", "gobugfree-oauth.enc")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	other, err := sessionjar.NewOAuthFile(dir, Name, "b@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := other.Read(); err != nil || v != "" {
		t.Fatal("session crossed accounts")
	}
	if f.Save("stale") == nil {
		t.Fatal("stale client could overwrite new session")
	}
	if err = os.WriteFile(file, before, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = other.Read(); err == nil {
		t.Fatal("foreign ciphertext was accepted")
	}
	if err = os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if other.Save("new") == nil {
		t.Fatal("key silently regenerated")
	}
	if _, err = os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key replaced")
	}
	if sessionjar.ClearOAuth(dir, Name) != nil {
		t.Fatal("disconnect did not clear grant")
	}
}
