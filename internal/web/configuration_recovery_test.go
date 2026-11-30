package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestConfigurationRecoveryDistinguishesKeyAndValue(t *testing.T) {
	for _, name := range []string{"damaged value", "missing key", "replaced key"} {
		t.Run(name, func(t *testing.T) {
			needsRecovery := name != "damaged value"
			missingKey := name == "missing key"
			e, saved, _ := newAccountsEnv(t)
			ctx := context.Background()
			var keyPath string
			if needsRecovery {
				var dbPath string
				if err := e.db.R.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbPath); err != nil {
					t.Fatal(err)
				}
				keyPath = filepath.Join(filepath.Dir(dbPath), secretbox.KeyFile)
				if missingKey {
					if err := os.Remove(keyPath); err != nil {
						t.Fatal(err)
					}
				} else {
					replacement := filepath.Join(t.TempDir(), secretbox.KeyFile)
					if _, err := secretbox.LoadOrCreate(replacement); err != nil {
						t.Fatal(err)
					}
					key, err := os.ReadFile(replacement)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(keyPath, key, 0600); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				broken := "fixture-corrupt-ciphertext"
				if err := e.store.UpdateAppSettings(ctx, func(store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
					return store.AppSettingsUpdate{Values: map[string]*string{"IT_TOKEN": &broken}}, nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			res, body := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("repair page status=%d", res.StatusCode)
			}
			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			text := visibleConfigurationText(doc)
			recovery := strings.Contains(text, "Restore the data backup before changing these settings.")
			if recovery != needsRecovery {
				t.Fatal("key loss and one damaged value have the same recovery instruction")
			}
			var field *html.Node
			walkHTML(doc, func(n *html.Node) {
				if attrVal(n, "name") == "IT_TOKEN" {
					field = n
				}
			})
			if field == nil {
				t.Fatal("repair field missing")
			}
			disabled := false
			for parent := field; parent != nil; parent = parent.Parent {
				disabled = disabled || hasAttribute(parent, "disabled")
			}
			if disabled != needsRecovery {
				t.Fatal("repair controls do not match key availability")
			}
			res, body = e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {"intigriti"}, "IT_TOKEN": {"replacement-fixture-token"}}, http.Header{"Accept": {"application/json"}})
			if needsRecovery {
				var answer accountSaveResponse
				if err := json.Unmarshal([]byte(body), &answer); err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != http.StatusInternalServerError || answer.Error != "storage" {
					t.Fatal("missing-key save invited an ineffective retry")
				}
				if _, err := os.Stat(keyPath); missingKey && !os.IsNotExist(err) {
					t.Fatal("a missing encryption key was silently replaced")
				}
			} else {
				if res.StatusCode != http.StatusOK {
					t.Fatalf("value repair status=%d", res.StatusCode)
				}
				cfg, err := saved.Config(ctx)
				if err != nil || cfg.Intigriti.Token.Reveal() != "replacement-fixture-token" {
					t.Fatal("a damaged value could not be replaced with the original key")
				}
			}
		})
	}
}

func TestConfigurationWaitingKeepsTheExistingSync(t *testing.T) {
	e, _, rs := newAccountsEnv(t)
	rs.waiting = []store.Run{{Platform: "fake", Mode: "full", Status: store.RunRunning, StartedAt: time.Now().Add(-time.Minute)}}
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {"intigriti"}, "IT_TOKEN": {"updated-fixture-token"}}, nil)
	if res.StatusCode != http.StatusSeeOther || len(rs.asked) != 1 || rs.asked[0] {
		t.Fatal("saving interrupted the active sync")
	}
	_, body := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
	if !strings.Contains(body, "Settings are saved. They will take effect after the current sync finishes.") {
		t.Fatal("the waiting state does not explain when settings will apply")
	}
	res, body = e.do(e.client(), http.MethodGet, "/settings/restart", nil, nil)
	var state struct{ Pending, Waiting bool }
	if err := json.Unmarshal([]byte(body), &state); err != nil || res.StatusCode != http.StatusOK || !state.Pending || !state.Waiting {
		t.Fatal("restart status claims settings are already applied")
	}
}
