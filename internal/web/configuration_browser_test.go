package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/ai"
	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/platform"
)

type configurationLoopbackTransport struct{ external *atomic.Int64 }

func (tr configurationLoopbackTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if ip := net.ParseIP(r.URL.Hostname()); ip == nil || !ip.IsLoopback() {
		tr.external.Add(1)
		return nil, errors.New("configuration fixture refused an external request")
	}
	return http.DefaultTransport.RoundTrip(r)
}

// Opt-in: actual forms and buttons in installed Chrome, against synthetic
// loopback services. No platform, notification, scanner or real model is called.
func TestConfigurationBrowser(t *testing.T) {
	if os.Getenv("HUNTDECK_BROWSER_TESTS") != "1" {
		t.Skip("set HUNTDECK_BROWSER_TESTS=1 for native Chrome configuration checks")
	}
	ctx := context.Background()
	var modelCalls, checks, external atomic.Int64
	var failRestart atomic.Bool
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-model-key" {
			http.Error(w, "fixture rejected request", http.StatusBadRequest)
			return
		}
		modelCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"answer\":\"ok\"}"}}]}`)
	}))
	defer model.Close()
	env := map[string]string{"GBF_EMAIL": "saved@example.com", "GBF_PASSWORD": "saved-password", "GBF_TOKEN": "saved-token", "GBF_RATE": "1.5"}
	src := config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}
	var deps Deps
	e, saved, rs := newConfigurationEnv(t, src, func(d *Deps) { deps = *d })
	var current atomic.Pointer[http.Handler]
	initial := e.srv.Config.Handler
	current.Store(&initial)
	e.srv.Close()

	apply := func() error {
		cfg, err := saved.Config(ctx)
		if err != nil {
			return err
		}
		polled, err := saved.TakePollAfterRestart(ctx)
		if err != nil {
			return err
		}
		checks.Add(int64(len(polled)))
		rs.mu.Lock()
		rs.asked = nil
		rs.waiting = nil
		rs.mu.Unlock()
		next := deps
		next.Password = cfg.Password.Reveal()
		next.Language = cfg.Language
		next.Platforms = append([]PlatformInfo(nil), deps.Platforms...)
		if cfg.GObugfree.Enabled() {
			verified := time.Now()
			credential := platform.Credential{Name: "API token", LastOK: &verified}
			if cfg.GObugfree.Token == "" {
				credential.Name = "Website login"
				if cfg.GObugfree.TOTPSecret == "" && !cfg.GObugfree.PublicOnly {
					credential.LastOK = nil
					credential.LastFail = &verified
					credential.Failure = "account asks for a 2FA code; set GBF_TOTP_SECRET"
					credential.Stuck = true
				}
			}
			next.Platforms = append(next.Platforms, PlatformInfo{Name: "gobugfree", Credentials: func() []platform.Credential {
				if cfg.GObugfree.PublicOnly {
					return nil
				}
				return []platform.Credential{credential}
			}})
		}
		next.AI, next.AIModel, next.AIBaseURL = nil, "", ""
		if cfg.AIBaseURL != "" && cfg.AIModel != "" {
			next.AI = &ai.Client{BaseURL: cfg.AIBaseURL, Model: cfg.AIModel, APIKey: cfg.AIKey.Reveal(), HTTP: &http.Client{Transport: configurationLoopbackTransport{external: &external}}}
			next.AIModel, next.AIBaseURL = cfg.AIModel, cfg.AIBaseURL
		}
		h, err := NewHandler(next)
		if err != nil {
			return err
		}
		current.Store(&h)
		return nil
	}

	fixture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__configuration/state":
			cfg, err := saved.Config(ctx)
			if err != nil {
				http.Error(w, "fixture configuration unavailable", http.StatusInternalServerError)
				return
			}
			pending, _ := rs.Pending(ctx)
			writeJSON(w, http.StatusOK, map[string]any{
				"preserved":  cfg.GObugfree.Email == "saved@example.com" && cfg.GObugfree.Password.Reveal() == "saved-password" && cfg.GObugfree.Token.Reveal() == "saved-token",
				"auth_empty": cfg.GObugfree.Email == "" && cfg.GObugfree.Password == "" && cfg.GObugfree.Token == "" && !cfg.GObugfree.PublicOnly,
				"rate":       cfg.GObugfree.Rate, "login_saved": cfg.GObugfree.Email == "browser@example.com" && cfg.GObugfree.Password.Reveal() == "  fixture browser password  ",
				"totp_saved": cfg.GObugfree.TOTPSecret != "", "model_saved": cfg.AIBaseURL == model.URL && cfg.AIModel == "fixture-model" && cfg.AIKey.Reveal() == "fixture-model-key",
				"password_saved": cfg.Password.Reveal() == "fixture access password", "pending": pending, "checks": checks.Load(), "model_calls": modelCalls.Load(), "external": external.Load(),
			})
		case "/__configuration/apply":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			if err := apply(); err != nil {
				http.Error(w, "fixture apply failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/__configuration/fault":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			failRestart.Store(r.URL.Query().Get("on") == "1")
			w.WriteHeader(http.StatusNoContent)
		default:
			if r.URL.Path == "/settings/restart" && failRestart.Load() {
				http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
				return
			}
			(*current.Load()).ServeHTTP(w, r)
		}
	})
	e.srv = httptest.NewServer(fixture)
	t.Cleanup(e.srv.Close)
	script, err := filepath.Abs("../../scripts/configuration-audit.mjs")
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("HUNTDECK_CONFIGURATION_AUDIT_OUT")
	if out == "" {
		out = t.TempDir()
	}
	runCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	args := []string{script, "--base", e.srv.URL, "--model", model.URL, "--out", out}
	if section := os.Getenv("HUNTDECK_CONFIGURATION_AUDIT_SECTION"); section != "" {
		args = append(args, "--section", section)
	}
	command := exec.CommandContext(runCtx, "node", args...)
	result, err := command.CombinedOutput()
	t.Log(string(result))
	if err != nil {
		t.Fatalf("configuration browser audit failed: %v", err)
	}
	if external.Load() != 0 {
		t.Fatal("fixture attempted external network access")
	}
}
