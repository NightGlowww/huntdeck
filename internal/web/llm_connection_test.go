package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mdpsec/huntdeck/internal/ai"
	"github.com/mdpsec/huntdeck/internal/config"
)

func TestModelCheckWaitsForAppliedConfiguration(t *testing.T) {
	var calls atomic.Int64
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": `{"answer":"ok"}`}}}})
	}))
	defer endpoint.Close()
	src := config.Source{LookupEnv: func(string) (string, bool) { return "", false }}
	e, _, rs := newConfigurationEnv(t, src, func(d *Deps) {
		d.AI = &ai.Client{BaseURL: endpoint.URL, Model: "fixture", APIKey: "fixture-key", HTTP: endpoint.Client()}
	})
	rs.Restart(false)
	res, _ := e.do(e.client(), http.MethodPost, "/llm/test", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/llm?failed=pending" || calls.Load() != 0 {
		t.Fatal("the model test used the old runtime while settings were pending")
	}
	rs.mu.Lock()
	rs.asked = nil
	rs.mu.Unlock()
	res, _ = e.do(e.client(), http.MethodPost, "/llm/test", nil, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/llm?checked=1&ms=") || calls.Load() != 1 {
		t.Fatal("the applied fake model was not tested")
	}
}

func TestModelCheckDoesNotReflectProviderResponse(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "fixture-secret-provider-detail", http.StatusInternalServerError)
	}))
	defer endpoint.Close()
	src := config.Source{LookupEnv: func(string) (string, bool) { return "", false }}
	e, _, _ := newConfigurationEnv(t, src, func(d *Deps) {
		d.AI = &ai.Client{BaseURL: endpoint.URL, Model: "fixture", APIKey: "fixture-key", HTTP: endpoint.Client()}
	})
	res, body := e.do(e.client(), http.MethodPost, "/llm/test", nil, nil)
	if res.Header.Get("Location") != "/llm?failed=connection" || strings.Contains(body, "fixture-secret") {
		t.Fatal("raw provider response reached the configuration result")
	}
}

func TestModelConfigurationReadErrorIsNotAnEmptyForm(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	if _, err := e.db.W.ExecContext(context.Background(), "ALTER TABLE app_settings RENAME TO unavailable_app_settings"); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(e.client(), http.MethodGet, "/llm", nil, nil)
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Configuration could not be loaded.") || strings.Contains(body, `id="llm-save"`) {
		t.Fatal("a configuration read error looked like an editable empty model")
	}
}
