package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// An accepted listing before a restart is evidence of a sync only. It
// must never turn into an accepted token or an optional website login.
func TestAccountSyncHistory(t *testing.T) {
	now := time.Now()
	start, finish := now.Add(-time.Hour), now.Add(-55*time.Minute)
	last := store.Run{Platform: "hackerone", Mode: "quick", Status: store.RunOK, StartedAt: start, FinishedAt: &finish}
	other := func(change func(*store.Run)) store.Run { r := last; change(&r); return r }
	newer := func(status string) store.Run {
		return other(func(r *store.Run) { r.Mode = "full"; r.StartedAt = finish; r.Status = status })
	}
	token := platform.Credential{Name: "API token"}
	site := platform.Credential{Name: "Website login"}
	active := platform.Credential{Name: "API token", LastOK: &finish}
	failed := platform.Credential{Name: "API token", Failure: "denied", LastFail: &finish}
	s := &server{}
	for _, tt := range []struct {
		name  string
		runs  []store.Run
		creds []platform.Credential
		want  string
	}{
		{"after restart", []store.Run{last}, []platform.Credential{token, site}, "Last sync OK"},
		{"newer full", []store.Run{newer(store.RunOK), last}, []platform.Credential{token}, "Last sync OK"},
		{"live success", []store.Run{last}, []platform.Credential{active, site}, "Connected"},
		{"live failure", []store.Run{last}, []platform.Credential{token, failed}, "Needs attention"},
		{"public", []store.Run{last}, nil, "Public access"},
		{"no evidence", nil, []platform.Credential{token}, "Waiting for verification"},
		{"optional login", []store.Run{last}, []platform.Credential{site}, "Waiting for verification"},
		{"different platform", []store.Run{other(func(r *store.Run) { r.Platform = "bugcrowd" })}, []platform.Credential{token}, "Waiting for verification"},
		{"other mode", []store.Run{other(func(r *store.Run) { r.Mode = "web" })}, []platform.Credential{token}, "Waiting for verification"},
		{"single program", []store.Run{other(func(r *store.Run) { r.Trigger = store.TriggerProgram })}, []platform.Credential{token}, "Waiting for verification"},
		{"unfinished", []store.Run{other(func(r *store.Run) { r.FinishedAt = nil })}, []platform.Credential{token}, "Waiting for verification"},
		{"failed later", []store.Run{newer(store.RunFailed), last}, []platform.Credential{token}, "Waiting for verification"},
		{"partial later", []store.Run{last, newer(store.RunPartial)}, []platform.Credential{token}, "Waiting for verification"},
		{"stale", []store.Run{other(func(r *store.Run) { old := now.Add(-25 * time.Hour); r.StartedAt = old; r.FinishedAt = &old })}, []platform.Credential{token}, "Waiting for verification"},
		{"expired", []store.Run{last}, []platform.Credential{{Name: "API token", Expires: &finish}}, "Waiting for verification"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lines := s.signIns(PlatformInfo{Name: "hackerone", Credentials: func() []platform.Credential { return tt.creds }}, tt.runs, nil)
			g := accountGroup{Key: "hackerone", Platform: true, Configured: true, SignIn: lines}
			g.connectionState(false)
			if g.StateKey != tt.want {
				t.Fatalf("got %q, want %q", g.StateKey, tt.want)
			}
			if tt.want == "Last sync OK" {
				if g.State == "ok" || lines[0].State == "ok" || lines[0].LabelKey != "Waiting for verification" || len(lines[0].Parts) == 0 || lines[0].Parts[0].When == nil || !lines[0].Parts[0].When.Equal(finish) {
					t.Error("history must carry the actual finish time without verifying credentials")
				}
				if len(lines) > 1 && (lines[1].LabelKey != "Waiting for verification" || lines[1].Parts[0].When != nil) {
					t.Error("API poll leaked into optional sign-in")
				}
			}
		})
	}
}

func TestAccountHistoryRequiresCurrentConfiguration(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	s := &server{Deps: Deps{Accounts: saved, Store: e.store}}
	now := time.Now()
	finish := now.Add(-time.Minute)
	start := now.Add(-time.Hour)
	run := store.Run{Platform: "bugcrowd", Mode: "full", Status: store.RunOK, StartedAt: start, FinishedAt: &finish}
	p := PlatformInfo{Name: "bugcrowd", Credentials: func() []platform.Credential { return []platform.Credential{{Name: "Website login"}} }}
	for _, tt := range []struct {
		name, field string
		bound       bool
		changed     time.Time
		want        string
	}{
		{"same login", "BC_PASSWORD", true, start.Add(-time.Minute), "Last sync OK"},
		{"new password", "BC_PASSWORD", true, start.Add(time.Minute), "Waiting for verification"},
		{"mode switch", "BC_PUBLIC_ONLY", false, start.Add(time.Minute), "Waiting for verification"},
		{"changed vault", "HUNTDECK_1PASSWORD_VAULT", true, start.Add(time.Minute), "Waiting for verification"},
		{"unrelated vault", "HUNTDECK_1PASSWORD_VAULT", false, start.Add(time.Minute), "Last sync OK"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changedField, ok := config.ManagedField(tt.field)
			if !ok {
				t.Fatalf("unknown field %q", tt.field)
			}
			fields := []overrides.FieldState{
				{Field: config.Field{Name: "BC_EMAIL", Group: "bugcrowd"}, FromOnePassword: tt.bound, UpdatedAt: start.Add(-2 * time.Hour)},
				{Field: changedField, UpdatedAt: tt.changed},
			}
			ctx := context.WithValue(t.Context(), accountFieldsKey{}, fields)
			lines := s.signInsWithContext(ctx, p, []store.Run{run}, nil)
			g := accountGroup{Key: "bugcrowd", Platform: true, Configured: true, SignIn: lines}
			g.connectionState(false)
			if g.StateKey != tt.want {
				t.Fatalf("got %q, want %q", g.StateKey, tt.want)
			}
		})
	}
}

func TestOnePasswordAccountReadiness(t *testing.T) {
	for _, tt := range []struct {
		name, want              string
		loaded, failed, pending bool
	}{
		{"saved", "Saved", false, false, false},
		{"active", "Ready", true, false, false},
		{"unavailable", "Needs attention", true, true, false},
		{"pending", "Waiting to apply", true, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, _, restart := newOnePasswordSavedEnv(t, map[string]string{"HUNTDECK_1PASSWORD_TOKEN": "ops_fixture"}, func(d *Deps) {
				if tt.loaded {
					d.OnePassword = &fakeOnePasswordClient{}
				}
				if tt.failed {
					d.OnePasswordErrors = map[string]string{"bugcrowd": "fixture"}
				}
			})
			if tt.pending {
				restart.Restart(false)
			}
			res, body := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
			if res.StatusCode != http.StatusOK || !strings.Contains(body, `id="acct-onepassword" data-config-state="`+tt.want+`"`) {
				t.Errorf("missing 1Password state %q", tt.want)
			}
			res, body = e.do(e.client(), http.MethodGet, "/1password", nil, nil)
			_, summary, _ := strings.Cut(body, `class="op-kpi-label">Connection</span>`)
			summary, _, _ = strings.Cut(summary, "</div>")
			if res.StatusCode != http.StatusOK || !strings.Contains(summary, ">"+tt.want+"</span>") {
				t.Errorf("hub does not match account state %q", tt.want)
			}
		})
	}
}
