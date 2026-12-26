package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

type pausedWebSchedule struct{ Schedule }

func (pausedWebSchedule) Web(string) store.WebSyncSettings {
	return store.WebSyncSettings{Enabled: false, Interval: 24 * time.Hour}
}

type accountProbeClient struct {
	*fakeOnePasswordClient
	reads atomic.Int32
}

func (p *accountProbeClient) Resolve(ctx context.Context, ref string) (string, error) {
	p.reads.Add(1)
	return p.fakeOnePasswordClient.Resolve(ctx, ref)
}
func (p *accountProbeClient) ResolveAll(ctx context.Context, refs []string) (map[string]string, map[string]error) {
	p.reads.Add(int32(len(refs)))
	return p.fakeOnePasswordClient.ResolveAll(ctx, refs)
}

func TestAccountsAPIAndScopedVerification(t *testing.T) {
	const ref = "op://fixture/private_login/password"
	vault := &accountProbeClient{fakeOnePasswordClient: &fakeOnePasswordClient{resolved: map[string]string{ref: "fixture-protected"}}}
	var cred platform.CredentialState
	e, saved, restart := newOnePasswordSavedEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fixture_account",
		"BC_EMAIL":                 "private-login@example.com", "BC_PASSWORD": ref,
		"IH_API_KEY": "op://fixture/other/api-key",
	}, func(d *Deps) {
		d.OnePassword = vault
		d.WebSyncs["intigriti"] = d.WebSyncs["fake"]
		d.Schedule = pausedWebSchedule{d.Schedule}
		d.Platforms = []PlatformInfo{{Name: "bugcrowd", Credentials: func() []platform.Credential { return []platform.Credential{cred.Report("Website login")} }, Reports: func() bool { return true }}, {Name: "intigriti"}}
	})
	saved.SetOnePasswordResolver(vault.Resolve)
	ctx := t.Context()
	zero := 0
	if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{Username: "private_handle", Points: &zero}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bugcrowd", "inspectiv"} {
		if _, err := e.store.SaveReports(ctx, name, []platform.Report{{Key: "unique-1", Title: "private-title", ProgramHandle: "acme", SubmittedAt: time.Now().Add(-time.Hour), State: platform.ReportNew}}); err != nil {
			t.Fatal(err)
		}
	}
	id, err := e.store.StartRun(ctx, "bugcrowd", "quick", "scheduled", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.FinishRun(ctx, store.Run{ID: id, Status: store.RunOK, ListingRecent: true, StatsFailed: 2, RateLimited: 1, Error: "private-diagnostic"}); err != nil {
		t.Fatal(err)
	}
	cred.Accepted()
	read := func(path string, code int) string {
		t.Helper()
		res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
		if res.StatusCode != code || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Errorf("GET %s: status %d, want %d with no-store", path, res.StatusCode, code)
		}
		return body
	}
	var out struct {
		Accounts []struct {
			Platform, State, Storage string
			Bindings                 int
			Polls                    []struct {
				Warning     bool
				StatsFailed int `json:"stats_failed"`
			}
			Reports struct {
				Stored     int
				LastResult string `json:"last_result"`
			}
			Standing struct {
				Points *int
				Rank   *int
			}
		}
	}
	path := "/api/v1/accounts?platform=bugcrowd"
	body := read(path, 200)
	for _, bad := range []string{"ops_fixture", "op://", "private_login", "private-login", "private_handle", "private-title", "private-diagnostic", "fixture-protected"} {
		if strings.Contains(body, bad) {
			t.Fatal("private field in account metadata")
		}
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || len(out.Accounts) != 1 {
		t.Errorf("wanted one platform only, %v", err)
	} else {
		a := out.Accounts[0]
		if a.Platform != "bugcrowd" || a.State != "connected" || a.Bindings != 1 || len(a.Polls) != 1 || !a.Polls[0].Warning || a.Polls[0].StatsFailed != 2 || a.Reports.Stored != 1 || a.Reports.LastResult != "unknown" || a.Standing.Points == nil || *a.Standing.Points != 0 || a.Standing.Rank != nil {
			t.Error("account status lost connection, storage, sync warning, report count or sparse standing")
		}
	}
	read("/api/v1/accounts?platform=typo", 400)
	web := read("/api/v1/accounts?platform=intigriti", 200)
	var schedule struct {
		Accounts []struct {
			Web *struct {
				Enabled bool
				Seconds int64 `json:"interval_seconds"`
			} `json:"web_sync"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(web), &schedule); err != nil || len(schedule.Accounts) != 1 || schedule.Accounts[0].Web == nil || schedule.Accounts[0].Web.Enabled || schedule.Accounts[0].Web.Seconds != 86400 {
		t.Error("independent browser sync schedule is missing or wrong")
	}
	if err := json.Unmarshal([]byte(read("/api/v1/accounts", 200)), &out); err != nil || len(out.Accounts) != len(accountPlatforms) {
		t.Error("unconfigured platforms missing")
	}
	var analytics struct{ Reports int }
	if err := json.Unmarshal([]byte(read("/api/v1/reports/analytics?platform=bugcrowd", 200)), &analytics); err != nil || analytics.Reports != 1 {
		t.Errorf("filtered analytics included %d reports", analytics.Reports)
	}
	if vault.reads.Load() != 0 {
		t.Error("reading status or reports spent provider quota")
	}
	for _, query := range []string{"?platform=", "?platform=bad", "?platform=bugcrowd&platform=issuehunt", "?unknown_selector=bugcrowd"} {
		res, _ := e.do(e.client(), http.MethodPost, "/api/v1/1password/verify"+query, nil, nil)
		if res.StatusCode != 400 || vault.reads.Load() != 0 {
			t.Error("bad scope reached the vault")
		}
	}
	res, _ := e.do(e.client(), http.MethodPost, "/api/v1/1password/verify", url.Values{"platform": {"bugcrowd"}}, nil)
	if res.StatusCode != 400 || vault.reads.Load() != 0 {
		t.Error("body selector unexpectedly verified all bindings")
	}
	vault.reads.Store(0)
	res, reply := e.do(e.client(), http.MethodPost, "/api/v1/1password/verify?platform=bugcrowd", nil, nil)
	var check apiOnePasswordVerifyJSON
	if json.Unmarshal([]byte(reply), &check) != nil || res.StatusCode != 200 || check.Total != 1 || check.Passed != 1 || vault.reads.Load() != 1 {
		t.Errorf("scope reached %d fields, reads %d", check.Total, vault.reads.Load())
	}
	if b := read("/api/v1/1password/status", 200); !strings.Contains(b, `"state": "ready"`) {
		t.Error("1Password readiness missing from the API")
	}
	cred.Refused("private-diagnostic", true)
	if b := read(path, 200); !strings.Contains(b, `"state": "needs_attention"`) || strings.Contains(b, "private-diagnostic") {
		t.Error("refusal must be visible without raw provider details")
	}
	restart.Restart(false)
	if b := read("/api/v1/1password/status", 200); !strings.Contains(b, `"state": "waiting_to_apply"`) {
		t.Error("pending vault change appeared ready")
	}
	if b := read(path, 200); !strings.Contains(b, `"state": "waiting_to_apply"`) {
		t.Error("new settings inherited stale runtime evidence")
	}
}
func TestPublicDemoHidesAccountStatus(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	res, _ := e.do(e.client(), http.MethodGet, "/api/v1/accounts", nil, nil)
	if res.StatusCode != 404 {
		t.Fatalf("public account metadata status %d", res.StatusCode)
	}
}
