package web

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// The HTML view is bounded; its text export promises every matching asset.
// Keep the fixture beyond both limits, not just the first screen's limit.
func TestScopeTextExportBeyondShowAllLimit(t *testing.T) {
	d := &programData{}
	for i := 0; i < scopeRowsAll+5; i++ {
		d.InScope = append(d.InScope, store.EntryView{Identifier: fmt.Sprintf("bulk-%04d.example.com", i), AssetType: "domain"})
	}
	d.InScope = append(d.InScope, store.EntryView{Identifier: "unrelated.example.net", AssetType: "domain"})
	for _, query := range []string{"bulk-", "zzzznomatch"} {
		t.Run(query, func(t *testing.T) {
			v := d.scopeView(httptest.NewRequest("GET", "/programs/fake/acme?tab=scope&format=txt&all=1&type=domain&q="+query, nil))
			rec := httptest.NewRecorder()
			(&server{}).writeScopeText(rec, v)
			want := scopeRowsAll + 5
			if query == "zzzznomatch" {
				want = 0
			}
			if got := len(strings.Fields(rec.Body.String())); got != want {
				t.Fatalf("text export has %d identifiers, want %d (HTML's cap must not truncate an export)", got, want)
			}
		})
	}
}

// Opt-in because this starts installed Chrome directly via CDP, without a
// browser automation dependency. The server is loopback-only with fake data.
// HUNTDECK_BROWSER_TESTS=1 go test ./internal/web -run TestScopeLiveFilterBrowser -v
func TestScopeLiveFilterBrowser(t *testing.T) {
	if os.Getenv("HUNTDECK_BROWSER_TESTS") != "1" {
		t.Skip("set HUNTDECK_BROWSER_TESTS=1 to run Chrome/CDP scope regression")
	}
	e := newTestEnv(t)
	now := time.Now().Add(-time.Hour)
	entries := []platform.ScopeEntry{
		{PlatformID: "alpha", InScope: true, AssetType: scope.AssetDomain, Identifier: "alpha.example.com", Instruction: "reserved note: alpha+beta & café", CreatedAt: &now, BountyEligible: true},
		{PlatformID: "beta", InScope: true, AssetType: scope.AssetDomain, Identifier: "beta.example.com", Instruction: "Unique policy note", CreatedAt: &now},
		{PlatformID: "outside", InScope: false, AssetType: scope.AssetURL, Identifier: "https://outside.example.com/path", CreatedAt: &now},
	}
	for i := 0; i < scopeRowsAll+5; i++ {
		entries = append(entries, platform.ScopeEntry{PlatformID: fmt.Sprintf("bulk-%04d", i), InScope: true, AssetType: scope.AssetDomain,
			Identifier: fmt.Sprintf("bulk-%04d.example.com", i), CreatedAt: &now})
	}
	e.fake.SetScope("acme", entries...)
	if _, err := e.syncer.Poll(context.Background(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../scripts/scope-filter-audit.mjs")
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("HUNTDECK_SCOPE_AUDIT_OUT")
	if out == "" {
		out = t.TempDir()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", script, "--base", e.srv.URL, "--out", out)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	if err != nil {
		t.Fatalf("scope browser regression failed: %v", err)
	}
}
