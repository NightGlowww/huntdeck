package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

func TestQueueAPISelectionPaginationAndRewardContracts(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	added := time.Now().Add(-time.Hour)
	e.fake.SetScope("acme",
		platform.ScopeEntry{PlatformID: "paid", Identifier: "paid.example.com", AssetType: "domain", InScope: true, BountyEligible: true, CreatedAt: &added},
		platform.ScopeEntry{PlatformID: "unpaid", Identifier: "unpaid.example.com", AssetType: "domain", InScope: true, CreatedAt: &added})
	e.fake.SetScope("evil", platform.ScopeEntry{PlatformID: "other", Identifier: "other.example.net", AssetType: "domain", InScope: true, CreatedAt: &added})
	if _, err := e.syncer.Poll(ctx, e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	if err := huntscore.Refresh(ctx, e.store, e.store.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.store.RefreshHuntQueue(ctx, e.store.Now()); err != nil {
		t.Fatal(err)
	}
	get := func(query string) apiQueueJSON {
		t.Helper()
		res, body := e.do(e.client(), http.MethodGet, "/api/v1/queue?"+query, nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %.100s", query, res.StatusCode, body)
		}
		var out apiQueueJSON
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	paid := get("program=fake/acme&paying=1&limit=100&explain=1")
	if paid.Total != 2 || len(paid.Rows) != 2 {
		t.Fatalf("program-level paying contract changed: total=%d rows=%d", paid.Total, len(paid.Rows))
	}
	bounty := get("program=fake/acme&bounty=1&limit=100")
	if bounty.Total != 1 || len(bounty.Rows) != 1 || bounty.Rows[0].Value != "paid.example.com" {
		t.Fatalf("target reward filter did not narrow the paid program: %+v", bounty.Rows)
	}
	first, second := get("one=1&limit=1"), get("one=1&limit=1&offset=1")
	if first.Total != 2 || len(first.Rows) != 1 || len(second.Rows) != 1 || !first.HasMore || second.HasMore || first.Rows[0].Handle == second.Rows[0].Handle {
		t.Fatal("per-program pagination lost, repeated or fabricated a program")
	}
	if paid.Evaluation.Status != "unvalidated" || !paid.CoverageAvailable || paid.Coverage == nil || paid.Coverage.Candidates < 3 {
		t.Fatal("evidence/coverage missing or snapshots misrepresented as validation")
	}
	if err := e.store.MarkHandedOff(ctx, []store.ScanCandidate{{Target: "paid.example.com", Platform: "fake", Handle: "acme", Kind: "domain"}}, "fixture-task"); err != nil {
		t.Fatal(err)
	}
	yes, no := get("program=fake/acme&scanned=yes"), get("program=fake/acme&scanned=no")
	if yes.Total != 1 || no.Total != 1 || yes.Rows[0].Value == no.Rows[0].Value {
		t.Fatal("API ignored the current scanned filter")
	}
	other, err := e.store.Program(ctx, "fake", "evil")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetIgnored(ctx, other.ID, true); err != nil {
		t.Fatal(err)
	}
	all := get("limit=100")
	if !all.GatedAvailable || all.GatedTotal == nil || *all.GatedTotal == 0 {
		t.Fatal("fixture must expose a current blocked target")
	}
	scoped := get("program=fake/acme&limit=100")
	if !scoped.GatedAvailable || scoped.GatedTotal == nil || *scoped.GatedTotal != 0 || len(scoped.Gated) != 0 {
		t.Fatal("blocked metadata escaped the selected program filter")
	}
	for _, query := range []string{"program=", "program=fake", "program=fake/acme/extra", "program=fake/acme&program=fake/evil", "scanned=maybe", "added=wrong"} {
		if res, _ := e.do(e.client(), http.MethodGet, "/api/v1/queue?"+query, nil, nil); res.StatusCode != http.StatusBadRequest {
			t.Errorf("invalid selection %q: %d", query, res.StatusCode)
		}
	}
}

func TestDecisionUIFormatsNumbersAndPreservesReadinessReturn(t *testing.T) {
	e := newTestEnv(t)
	for _, lang := range []string{"en", "zh-CN"} {
		headers := http.Header{"Accept-Language": {lang}}
		_, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme", nil, headers)
		if strings.Contains(body, "%!") {
			t.Errorf("%s program page shows a formatting failure", lang)
		}
		if lang == "zh-CN" {
			for _, unwanted := range []string{"or higher past-year", "Identity-verified hackers only", "Sign up with your", "Test credentials for"} {
				if strings.Contains(body, ">"+unwanted) {
					t.Errorf("rule copy is untranslated: %s", unwanted)
				}
			}
		}
	}
	_, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme?tab=policy&from=%2Fqueue%3Fone%3D1%26page%3D2", nil, nil)
	start := strings.Index(body, `class="program-readiness"`)
	if start < 0 {
		t.Fatal("readiness summary missing")
	}
	end := strings.Index(body[start:], `class="ph-actions"`) + start
	if end <= start {
		t.Fatal("target action boundary missing")
	}
	link := regexp.MustCompile(`href="([^"]*#before-test)"`).FindStringSubmatch(body[start:end])
	if len(link) != 2 {
		t.Fatal("full requirements link missing")
	}
	u, err := url.Parse(html.UnescapeString(link[1]))
	if err != nil || u.Query().Get("tab") != "overview" || u.Query().Get("from") != "/queue?one=1&page=2" || u.Fragment != "before-test" {
		t.Fatal("reviewing the full requirements loses the selected queue")
	}
}
