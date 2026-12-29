package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestHackerOneResearcherStatsCard(t *testing.T) {
	ctx := context.Background()
	withH1 := func(d *Deps) { d.Platforms = append(d.Platforms, PlatformInfo{Name: "hackerone"}) }
	seedH1Prog := func(t *testing.T, e *testEnv) {
		t.Helper()
		if err := e.store.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle: "acme",
				Name:   "Acme",
				URL:    "https://hackerone.com/acme",
				State:  platform.StateOpen,
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("empty state moved to standing and platform stats page", func(t *testing.T) {
		e := newTestEnv(t, withH1)
		seedH1Prog(t, e)
		c := e.client()
		for _, path := range []string{"/reports", "/reports/analytics"} {
			res, body := e.do(c, "GET", path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s status %d", path, res.StatusCode)
			}
			if strings.Contains(body, `h1s-card`) {
				t.Errorf("%s should no longer render compact h1s-card", path)
			}
			if strings.Contains(body, `href="/reports/standing"`) {
				t.Errorf("%s should no longer contain href=\"/reports/standing\"", path)
			}
		}

		// Legacy /reports/standing redirects (302) to /standing.
		noRedir := e.client()
		noRedir.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if res, _ := e.do(noRedir, "GET", "/reports/standing", nil, nil); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/standing" {
			t.Errorf("GET /reports/standing = %d Location=%q, want 302 -> /standing", res.StatusCode, res.Header.Get("Location"))
		}

		res, body := e.do(c, "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/standing status %d", res.StatusCode)
		}
		if !strings.Contains(body, `href="/standing" aria-current="page"`) {
			t.Errorf("/standing missing sidebar aria-current=\"page\" on /standing link")
		}
		if strings.Contains(body, `href="/reports" aria-current="page"`) {
			t.Errorf("/standing should not highlight /reports in sidebar")
		}
		if !strings.Contains(body, `class="st-table"`) || !strings.Contains(body, `<tr class="is-empty">`) || !strings.Contains(body, "HackerOne") {
			t.Errorf("/standing missing unsynced HackerOne row in unified st-table")
		}
		res, body = e.do(c, "GET", "/stats/hackerone", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/stats/hackerone status %d", res.StatusCode)
		}
		if !strings.Contains(body, `class="panel h1s-card"`) || !strings.Contains(body, "No HackerOne stats synced yet.") {
			t.Errorf("/stats/hackerone missing empty H1 stats card")
		}
	})

	t.Run("populated 90d, 1y and all-time metrics and rank cutoff on standing and stats", func(t *testing.T) {
		e := newTestEnv(t, withH1)
		seedH1Prog(t, e)
		rep90 := 7
		sig1y := -2.67
		repAll, pctAll, rankAll := 1250, 78, 42
		sigAll, impAll := 3.40, 19.25
		rankOver := 250
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:   "alice_example",
			Last90Days: platform.ResearcherWindowStats{Reputation: &rep90},
			PastYear:   platform.ResearcherWindowStats{Signal: &sig1y, Rank: &rankOver},
			AllTime: platform.ResearcherWindowStats{
				Signal:           &sigAll,
				SignalPercentile: &pctAll,
				Impact:           &impAll,
				Reputation:       &repAll,
				Rank:             &rankAll,
			},
		}); err != nil {
			t.Fatal(err)
		}
		c := e.client()
		for _, tc := range []struct {
			path string
			ids  []string
		}{
			{"/standing", []string{`id="st-h1-90d"`, `id="st-h1-1y"`, `id="st-h1-all"`}},
			{"/stats/hackerone", []string{`id="h1s-90d"`, `id="h1s-1y"`, `id="h1s-all"`}},
		} {
			res, body := e.do(c, "GET", tc.path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s status %d", tc.path, res.StatusCode)
			}
			for _, idAttr := range tc.ids {
				if !strings.Contains(body, idAttr) {
					t.Errorf("%s missing %s", tc.path, idAttr)
				}
			}
			for _, want := range []string{
				`90 Days`, `Past Year`, `All time`,
				`h1s-val neg">-2.67</span>`,
				`>3.40</span>`, `>78%</span>`, `>19.25</span>`, `>1,250</span>`, `>#42</span>`,
				`href="https://hackerone.com/alice_example"`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("%s missing %q", tc.path, want)
				}
			}
			if strings.Contains(body, "#250") {
				t.Errorf("%s should not render rank > 100 (#250)", tc.path)
			}
		}

		// Chinese locale renders translated headings and labels cleanly on /standing.
		res, body := e.do(c, "GET", "/standing", nil, http.Header{"Accept-Language": {"zh-CN"}})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/standing (zh) status %d", res.StatusCode)
		}
		for _, want := range []string{"平台声望", "已同步平台", "声望与积分", "90天", "1年", "全部", "声望值"} {
			if !strings.Contains(body, want) {
				t.Errorf("/standing (zh) missing %q", want)
			}
		}
		if strings.Contains(body, "个人指标") {
			t.Error("/standing (zh) still contains deprecated term 个人指标")
		}
	})

	t.Run("read-only copy hides personal H1 researcher stats", func(t *testing.T) {
		e := newTestEnv(t, withH1, func(d *Deps) { d.ReadOnly = true })
		rep := 1250
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:   "alice_example",
			Last90Days: platform.ResearcherWindowStats{Reputation: &rep},
		}); err != nil {
			t.Fatal(err)
		}
		c := e.client()
		for _, path := range []string{"/reports", "/reports/analytics", "/standing", "/reports/standing"} {
			res, body := e.do(c, "GET", path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s status %d", path, res.StatusCode)
			}
			if strings.Contains(body, "alice_example") || strings.Contains(body, "h1s-card") || strings.Contains(body, "st-table") || strings.Contains(body, "st-table-panel") {
				t.Errorf("readOnly %s leaked personal researcher stats", path)
			}
		}
	})
	t.Run("hackerone header-inline tabs and submission quota strip", func(t *testing.T) {
		e := newTestEnv(t, withH1)
		rem := 3
		resetOnTriage := true
		rep := 100
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:           "alice_example",
			Last90Days:         platform.ResearcherWindowStats{Reputation: &rep},
			RemainingReports:   &rem,
			TrialResetOnTriage: &resetOnTriage,
		}); err != nil {
			t.Fatal(err)
		}
		c := e.client()
		res, body := e.do(c, "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		for _, want := range []string{
			`class="st-table"`, `st-h1-tabs`, `class="st-quota-cell"`,
			`Trial reports left`, `tone-ok">3</span>`, `Resets on triage/resolve`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("/standing missing %q", want)
			}
		}
		if strings.Contains(body, "st-h1-bar") {
			t.Error("HackerOne row should keep tabs in panel header without sub-header st-h1-bar")
		}

		// Exhausted quota with platform_budget and 30-day regeneration.
		zero := 0
		resetOnTriage = false
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:           "alice_example",
			Last90Days:         platform.ResearcherWindowStats{Reputation: &rep},
			RemainingReports:   &zero,
			ExhaustionReason:   "platform_budget",
			TrialResetOnTriage: &resetOnTriage,
		}); err != nil {
			t.Fatal(err)
		}
		res, body = e.do(c, "GET", "/standing", nil, http.Header{"Accept-Language": {"zh-CN"}})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("zh status %d", res.StatusCode)
		}
		for _, want := range []string{
			`剩余试投机会`, `tone-bad">0</span>`, `平台试投配额用尽`, `每 30 天滚动恢复`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("/standing (zh) missing %q", want)
			}
		}
	})
}

func TestReportsStandingAndRefresh(t *testing.T) {
	ctx := context.Background()

	t.Run("empty standing page renders onboarding notice", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) { d.Platforms = nil })
		res, body := e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if !strings.Contains(body, "No platform accounts or reports found yet.") {
			t.Error("expected empty state notice on /standing")
		}
	})

	t.Run("renders 3-tier standing cards, meters, recovery, UUID masking, and local report footer counts", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) {
			for _, p := range []string{"hackerone", "bugcrowd", "intigriti", "yeswehack", "vulbox", "issuehunt", "gobugfree", "inspectiv", "cyberbay"} {
				d.Platforms = append(d.Platforms, PlatformInfo{Name: p})
			}
		})
		e.addReports(t)

		intPtr := func(v int) *int { return &v }
		floatPtr := func(v float64) *float64 { return &v }
		boolPtr := func(v bool) *bool { return &v }

		now := time.Now().UTC()
		nextSlot := now.Add(36 * time.Hour).Format(time.RFC3339)
		capLift := now.Add(96 * time.Hour).Format(time.RFC3339)

		fixtures := map[string]platform.ResearcherStats{
			"hackerone": {
				Username:           "h1_hunter",
				Last90Days:         platform.ResearcherWindowStats{Reputation: intPtr(120)},
				RemainingReports:   intPtr(2),
				TrialResetOnTriage: boolPtr(true),
			},
			"bugcrowd": {
				Username:            "bc_hunter",
				Points:              intPtr(850),
				Rank:                intPtr(321),
				WeeklyCap:           intPtr(5),
				WeeklyRemaining:     intPtr(0),
				WeeklyNextSlotAt:    nextSlot,
				AtCap:               boolPtr(true),
				CapReason:           "Submission accuracy below minimum threshold",
				CapLiftAt:           capLift,
				AcceptanceRate:      floatPtr(18.5),
				AcceptanceThreshold: floatPtr(25),
				EvaluatedCount:      intPtr(12),
				MinEvaluated:        intPtr(10),
				EvaluationWindow:    intPtr(90),
			},
			"intigriti": {
				Username:         "it_hunter",
				ProfileURL:       "https://app.intigriti.com/profile/it_hunter",
				Country:          "BE",
				Rank:             intPtr(112),
				Verified:         boolPtr(true),
				SanctionCleared:  boolPtr(true),
				ProfileCompleted: boolPtr(true),
				AllTime:          platform.ResearcherWindowStats{Reputation: intPtr(340)},
			},
			"yeswehack": {
				Username:     "ywh_hunter",
				ProfileURL:   "https://yeswehack.com/hunters/ywh_hunter",
				Country:      "FR",
				Points:       intPtr(450),
				Rank:         intPtr(88),
				Impact:       floatPtr(12.5),
				ReportsCount: intPtr(19),
				Verified:     boolPtr(true),
			},
			"vulbox": {
				Username:       "vb_hunter",
				RankLabel:      "9999+",
				AcceptanceRate: floatPtr(20),
				ReportsCount:   intPtr(5),
				SeasonScore:    intPtr(120),
				SeasonTier:     "白银",
				LevelName:      "初级白帽",
				LevelCur:       intPtr(33),
				LevelMax:       intPtr(360),
				LevelExp:       intPtr(114),
			},
			"issuehunt": {
				Username:         "123e4567-e89b-12d3-a456-426614174000",
				DisplayName:      "IH Hunter",
				ProfileURL:       "https://issuehunt.io/123e4567-e89b-12d3-a456-426614174000",
				Country:          "JP",
				FollowedPrograms: intPtr(4),
			},
			"gobugfree": {
				Username:         "gbf_hunter",
				Country:          "CH",
				Points:           intPtr(75),
				SeasonTier:       "New",
				OpenLimit:        intPtr(10),
				RemainingReports: intPtr(10),
				AssignedPrograms: intPtr(3),
				Verified:         boolPtr(true),
			},
			"inspectiv": {
				Username:    "ins_hunter",
				DisplayName: "Ins Hunter",
				Verified:    boolPtr(true),
			},
			"cyberbay": {
				Username:    "cb_hunter",
				DisplayName: "CB Hunter",
				Verified:    boolPtr(true),
			},
		}
		for plat, rs := range fixtures {
			if err := e.store.SaveResearcherStats(ctx, plat, rs); err != nil {
				t.Fatal(err)
			}
		}

		res, body := e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		for _, want := range []string{
			`class="st-table"`, `st-table-panel`, `st-h1-tabs`, `st-kv-list`, `st-gauge-list`, `st-gauge`, `st-gauge-foot`, `st-alert-inline`,
			`@bc_hunter`, `0 / 5`, `At cap`, `18.5%`, `Threshold 25%`, `Evaluated`, `90 days · min 10`, `Next quota slot`, `Next reassessment`,
			`Submission allowance reached`, `Submission accuracy below minimum threshold`,
			`class="st-mini-meter"`, `@it_hunter`, `title="Sanction cleared · Profile complete"`,
			`@ywh_hunter`, `>450</span>`, `>#88</span>`,
			`@vb_hunter`, `9999&#43;`, `白银`, `初级白帽 · 33 / 360 EXP`, `title="Total EXP 114"`,
			`IH Hunter`, `@gbf_hunter`, `Pending budget`, `10 / 10`, `Used 0`, `<span class="st-kv-k">Tier</span>`, `>New</span>`, `<span class="st-kv-k">Assigned programs</span>`, `@ins_hunter`, `@cb_hunter`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("/standing missing %q", want)
			}
		}
		// VulBox renders Acceptance rate once inside its single .st-gauge (never duplicated).
		if vbStart := strings.Index(body, `@vb_hunter`); vbStart != -1 {
			vbEnd := strings.Index(body[vbStart:], `</tr>`)
			if vbEnd == -1 {
				vbEnd = len(body) - vbStart
			}
			vbRow := body[vbStart : vbStart+vbEnd]
			if c := strings.Count(vbRow, `Acceptance rate`); c != 1 {
				t.Errorf("VulBox row renders %q %d times, want 1", "Acceptance rate", c)
			}
		}
		for _, unwanted := range []string{
			`@123e4567-e89b-12d3-a456-426614174000`,
			`st-other-panel`,
			`st-grid`,
			`st-mini-bars`,
			`<span class="chip st-chip tone-info">Sanction cleared</span>`,
			`<span class="chip st-chip">Profile complete</span>`,
			`<span class="st-kv-k">Level</span>`,
		} {
			if strings.Contains(body, unwanted) {
				t.Errorf("/standing should not render %q", unwanted)
			}
		}

		// Verify Chinese localization of programmatic labels and formats.
		res, zhBody := e.do(e.client(), "GET", "/standing", nil, http.Header{"Accept-Language": {"zh-CN"}})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("zh status %d", res.StatusCode)
		}
		for _, want := range []string{
			`平台声望`, `已同步平台`, `声望与积分`,
			`90 天 · 最低 10 份`, `下个配额恢复`, `下次重评时间`, `合规审查通过 · 资料已完善`,
			`初级白帽 · 33 / 360 EXP`, `title="总经验 114"`,
			`待处理配额`, `10 / 10`, `已用 0`, `<span class="st-kv-k">等级</span>`,
		} {
			if !strings.Contains(zhBody, want) {
				t.Errorf("/standing (zh) missing %q", want)
			}
		}
		for _, unwanted := range []string{`个人指标`, `其他已连接平台`} {
			if strings.Contains(zhBody, unwanted) {
				t.Errorf("/standing (zh) should not contain %q", unwanted)
			}
		}

		// Partial Bugcrowd allowance (4/6) renders "Used 2" and meter value=4 (matching 4/6 remaining).
		if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{
			Username:        "bc_hunter",
			WeeklyCap:       intPtr(6),
			WeeklyRemaining: intPtr(4),
		}); err != nil {
			t.Fatal(err)
		}
		_, bcPartialBody := e.do(e.client(), "GET", "/standing", nil, http.Header{"Accept-Language": {"zh-CN"}})
		for _, want := range []string{`4 / 6`, `已用 2`, `value="4"`} {
			if !strings.Contains(bcPartialBody, want) {
				t.Errorf("/standing partial bugcrowd (zh) missing %q", want)
			}
		}
	})

	t.Run("bugcrowd 7-day rolling slot estimate, full allowance, and always-shown CapLiftAt", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) { d.Platforms = []PlatformInfo{{Name: "bugcrowd"}} })
		intPtr := func(v int) *int { return &v }
		boolPtr := func(v bool) *bool { return &v }
		now := time.Now().UTC()

		// Seed one old report (9d ago, outside 7d window) and one recent report (2d ago, inside 7d window).
		if _, err := e.store.SaveReports(ctx, "bugcrowd", []platform.Report{
			{Key: "bc-old", Title: "bc-old", State: platform.ReportTriaged, SubmittedAt: now.Add(-9 * 24 * time.Hour)},
			{Key: "bc-recent", Title: "bc-recent", State: platform.ReportTriaged, SubmittedAt: now.Add(-2 * 24 * time.Hour)},
		}); err != nil {
			t.Fatal(err)
		}

		capLift := now.Add(72 * time.Hour).Format(time.RFC3339)
		if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{
			Username:        "bc_est",
			WeeklyCap:       intPtr(6),
			WeeklyRemaining: intPtr(4),
			AtCap:           boolPtr(false),
			CapLiftAt:       capLift,
		}); err != nil {
			t.Fatal(err)
		}

		res, body := e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		for _, want := range []string{
			`Estimated next slot`,
			`Estimated from your local submissions in the last 7 days`,
			`Next reassessment`,
			`in 4d`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("bugcrowd estimate missing %q", want)
			}
		}
		if strings.Contains(body, "Submission allowance reached") {
			t.Error("AtCap=false should not show Submission allowance reached alert")
		}

		// When WeeklyRemaining == WeeklyCap, render Full allowance.
		if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{
			Username:        "bc_full",
			WeeklyCap:       intPtr(6),
			WeeklyRemaining: intPtr(6),
			AtCap:           boolPtr(false),
			CapLiftAt:       capLift,
		}); err != nil {
			t.Fatal(err)
		}
		res, body = e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if !strings.Contains(body, `Full allowance`) || !strings.Contains(body, `Next reassessment`) {
			t.Errorf("expected Full allowance and Next reassessment when WeeklyRemaining==WeeklyCap")
		}
	})

	t.Run("defensive guards hide zeroed Bugcrowd caps, orphaned H1 reset bar, and mark reload hint data-no-pjax", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) {
			d.Platforms = []PlatformInfo{{Name: "bugcrowd"}, {Name: "hackerone"}}
		})
		intPtr := func(v int) *int { return &v }
		floatPtr := func(v float64) *float64 { return &v }
		boolPtr := func(v bool) *bool { return &v }

		if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{
			WeeklyCap:           intPtr(0),
			WeeklyRemaining:     intPtr(0),
			AcceptanceRate:      floatPtr(0),
			AcceptanceThreshold: floatPtr(0),
			EvaluatedCount:      intPtr(0),
			MinEvaluated:        intPtr(0),
			EvaluationWindow:    intPtr(0),
			AtCap:               boolPtr(false),
		}); err != nil {
			t.Fatal(err)
		}
		rep := 9
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:           "h1_no_quota",
			Last90Days:         platform.ResearcherWindowStats{Reputation: &rep},
			TrialResetOnTriage: boolPtr(true),
		}); err != nil {
			t.Fatal(err)
		}

		res, body := e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		for _, unwanted := range []string{
			`0 / 0`,
			`0 days · min 0`,
			`Full allowance`,
			`class="st-quota-cell"`,
			`Resets on triage/resolve`,
		} {
			if strings.Contains(body, unwanted) {
				t.Errorf("/standing should not render %q", unwanted)
			}
		}
		if !strings.Contains(body, `data-reload-hint hidden href="/standing" data-no-pjax`) {
			t.Error("expected data-reload-hint anchor to carry data-no-pjax")
		}
	})

	t.Run("Bugcrowd points/rank/KYC, past CapLiftAt suppression, H1 Verified chip, and IssueHunt in grid", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) {
			for _, p := range []string{"hackerone", "bugcrowd", "issuehunt", "gobugfree"} {
				d.Platforms = append(d.Platforms, PlatformInfo{Name: p})
			}
		})
		intPtr := func(v int) *int { return &v }
		boolPtr := func(v bool) *bool { return &v }
		now := time.Now().UTC()

		// Past reassessment timestamp should be suppressed cleanly.
		pastLift := now.Add(-48 * time.Hour).Format(time.RFC3339)
		if err := e.store.SaveResearcherStats(ctx, "bugcrowd", platform.ResearcherStats{
			Username:        "bc_verified",
			Points:          intPtr(240),
			Rank:            intPtr(1234),
			WeeklyCap:       intPtr(6),
			WeeklyRemaining: intPtr(4),
			Verified:        boolPtr(true),
			CapLiftAt:       pastLift,
		}); err != nil {
			t.Fatal(err)
		}
		rep := 12
		if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
			Username:        "h1_verified",
			Last90Days:      platform.ResearcherWindowStats{Reputation: &rep},
			Verified:        boolPtr(true),
			SanctionCleared: boolPtr(true),
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.store.SaveResearcherStats(ctx, "issuehunt", platform.ResearcherStats{
			DisplayName:  "IH Points",
			Points:       intPtr(42),
			ReportsCount: intPtr(3),
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.store.SaveResearcherStats(ctx, "gobugfree", platform.ResearcherStats{
			Username: "gbf_session",
		}); err != nil {
			t.Fatal(err)
		}

		res, body := e.do(e.client(), "GET", "/standing", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		// Check exact HTML tokens in unified table.
		for _, want := range []string{
			`class="st-table"`,
			`>240</span>`,
			`#1,234`,
			`>Verified</span>`,
			`title="Sanction cleared">Verified</span>`,
			`>42</span>`,
			`IH Points`,
			`@gbf_session`,
			`Session active`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("/standing missing %q", want)
			}
		}
		if strings.Contains(body, "Next reassessment") {
			t.Error("expected past CapLiftAt to be suppressed")
		}
		if strings.Contains(body, "st-other-panel") {
			t.Error("unified /standing table should not render legacy st-other-panel")
		}
	})

	t.Run("refresh POST handler maps outcomes to flash redirects", func(t *testing.T) {
		cases := []struct {
			name    string
			fn      func(context.Context) (int, int)
			wantLoc string
		}{
			{"unavailable", nil, "/standing?err=standing-unavailable"},
			{"refreshed", func(context.Context) (int, int) { return 3, 0 }, "/standing?msg=standing-refreshed"},
			{"partial", func(context.Context) (int, int) { return 2, 1 }, "/standing?msg=standing-partial"},
			{"failed", func(context.Context) (int, int) { return 0, 2 }, "/standing?err=standing-failed"},
			{"none", func(context.Context) (int, int) { return 0, 0 }, "/standing?msg=standing-none"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t, func(d *Deps) { d.RefreshStanding = tc.fn })
				c := e.client()
				c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				res, _ := e.do(c, "POST", "/standing/refresh", url.Values{}, nil)
				if res.StatusCode != http.StatusSeeOther {
					t.Fatalf("status = %d, want 303", res.StatusCode)
				}
				if got := res.Header.Get("Location"); got != tc.wantLoc {
					t.Fatalf("Location = %q, want %q", got, tc.wantLoc)
				}
			})
		}
	})
}

func TestProgramSignalRequirementCaution(t *testing.T) {
	ctx := context.Background()

	seedH1Program := func(t *testing.T, e *testEnv, handle, state string, minSig *float64) {
		t.Helper()
		err := e.store.Write(ctx, func(tx *store.Tx) error {
			pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle: handle,
				Name:   strings.ToUpper(handle),
				URL:    "https://hackerone.com/" + handle,
				State:  state,
			})
			if err != nil {
				return err
			}
			return tx.SetRequirements(ctx, pid, platform.Requirements{MinSignal: minSig})
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	ptr := func(v float64) *float64 { return &v }

	tests := []struct {
		name           string
		reqMinSignal   float64
		userPastYear   *float64
		readOnly       bool
		lang           string
		state          string
		wantCaution    bool
		wantMet        bool
		wantSubstrings []string
	}{
		{
			name:           "below positive threshold shows one notice",
			reqMinSignal:   2.0,
			userPastYear:   ptr(-2.67),
			wantCaution:    true,
			wantSubstrings: []string{`Signal below minimum`, `>2.0</b>`, `>-2.67</b>`, `Submitting now uses one trial report.`},
		},
		{
			name:           "below zero threshold shows the actual minimum",
			reqMinSignal:   0.0,
			userPastYear:   ptr(-1.50),
			wantCaution:    true,
			wantSubstrings: []string{`Signal below minimum`, `>0.0</b>`, `>-1.50</b>`},
		},
		{
			name:           "nil past-year signal makes the warning conditional",
			reqMinSignal:   2.0,
			userPastYear:   nil,
			wantCaution:    true,
			wantSubstrings: []string{`Past-year Signal not yet calculated`, `>2.0</b>`, `Below the minimum, a submission uses one trial report.`},
		},
		{
			name:           "meeting threshold shows met banner in Before you test and hides Caution",
			reqMinSignal:   2.0,
			userPastYear:   ptr(3.40),
			wantMet:        true,
			wantSubstrings: []string{`class="before-signal-ok"`, `Signal requirement met`, `3.40`},
		},
		{
			name:           "Chinese locale translates Signal caution completely",
			reqMinSignal:   2.0,
			userPastYear:   ptr(-2.67),
			lang:           "zh",
			wantCaution:    true,
			wantSubstrings: []string{"Signal 未达标", "最低要求", "近一年", "-2.67", "提交报告会占用 1 次试提交额度。"},
		},
		{
			name:           "closed programs cannot take submissions",
			state:          platform.StateClosed,
			reqMinSignal:   0.0,
			userPastYear:   ptr(-2.67),
			wantSubstrings: []string{"Closed"},
		},
		{
			name:         "readOnly copy never exposes personal Signal comparison",
			reqMinSignal: 2.0,
			userPastYear: ptr(-2.67),
			readOnly:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var opts []func(*Deps)
			if tc.readOnly {
				opts = append(opts, func(d *Deps) { d.ReadOnly = true })
			}
			e := newTestEnv(t, opts...)
			state := tc.state
			if state == "" {
				state = platform.StateOpen
			}
			seedH1Program(t, e, "khealth-example", state, ptr(tc.reqMinSignal))
			if err := e.store.SaveResearcherStats(ctx, "hackerone", platform.ResearcherStats{
				Username: "alice_example",
				PastYear: platform.ResearcherWindowStats{Signal: tc.userPastYear},
			}); err != nil {
				t.Fatal(err)
			}
			c := e.client()
			var hdr http.Header
			if tc.lang != "" {
				hdr = http.Header{"Accept-Language": {tc.lang}}
			}
			res, body := e.do(c, "GET", "/programs/hackerone/khealth-example", nil, hdr)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status %d", res.StatusCode)
			}
			hasCaution := strings.Contains(body, "signal-caution")
			if tc.wantCaution {
				title := strings.Index(body, "<h1>")
				warning := strings.Index(body, `class="signal-caution"`)
				if title < 0 || warning < title || warning >= strings.Index(body, `class="ph-actions"`) {
					t.Error("show the project identity, then Signal, then the tools")
				}
				if strings.Count(body, `class="signal-caution"`) != 1 || strings.Contains(body, "signal-warn") {
					t.Error("the Signal warning must appear only once")
				}
				if tc.userPastYear == nil && (strings.Contains(body, "Signal below minimum") || strings.Contains(body, "Submitting now uses")) {
					t.Error("an unknown Signal must not imply a failed comparison")
				}
			}
			if hasCaution != tc.wantCaution {
				t.Errorf("hasCaution = %v, want %v", hasCaution, tc.wantCaution)
			}
			hasMet := strings.Contains(body, "before-signal-ok")
			if hasMet != tc.wantMet {
				t.Errorf("hasMet = %v, want %v", hasMet, tc.wantMet)
			}
			if tc.readOnly && (strings.Contains(body, "-2.67") || strings.Contains(body, "signal-warn")) {
				t.Error("readOnly leaked personal Signal check")
			}
			for _, sub := range tc.wantSubstrings {
				if !strings.Contains(body, sub) {
					t.Errorf("body missing %q", sub)
				}
			}
		})
	}
}
