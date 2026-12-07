package web

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/i18n"
	"github.com/mdpsec/huntdeck/internal/platform"
)

// Every string a template asks the catalog for exists in it. Without this,
// a missing entry is invisible: T() falls back to the English source, so the
// page simply shows English and no test notices.
func TestTemplatesAreTranslated(t *testing.T) {
	b, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	pat := regexp.MustCompile(`\{\{-?\s*TF?\s+"([^"]*)"`)
	var missing []string
	seen := 0
	err = fs.WalkDir(templateFS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		body, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, m := range pat.FindAllStringSubmatch(string(body), -1) {
			seen++
			if !b.HasMsg("zh", m[1]) {
				missing = append(missing, path+": "+m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d template string(s) have no zh translation:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	// A regex that stopped matching would leave missing empty and pass: the
	// count is what says the guard is still looking at the templates.
	if seen < 400 {
		t.Fatalf("only %d T/TF calls found across the templates: the pattern stopped matching", seen)
	}
	t.Logf("checked %d template strings", seen)
}

// TestNoTemplateSyntaxInsideT guards against Go template syntax ({{...}})
// embedded inside {{T "..."}} or {{TF "..."}} message strings or catalog
// entries. T() looks up the literal string without executing template actions,
// so any {{...}} inside a translation key prints raw syntax to the user.
func TestNoTemplateSyntaxInsideT(t *testing.T) {
	tCallPat := regexp.MustCompile(`^\{\{-?\s*TF?\s+"((?:[^"\\]|\\.)*)"`)
	var bad []string
	seenActions := 0
	err := fs.WalkDir(templateFS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		body, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, seg := range splitKeepingActions(string(body)) {
			if !seg.isAction {
				continue
			}
			if m := tCallPat.FindStringSubmatch(seg.text); m != nil {
				seenActions++
				if strings.Contains(m[1], "{{") || strings.Contains(m[1], "}}") {
					bad = append(bad, path+": "+m[1])
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seenActions < 400 {
		t.Fatalf("only %d T/TF calls scanned: pattern stopped matching", seenActions)
	}

	catalogs, err := filepath.Glob(filepath.Join("..", "i18n", "catalog", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(catalogs) == 0 {
		t.Fatal("no i18n catalog files found")
	}
	for _, catPath := range catalogs {
		raw, err := os.ReadFile(catPath)
		if err != nil {
			t.Fatal(err)
		}
		var cat struct {
			Messages map[string]string `json:"messages"`
		}
		if err := json.Unmarshal(raw, &cat); err != nil {
			t.Fatalf("%s: %v", catPath, err)
		}
		for k, v := range cat.Messages {
			if strings.Contains(k, "{{") || strings.Contains(k, "}}") || strings.Contains(v, "{{") || strings.Contains(v, "}}") {
				bad = append(bad, catPath+": "+k)
			}
		}
	}

	if len(bad) > 0 {
		sort.Strings(bad)
		t.Errorf("%d template or catalog entry(ies) contain {{ or }}:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// TestReportsAndAnalyticsRenderCleanChinese verifies that key Chinese pages
// render without raw Go template braces ({{ or }}), without outdated
// machine/court translations ("三审", "维持原判"), and with expected Chinese copy.
func TestReportsAndAnalyticsRenderCleanChinese(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.Mail = newFakeMail() })
	reportRows := e.addReports(t)
	h := http.Header{"Accept-Language": {"zh-CN"}}
	for _, p := range []string{"/", "/queue", "/disclosed", "/email", "/email/stats", "/email/m1", "/system", "/integrations", "/logs", "/reports", "/reports/analytics", "/standing"} {
		res, body := e.do(e.client(), "GET", p, nil, h)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d", p, res.StatusCode)
			continue
		}
		if strings.Contains(body, "{{") || strings.Contains(body, "}}") {
			t.Errorf("%s rendered raw template braces ({{ or }})", p)
		}
		for _, bad := range []string{"三审", "维持原判"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s rendered deprecated translation %q", p, bad)
			}
		}
	}
	_, disc := e.do(e.client(), "GET", "/disclosed", nil, h)
	if !strings.Contains(disc, "披露于") {
		t.Error("/disclosed missing Chinese disclosure tooltip")
	}
	_, email := e.do(e.client(), "GET", "/email", nil, h)
	if !strings.Contains(email, "条消息") && !strings.Contains(email, "收件人") {
		t.Error("/email missing Chinese mail UI copy")
	}
	_, rep := e.do(e.client(), "GET", "/reports", nil, h)
	for _, want := range []string{"待你回复", "久无回应"} {
		if !strings.Contains(rep, want) {
			t.Errorf("/reports missing %q", want)
		}
	}
	_, ana := e.do(e.client(), "GET", "/reports/analytics", nil, h)
	for _, want := range []string{"分诊", "报告分析", "与提交一致"} {
		if !strings.Contains(ana, want) {
			t.Errorf("/reports/analytics missing %q", want)
		}
	}
	_, st := e.do(e.client(), "GET", "/standing", nil, h)
	for _, want := range []string{"个人中心", "已同步平台", "声望与积分", "账户"} {
		if !strings.Contains(st, want) {
			t.Errorf("/standing missing %q", want)
		}
	}

	// Verify populated standing page in Chinese has every programmatic key translated.
	b, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"%s days · min %s", "%s days", "Weekly quota", "Next quota slot",
		"Estimated next slot", "Estimated from your local submissions in the last 7 days",
		"Full allowance", "Next reassessment", "Trial reports left",
		"Resets on triage/resolve", "Regenerates over 30 days",
		"Program limit reached", "Platform budget exhausted",
		"Other connected platforms", "Session active", "Not synced yet",
		"You", "Triage", "Program", "Staff", "Bot",
		"reply", "replies", "event", "events",
		"Program: %s · You: %s",
		"Report timeline and replies synced from the platform.",
		"This platform isn't set up to sync reports.",
		"Couldn't sync from the platform right now. Check Settings › Accounts.",
	} {
		if !b.HasMsg("zh", key) {
			t.Errorf("zh catalog missing key %q", key)
		}
	}

	// Verify report detail page in Chinese renders cleanly and JS catalog keys exist.
	jsZh := i18n.JS("zh")
	for _, key := range []string{"Oldest first", "Newest first", "Show full reply", "Collapse reply", "Copied", "Couldn't copy"} {
		if jsZh[key] == "" {
			t.Errorf("js zh catalog missing key %q", key)
		}
	}
	if len(reportRows) > 0 {
		_, repDetail := e.do(e.client(), "GET", "/reports/"+strconv.FormatInt(reportRows[0].ID, 10), nil, h)
		for _, want := range []string{"动态与回复", "关键节点", "详情"} {
			if !strings.Contains(repDetail, want) {
				t.Errorf("/reports/{id} (zh) missing %q", want)
			}
		}
		if strings.Contains(repDetail, "{{") || strings.Contains(repDetail, "}}") {
			t.Error("/reports/{id} (zh) leaked raw template braces")
		}
	}

	ctx := context.Background()
	intPtr := func(v int) *int { return &v }
	floatPtr := func(v float64) *float64 { return &v }
	boolPtr := func(v bool) *bool { return &v }
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	for plat, rs := range map[string]platform.ResearcherStats{
		"hackerone": {
			Username:           "alice_zh",
			Last90Days:         platform.ResearcherWindowStats{Reputation: intPtr(50)},
			RemainingReports:   intPtr(2),
			TrialResetOnTriage: boolPtr(true),
		},
		"bugcrowd": {
			Username:            "bc_zh",
			WeeklyCap:           intPtr(6),
			WeeklyRemaining:     intPtr(4),
			WeeklyNextSlotAt:    future,
			CapLiftAt:           future,
			AcceptanceRate:      floatPtr(80),
			AcceptanceThreshold: floatPtr(50),
			EvaluatedCount:      intPtr(15),
			MinEvaluated:        intPtr(5),
			EvaluationWindow:    intPtr(90),
		},
		"issuehunt": {
			Username:         "123e4567-e89b-12d3-a456-426614174000",
			DisplayName:      "IH_ZH",
			FollowedPrograms: intPtr(4),
		},
	} {
		if err := e.store.SaveResearcherStats(ctx, plat, rs); err != nil {
			t.Fatal(err)
		}
	}
	_, stPop := e.do(e.client(), "GET", "/standing", nil, h)
	for _, want := range []string{"个人中心", "已同步平台", "声望与积分", "剩余试投机会", "分诊或解决后重置", "下个配额恢复", "下次重评时间", "90 天 · 最低 5 份"} {
		if !strings.Contains(stPop, want) {
			t.Errorf("/standing populated (zh) missing %q", want)
		}
	}
	for _, bad := range []string{"{{", "}}", "Next quota slot", "Trial reports left", "Other connected platforms", "90d · min", "个人指标", "已同步指标", "其他已连接平台"} {
		if strings.Contains(stPop, bad) {
			t.Errorf("/standing populated (zh) leaked raw/untranslated %q", bad)
		}
	}
}
