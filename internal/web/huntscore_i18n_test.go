package web

import (
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/i18n"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestChineseHuntScoreLocalization(t *testing.T) {
	m, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}

	d := &store.HuntDetail{
		Score:      72,
		Confidence: "high",
		Gate:       "paused",
		Parts: []store.HuntPart{
			{Key: huntscore.Fresh, Score: 80, Known: true},
			{Key: huntscore.Competition, Score: 65, Known: true},
			{Key: huntscore.Payout, Score: 70, Known: true},
			{Key: huntscore.Response, Score: 45, Known: false},
		},
	}

	wantZh := "狩猎评分 72：新鲜度 80 · 竞争度 65 · 赏金 70 · 响应 45（未知） · 高置信度 · 已暂停：不接收报告"
	if got := huntTitleLang(i18n.Chinese, m, d); got != wantZh {
		t.Errorf("huntTitleLang(zh) = %q, want %q", got, wantZh)
	}
	wantEn := "HuntScore 72: Fresh 80 · Competition 65 · Payout 70 · Response 45 (unknown) · high confidence · Paused: not accepting reports"
	if got := huntTitle(d); got != wantEn {
		t.Errorf("huntTitle(en) = %q, want %q", got, wantEn)
	}

	wantWeightsZh := "新鲜度 35% · 竞争度 30% · 赏金 25% · 响应 10%"
	if got := huntWeightsLang(i18n.Chinese, m, huntscore.Presets[0]); got != wantWeightsZh {
		t.Errorf("huntWeightsLang(zh) = %q, want %q", got, wantWeightsZh)
	}
	wantWeightsEn := "Fresh 35% · Competition 30% · Payout 25% · Response 10%"
	if got := huntWeights(huntscore.Presets[0]); got != wantWeightsEn {
		t.Errorf("huntWeights(en) = %q, want %q", got, wantWeightsEn)
	}

	bars := huntBarsLang(i18n.Chinese, m, d)
	wantBars := []string{"新鲜度 80", "竞争度 65", "赏金 70", "响应 45"}
	if len(bars) != len(wantBars) {
		t.Fatalf("huntBarsLang(zh) len = %d, want %d", len(bars), len(wantBars))
	}
	for i, want := range wantBars {
		if bars[i].Title != want {
			t.Errorf("bars[%d].Title = %q, want %q", i, bars[i].Title, want)
		}
	}

	for k, en := range huntLabels {
		if got := huntLabelLang(i18n.Chinese, m, k); got == "" || got == en {
			t.Errorf("huntLabelLang(zh, %q) = %q (untranslated)", k, got)
		}
	}
	for k, en := range huntHints {
		if got := huntHintLang(i18n.Chinese, m, k); got == "" || got == en {
			t.Errorf("huntHintLang(zh, %q) = %q (untranslated)", k, got)
		}
	}
	for g, en := range huntGates {
		if got := huntGateLang(i18n.Chinese, m, g); got == "" || got == en {
			t.Errorf("huntGateLang(zh, %q) = %q (untranslated)", g, got)
		}
	}
	for k, en := range huntMetricLabels {
		if got := huntMetricLabelLang(i18n.Chinese, m, k); got == "" || got == en {
			t.Errorf("huntMetricLabelLang(zh, %q) = %q (untranslated)", k, got)
		}
	}
}

func TestChinesePagesHuntScoreNoUntranslated(t *testing.T) {
	e := newTestEnv(t)
	h := http.Header{"Accept-Language": {"zh-CN"}}

	pages := []struct {
		path      string
		want      []string
		forbidden []string
	}{
		{"/", []string{"狩猎评分"}, []string{"HuntScore", "HuntQueue"}},
		{"/programs", []string{"狩猎评分"}, []string{"HuntScore"}},
		{"/programs/fake/acme", []string{"狩猎评分", "新鲜度", "竞争度", "赏金", "响应"}, []string{"HuntScore"}},
		{"/queue", []string{"狩猎评分", "狩猎队列"}, []string{"HuntScore", "HuntQueue"}},
		{"/settings?tab=you", []string{"狩猎评分权重", "新鲜度 35% · 竞争度 30% · 赏金 25% · 响应 10%"}, []string{"HuntScore"}},
		{"/methodology", []string{"狩猎评分", "狩猎队列", "新鲜度", "竞争度", `href="#huntscore"`, `href="#huntqueue"`}, []string{"HuntScore", "HuntQueue"}},
	}

	for _, tc := range pages {
		res, body := e.do(e.client(), http.MethodGet, tc.path, nil, h)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", tc.path, res.StatusCode)
		}
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("GET %s (zh) missing %q", tc.path, w)
			}
		}
		for _, bad := range tc.forbidden {
			if idx := strings.Index(body, bad); idx >= 0 {
				start := max(0, idx-60)
				end := min(len(body), idx+len(bad)+60)
				t.Errorf("GET %s (zh) still contains untranslated %q in %q", tc.path, bad, body[start:end])
			}
		}
	}
}

func TestChipsCSSSpacingAndCJK(t *testing.T) {
	cssBytes, err := fs.ReadFile(staticFS, "static/css/06-chips.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	for _, want := range []string{
		".chip { display: inline-flex; align-items: center; gap: 4px;",
		".chip .when { color: inherit; font: inherit; font-variant-numeric: tabular-nums; }",
		".chip.resumed, .chip.joined { background: var(--good-weak); color: var(--good); gap: 0.35em;",
		`html[lang="zh"] .chip { font-family: var(--sans); font-variant-numeric: tabular-nums; letter-spacing: 0.01em; text-transform: none; }`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("06-chips.css missing expected rule %q", want)
		}
	}

	progHTML, err := fs.ReadFile(templateFS, "templates/programs.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(progHTML), `title="Accepted `) {
		t.Error("programs.html still has untranslated Accepted tooltip")
	}
	if !strings.Contains(string(progHTML), `{{TF "Accepted %s (%s)"`) {
		t.Error("programs.html missing localized Accepted tooltip")
	}
}
