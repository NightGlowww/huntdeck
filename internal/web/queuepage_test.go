package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/i18n"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestQueueComparisonProgress(t *testing.T) {
	messages, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	zone := func() *time.Location { return time.FixedZone("CST", 8*60*60) }
	pages, err := loadTemplates(zone, "test", false, readOnlyLinks{}, "", []string{"zh"}, messages)
	if err != nil {
		t.Fatal(err)
	}
	next := time.Date(2027, 3, 18, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		status, detail string
		data           queueData
	}{
		{"历史读取失败", "暂时无法读取排名历史", queueData{EvidenceUnavailable: true}},
		{"暂无排序记录", "已完成 0 个", queueData{}},
		{"暂无可比记录", "旧格式 12 天 · 缺少一方 1 天 · 不兼容 19 天", queueData{Evidence: store.RankingEvaluation{
			ScoreDays: 32, QueueDays: 29, PairedDays: 29, LegacyDays: 12, UnpairedDays: 1, IncompatibleDays: 19,
		}}},
		{"90 天观察期进行中", "观察中 1 个", queueData{Evidence: store.RankingEvaluation{
			ScoreDays: 1, QueueDays: 1, PairedDays: 1, ImmatureDays: 1, NextMatureAt: next,
		}}},
		{"已有完整观察期", "已完成 2 个 · 观察中 1 个", queueData{Evidence: store.RankingEvaluation{
			ScoreDays: 3, QueueDays: 3, PairedDays: 3, ImmatureDays: 1, MatureCuts: 2, NextMatureAt: next,
		}}},
	} {
		t.Run(tc.status, func(t *testing.T) {
			var b strings.Builder
			if err := pages["zh"]["queue"].ExecuteTemplate(&b, "content", pageData{Data: tc.data}); err != nil {
				t.Fatal(err)
			}
			_, panel, _ := strings.Cut(b.String(), `<details class="ranking-evidence">`)
			summary, body, _ := strings.Cut(panel, "</summary>")
			if !strings.Contains(summary, tc.status) || !strings.Contains(body, tc.detail) {
				t.Errorf("expected %q in summary and %q in details, got %s", tc.status, tc.detail, summary)
			}
			if tc.data.EvidenceUnavailable {
				if strings.Contains(body, "已完成 0 个") {
					t.Error("a read failure was shown as zero completed windows")
				}
				return
			}
			if !strings.Contains(body, "尚未证实这种排序能提高收益") {
				t.Error("snapshot availability must not imply higher returns")
			}
			if tc.data.Evidence.NextMatureAt.IsZero() {
				if strings.Contains(body, "下个观察期结束时间") {
					t.Error("no compatible window is pending")
				}
			} else if !strings.Contains(body, "2027-03-18 08:00 CST") {
				t.Error("the next window end is missing or in the wrong timezone")
			}
		})
	}
}

// The queue page renders a built queue: the score's expanding breakdown runs
// only when a row carries factors, which no template-only test reaches.
func TestQueuePageRendersBuiltRows(t *testing.T) {
	e := newTestEnv(t, func(*Deps) {})
	if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(e.client(), http.MethodGet, "/queue?one=0", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("queue page: %d %.200s", res.StatusCode, body)
	}
	if strings.Contains(body, "why-score") {
		if !strings.Contains(body, "Biggest loss") {
			t.Error("a row with factors has no loss line")
		}
	}
}

func TestQueueDefaultsToProgramDiverseShortlist(t *testing.T) {
	e := newTestEnv(t)
	if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(e.client(), http.MethodGet, "/queue", nil, http.Header{"Accept-Language": {"zh-CN"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "精选模式") || !strings.Contains(body, "one=0") {
		t.Fatalf("default queue is not a diverse shortlist: status=%d banner=%v all-link=%v", res.StatusCode, strings.Contains(body, "精选模式"), strings.Contains(body, "one=0"))
	}
	if strings.Contains(body, "class=\"chip clear\"") {
		t.Error("the implicit diversity mode should not look like a user filter")
	}
	_, full := e.do(e.client(), http.MethodGet, "/queue?one=0", nil, http.Header{"Accept-Language": {"zh-CN"}})
	if strings.Contains(full, "精选模式") {
		t.Error("explicit full-target mode still shows the shortlist banner")
	}
	_, english := e.do(e.client(), http.MethodGet, "/queue", nil, nil)
	if !strings.Contains(english, "Curated mode") || strings.Contains(english, "精选模式") {
		t.Error("the English queue leaked Chinese-only mode copy")
	}
	_, second := e.do(e.client(), http.MethodGet, "/queue?page=2", nil, http.Header{"Accept-Language": {"zh-CN"}})
	if !strings.Contains(second, "精选模式") || !strings.Contains(second, "one=1") {
		t.Error("pagination dropped the implicit diverse mode")
	}
}

func TestQueuePageLocalizesGatedRows(t *testing.T) {
	e := newTestEnv(t, func(*Deps) {})
	ctx := context.Background()
	if err := e.store.RefreshHuntQueue(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	prog, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetIgnored(ctx, prog.ID, true); err != nil {
		t.Fatal(err)
	}
	headers := http.Header{"Accept-Language": {"zh-CN"}}
	res, body := e.do(e.client(), http.MethodGet, "/queue", nil, headers)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("queue page (zh): %d %.200s", res.StatusCode, body)
	}
	if !strings.Contains(body, "已忽略") {
		t.Error("zh queue page lacks translated gate reason")
	}
	for _, raw := range []string{">ignored<", ">paused_or_closed<", ">invite_pending<", "gate ignored"} {
		if strings.Contains(body, raw) {
			t.Errorf("zh queue page leaked untranslated gate string %q", raw)
		}
	}
}

func TestQueueTagsMappingAndOmissions(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	trFor := func(lang string) func(string, ...string) string {
		return func(msg string, args ...string) string {
			out := bundle.T(lang, msg)
			for _, a := range args {
				out = strings.Replace(out, "%s", a, 1)
			}
			return out
		}
	}

	reasons := []huntqueue.Reason{
		{Key: "already scanned: the scanner finished it"},
		{Key: "the scanner is on it now"},
		{Key: "the scanner failed on it: hand it over again"},
		{Key: "the scanner no longer has it: hand it over again"},
		{Key: "already handed to the scanner"},
		{Key: "pays up to $%s", Args: []string{"5,000"}},
		{Key: "program-wide ceiling $%s: target reward unconfirmed", Args: []string{"1,000"}},
		{Key: "this target is not bounty-eligible"},
		{Key: "no monetary reward is documented for this target"},
		{Key: "reward currency is unsupported: no USD estimate"},
		{Key: "target reward is unknown"},
		{Key: "target added %s days ago", Args: []string{"0"}},
		{Key: "target added %s days ago", Args: []string{"5"}},
		{Key: "target date is in the future: freshness is unknown"},
		{Key: "accepted in a median of %s days", Args: []string{"3"}},
		{Key: "acceptance speed not published: platform median used"},
		{Key: "%s disclosures over %s assets: expect duplicates", Args: []string{"12", "40"}},
		{Key: "disclosure coverage is incomplete: absence is not low competition"},
		{Key: "automation banned: hand testing only"},
		{Key: "credentials have to be requested"},
		{Key: "identity verification required"},
		{Key: "application required before testing"},
		{Key: "EEA residency required"},
		{Key: "background check required"},
		{Key: "minimum signal %s required", Args: []string{"2.5"}},
		{Key: "check the program's access requirements before testing"},
		{Key: "access requirements are unknown: check the program first"},
		{Key: "no additional access requirements are recorded"},
		{Key: "nothing to arrange: start now"},
		{Key: "custom reason %s", Args: []string{"xyz"}},
	}

	enTags := queueTags(reasons, trFor("en"))
	wantEN := []queueTag{
		{Class: "tag-scan", Text: "Scanned"},
		{Class: "tag-scan", Text: "Scanning"},
		{Class: "tag-warn", Text: "Scan failed"},
		{Class: "tag-warn", Text: "Scan missing"},
		{Class: "tag-scan", Text: "Handed off"},
		{Class: "tag-money", Text: "Up to $5,000"},
		{Class: "tag-money-est", Text: "Program max $1,000", Title: "Program-wide ceiling; target-specific tier unconfirmed"},
		{Class: "tag-note", Text: "No bounty"},
		{Class: "tag-note", Text: "No cash reward"},
		{Class: "tag-note", Text: "Non-USD"},
		{Class: "tag-note", Text: "Reward unknown"},
		{Class: "tag-fresh", Text: "Added today"},
		{Class: "tag-fresh", Text: "5d ago"},
		{Class: "tag-note", Text: "Date unknown"},
		{Class: "tag-speed", Text: "~3d triage"},
		{Class: "tag-crowd", Text: "12 / 40 disclosed"},
		{Class: "tag-warn", Text: "Manual only"},
		{Class: "tag-warn", Text: "Needs creds"},
		{Class: "tag-warn", Text: "ID verified"},
		{Class: "tag-warn", Text: "Apply first"},
		{Class: "tag-warn", Text: "EEA only"},
		{Class: "tag-warn", Text: "Cleared only"},
		{Class: "tag-warn", Text: "Signal ≥ 2.5"},
		{Class: "tag-warn", Text: "Check access"},
		{Class: "tag-note", Text: "Check rules", Title: "Access or testing rules were not published; review the program page before testing"},
		{Class: "tag-note", Text: "custom reason xyz"},
	}
	if len(enTags) != len(wantEN) {
		t.Fatalf("EN tags len = %d, want %d: %+v", len(enTags), len(wantEN), enTags)
	}
	for i, w := range wantEN {
		if enTags[i].Class != w.Class || enTags[i].Text != w.Text {
			t.Errorf("enTags[%d] = %+v, want class=%q text=%q", i, enTags[i], w.Class, w.Text)
		}
		if w.Title != "" && enTags[i].Title != w.Title {
			t.Errorf("enTags[%d].Title = %q, want %q", i, enTags[i].Title, w.Title)
		}
	}

	zhTags := queueTags(reasons, trFor("zh"))
	if len(zhTags) != len(wantEN) {
		t.Fatalf("ZH tags len = %d, want %d", len(zhTags), len(wantEN))
	}
	for i := 0; i < len(zhTags)-1; i++ {
		if i == 22 { // "Signal ≥ 2.5" intentionally retains Signal
			continue
		}
		if zhTags[i].Text == enTags[i].Text {
			t.Errorf("zhTags[%d].Text = %q was not translated", i, zhTags[i].Text)
		}
	}
	if zhTags[6].Title == enTags[6].Title {
		t.Errorf("zhTags[6].Title = %q was not translated", zhTags[6].Title)
	}
	if zhTags[24].Title == enTags[24].Title {
		t.Errorf("zhTags[24].Title = %q was not translated", zhTags[24].Title)
	}
}

// TestQueueTagsV4Pills pins the compact pill and the full tooltip of each
// huntqueue-v4 reason in both languages, so a key renamed in huntqueue.go or
// dropped from the catalog turns the pill into a raw English sentence here.
func TestQueueTagsV4Pills(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	trFor := func(lang string) func(string, ...string) string {
		return func(msg string, args ...string) string {
			out := bundle.T(lang, msg)
			for _, a := range args {
				out = strings.Replace(out, "%s", a, 1)
			}
			return out
		}
	}
	tests := []struct {
		key              string
		args             []string
		class            string
		enText, zhText   string
		enTitle, zhTitle string
	}{
		{"below minimum signal %s: trial reports only", []string{"2.5"}, "tag-warn", "Signal < 2.5", "低于 Signal 2.5", "below minimum signal 2.5: trial reports only", "低于最低 Signal 2.5：仅限试用报告"},
		{"opted out of %s platform standards", []string{"3"}, "tag-warn", "3 std opt-outs", "退出 3 项标准", "opted out of 3 platform standards", "已退出 3 项平台标准"},
		{"only high and critical severities pay bounties", nil, "tag-note", "High/Crit only", "仅高危/严重有赏", "only high and critical severities pay bounties", "仅高危与严重级别发放赏金"},
		{"no payouts recorded in the last 90 days", nil, "tag-warn", "$0 / 90d", "近 90 天无支出", "no payouts recorded in the last 90 days", "近 90 天无赏金支出记录"},
		{"triaged in about %s days", []string{"4"}, "tag-speed", "~4d triage", "约 4 天分诊", "triaged in about 4 days", "分诊约 4 天"},
		{"validated in about %s days", []string{"6"}, "tag-speed", "~6d validate", "约 6 天验证", "validated in about 6 days", "验证约 6 天"},
		{"first response in about %s days", []string{"2"}, "tag-speed", "~2d reply", "约 2 天响应", "first response in about 2 days", "首次响应约 2 天"},
		{"%s reports in 90 days over %s assets", []string{"40", "8"}, "tag-crowd", "40 / 8 (90d)", "近 90 天 40 / 8", "40 reports in 90 days over 8 assets", "近 90 天 40 份报告 / 8 个资产"},
		{"%s hunters over %s assets", []string{"90", "9"}, "tag-crowd", "90 hunters / 9", "90 研究者 / 9", "90 hunters over 9 assets", "90 位研究者 / 9 个资产"},
		{"your history here: %s valid of %s reports", []string{"2", "5"}, "tag-note", "You: 2/5", "历史 2/5", "your history here: 2 valid of 5 reports", "你的历史记录：2 份有效 / 共 5 份报告"},
	}
	for _, tt := range tests {
		reasons := []huntqueue.Reason{{Key: tt.key, Args: tt.args}}
		for lang, w := range map[string][3]string{"en": {tt.class, tt.enText, tt.enTitle}, "zh": {tt.class, tt.zhText, tt.zhTitle}} {
			tags := queueTags(reasons, trFor(lang))
			if len(tags) != 1 {
				t.Fatalf("%s %q: %d tags, want 1", lang, tt.key, len(tags))
			}
			if tags[0].Class != w[0] || tags[0].Text != w[1] || tags[0].Title != w[2] {
				t.Errorf("%s %q = %+v, want class=%q text=%q title=%q", lang, tt.key, tags[0], w[0], w[1], w[2])
			}
		}
	}
}

// TestQueueTagsV5Pills pins the compact pill and full tooltip of each
// huntqueue-v5 reason in both EN and ZH.
func TestQueueTagsV5Pills(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	trFor := func(lang string) func(string, ...string) string {
		return func(msg string, args ...string) string {
			out := bundle.T(lang, msg)
			for _, a := range args {
				out = strings.Replace(out, "%s", a, 1)
			}
			return out
		}
	}
	tests := []struct {
		key              string
		class            string
		enText, zhText   string
		enTitle, zhTitle string
	}{
		{"AI agents prohibited by program policy", "tag-warn", "AI banned", "禁智能体", "AI agents prohibited by program policy", "项目规则禁止使用 AI 智能体"},
		{"bounties temporarily paused or capped at token amounts", "tag-warn", "Paused cap", "暂停/低封顶", "bounties temporarily paused or capped at token amounts", "赏金临时暂停或仅为象征性金额"},
		{"phone number, SMS OTP or messenger login required", "tag-warn", "Phone / OTP", "需手机/验证", "phone number, SMS OTP or messenger login required", "需要手机号、短信验证码或即时通讯登录"},
		{"coupon or manual credential request required", "tag-warn", "Coupon / req", "需领券/申请", "coupon or manual credential request required", "需要申请优惠券或人工获取测试凭据"},
		{"paid subscription required to test", "tag-warn", "Paid plan", "需付费套餐", "paid subscription required to test", "需要付费订阅才能测试"},
		{"2+ test accounts held", "tag-fresh", "2+ creds held", "持 2+ 账号", "2+ test accounts held", "已持有 2 个及以上测试账号"},
		{"self-service signup and sandbox/API available", "tag-fresh", "Self-signup + API", "自助+接口", "self-service signup and sandbox/API available", "支持自助注册且提供沙盒或接口"},
		{"self-service account registration", "tag-fresh", "Self-signup", "支持自助注册", "self-service account registration", "支持自助注册账号"},
		{"new root domain: edge or acquired surface", "tag-fresh", "New root", "新根域", "new root domain: edge or acquired surface", "新根域：边缘或新收购资产面"},
		{"regional gateway shard", "tag-warn", "Regional shard", "地区分片", "regional gateway shard", "地区网关分片"},
		{"covered by program wildcard", "tag-note", "Under wildcard", "通配符覆盖", "covered by program wildcard", "已被项目通配符覆盖"},
		{"mature heavily hunted program", "tag-crowd", "Mature giant", "成熟大项目", "mature heavily hunted program", "成熟且重度拥挤的项目"},
		{"low report acceptance rate: high duplicate risk", "tag-warn", "High dup rate", "高重复风险", "low report acceptance rate: high duplicate risk", "报告接受率偏低：重复风险较高"},
		{"matches your valid report profile: auth, access control & API", "tag-fresh", "Fits your profile", "契合画像", "matches your valid report profile: auth, access control & API", "契合你的有效报告画像：认证、越权与接口"},
	}
	for _, tt := range tests {
		reasons := []huntqueue.Reason{{Key: tt.key}}
		for lang, w := range map[string][3]string{"en": {tt.class, tt.enText, tt.enTitle}, "zh": {tt.class, tt.zhText, tt.zhTitle}} {
			tags := queueTags(reasons, trFor(lang))
			if len(tags) != 1 {
				t.Fatalf("%s %q: %d tags, want 1", lang, tt.key, len(tags))
			}
			if tags[0].Class != w[0] || tags[0].Text != w[1] || tags[0].Title != w[2] {
				t.Errorf("%s %q = %+v, want class=%q text=%q title=%q", lang, tt.key, tags[0], w[0], w[1], w[2])
			}
		}
	}
}

// TestQueueTagsV6Pills pins the compact pill and full tooltip of each
// huntqueue-v6 reason in both EN and ZH.
func TestQueueTagsV6Pills(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	trFor := func(lang string) func(string, ...string) string {
		return func(msg string, args ...string) string {
			out := bundle.T(lang, msg)
			for _, a := range args {
				out = strings.Replace(out, "%s", a, 1)
			}
			return out
		}
	}
	tests := []struct {
		key              string
		args             []string
		class            string
		enText, zhText   string
		enTitle, zhTitle string
	}{
		{
			"internal or private-network address: VPN or lab access required",
			nil,
			"tag-warn",
			"Private net", "内网地址",
			"internal or private-network address: VPN or lab access required",
			"内网或私有网络地址：需 VPN 或实验环境访问",
		},
		{
			"third-party store or repository listing: narrow host scope",
			nil,
			"tag-note",
			"3rd-party listing", "第三方页面",
			"third-party store or repository listing: narrow host scope",
			"第三方商店或仓库页面：主机测试面受限",
		},
		{
			"typical payout $%s despite $%s ceiling",
			[]string{"53", "12,000"},
			"tag-warn",
			"~$53 typical", "常规 ~$53",
			"typical payout $53 despite $12,000 ceiling",
			"常规赏金约 $53（最高上限 $12,000）",
		},
	}
	for _, tt := range tests {
		reasons := []huntqueue.Reason{{Key: tt.key, Args: tt.args}}
		for lang, w := range map[string][3]string{"en": {tt.class, tt.enText, tt.enTitle}, "zh": {tt.class, tt.zhText, tt.zhTitle}} {
			tags := queueTags(reasons, trFor(lang))
			if len(tags) != 1 {
				t.Fatalf("%s %q: %d tags, want 1", lang, tt.key, len(tags))
			}
			if tags[0].Class != w[0] || tags[0].Text != w[1] || tags[0].Title != w[2] {
				t.Errorf("%s %q = %+v, want class=%q text=%q title=%q", lang, tt.key, tags[0], w[0], w[1], w[2])
			}
			if strings.Contains(tags[0].Text, "%s") || strings.Contains(tags[0].Title, "%s") {
				t.Errorf("%s %q leaked raw %%s placeholder: %+v", lang, tt.key, tags[0])
			}
		}
	}
	if got := queueTags([]huntqueue.Reason{{Key: "typical payout $%s despite $%s ceiling"}}, trFor("en")); len(got) != 0 {
		t.Errorf("empty args for typical payout reason should be skipped safely, got %+v", got)
	}
}

// TestQueueTagsV7Pills pins the compact pill and full tooltip of each
// huntqueue-v7 reason in both EN and ZH.
func TestQueueTagsV7Pills(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	trFor := func(lang string) func(string, ...string) string {
		return func(msg string, args ...string) string {
			out := bundle.T(lang, msg)
			for _, a := range args {
				out = strings.Replace(out, "%s", a, 1)
			}
			return out
		}
	}
	tests := []struct {
		key              string
		class            string
		enText, zhText   string
		enTitle, zhTitle string
	}{
		{
			"CAPTCHA, Turnstile or bot challenge in login flow",
			"tag-warn",
			"CAPTCHA / bot", "人机校验",
			"CAPTCHA, Turnstile or bot challenge in login flow",
			"登录流程存在 CAPTCHA、Turnstile 或机器人校验",
		},
		{
			"static content or marketing path: narrow business logic surface",
			"tag-note",
			"Static / blog", "静态 / 博客",
			"static content or marketing path: narrow business logic surface",
			"静态内容或营销页面：业务逻辑面较窄",
		},
		{
			"staging or testnet target: check impact and bounty cap",
			"tag-warn",
			"Staging / testnet", "预发 / 测试网",
			"staging or testnet target: check impact and bounty cap",
			"预发或测试网目标：需确认影响与赏金上限",
		},
		{
			"WebSocket-only endpoint: check HTTP evidence support",
			"tag-warn",
			"WS only", "仅 WS",
			"WebSocket-only endpoint: check HTTP evidence support",
			"纯 WebSocket 端点：需确认 HTTP 取证支持",
		},
		{
			"verified payouts in the last 90 days",
			"tag-money",
			"Paid in 90d", "近 90 天实付",
			"verified payouts in the last 90 days",
			"近 90 天已有实付赏金记录",
		},
	}
	for _, tt := range tests {
		reasons := []huntqueue.Reason{{Key: tt.key}}
		for lang, w := range map[string][3]string{"en": {tt.class, tt.enText, tt.enTitle}, "zh": {tt.class, tt.zhText, tt.zhTitle}} {
			tags := queueTags(reasons, trFor(lang))
			if len(tags) != 1 {
				t.Fatalf("%s %q: %d tags, want 1", lang, tt.key, len(tags))
			}
			if tags[0].Class != w[0] || tags[0].Text != w[1] || tags[0].Title != w[2] {
				t.Errorf("%s %q = %+v, want class=%q text=%q title=%q", lang, tt.key, tags[0], w[0], w[1], w[2])
			}
			if strings.Contains(tags[0].Text, "%s") || strings.Contains(tags[0].Title, "%s") {
				t.Errorf("%s %q leaked raw %%s placeholder: %+v", lang, tt.key, tags[0])
			}
		}
	}
}

func TestQueueAndDashboardRenderTagsAndEvidence(t *testing.T) {
	e := newTestEnv(t, func(*Deps) {})
	if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}

	// English Dashboard
	res, dashEN := e.do(e.client(), http.MethodGet, "/", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /: %d", res.StatusCode)
	}
	for _, want := range []string{
		`Top targets to start today, one per program`,
		`Open full queue`,
		`class="qs-prog"`,
		`class="qkind"`,
		`class="qtags"`,
		`class="qtag `,
	} {
		if !strings.Contains(dashEN, want) {
			t.Errorf("EN dashboard missing %q", want)
		}
	}
	for _, bad := range []string{"disclosure coverage is incomplete", "acceptance speed not published"} {
		if strings.Contains(dashEN, bad) {
			t.Errorf("EN dashboard leaked verbose boilerplate %q", bad)
		}
	}

	// Chinese Dashboard
	zhHeaders := http.Header{"Accept-Language": {"zh-CN"}}
	res, dashZH := e.do(e.client(), http.MethodGet, "/", nil, zhHeaders)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET / (zh): %d", res.StatusCode)
	}
	for _, want := range []string{
		`今日最值得先挖的目标，每个项目精选 1 个`,
		`打开完整队列`,
		`class="qtags"`,
		`class="qtag `,
	} {
		if !strings.Contains(dashZH, want) {
			t.Errorf("ZH dashboard missing %q", want)
		}
	}
	for _, bad := range []string{"HuntScore", "HuntQueue", "披露记录覆盖不完整", "disclosure coverage is incomplete"} {
		if strings.Contains(dashZH, bad) {
			t.Errorf("ZH dashboard leaked %q", bad)
		}
	}

	// English Queue
	res, queueEN := e.do(e.client(), http.MethodGet, "/queue", nil, http.Header{"Accept-Language": {"en"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /queue: %d", res.StatusCode)
	}
	for _, want := range []string{
		`Today&#39;s hunt list`,
		`Start with the targets most worth your attention today.`,
		`Curated mode`,
		`View all targets`,
		`Ranking overview`,
		`class="evidence-sections"`,
		`class="evidence-grid"`,
		`Shortlist coverage`,
		`Outcome validation`,
		`class="qkind"`,
		`class="qtags"`,
		`class="qtag `,
		`Missing disclosure counts do not imply low competition`,
	} {
		if !strings.Contains(queueEN, want) {
			t.Errorf("EN /queue missing %q", want)
		}
	}
	for _, bad := range []string{`class="queue-reasons"`, "disclosure coverage is incomplete", "acceptance speed not published"} {
		if strings.Contains(queueEN, bad) {
			t.Errorf("EN /queue leaked %q", bad)
		}
	}

	// Chinese Queue
	res, queueZH := e.do(e.client(), http.MethodGet, "/queue", nil, zhHeaders)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /queue (zh): %d", res.StatusCode)
	}
	for _, want := range []string{
		`排序概览`,
		`入围覆盖`,
		`结果验证`,
		`class="qtags"`,
		`class="qtag `,
		`缺少披露记录不代表竞争少`,
	} {
		if !strings.Contains(queueZH, want) {
			t.Errorf("ZH /queue missing %q", want)
		}
	}
	for _, bad := range []string{"HuntScore", "HuntQueue", "披露记录覆盖不完整", "disclosure coverage is incomplete"} {
		if strings.Contains(queueZH, bad) {
			t.Errorf("ZH /queue leaked %q", bad)
		}
	}
}
