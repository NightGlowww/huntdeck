package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/i18n"
)

// The queue page renders a built queue: the score's expanding breakdown runs
// only when a row carries factors, which no template-only test reaches.
func TestQueuePageRendersBuiltRows(t *testing.T) {
	e := newTestEnv(t, func(*Deps) {})
	if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(e.client(), http.MethodGet, "/queue", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("queue page: %d %.200s", res.StatusCode, body)
	}
	if strings.Contains(body, "why-score") {
		if !strings.Contains(body, "Biggest loss") {
			t.Error("a row with factors has no loss line")
		}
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
	res, queueEN := e.do(e.client(), http.MethodGet, "/queue", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /queue: %d", res.StatusCode)
	}
	for _, want := range []string{
		`Prioritized targets based on program quality, bounty, response speed, competition, freshness and attack surface.`,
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
