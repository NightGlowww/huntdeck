package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/platform/independent"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// sink is a stand-in chat service or webhook that records what it gets
// and answers with the next queued status (200 when none is queued).
type sink struct {
	mu      sync.Mutex
	srv     *httptest.Server
	bodies  []string
	headers []http.Header
	paths   []string
	replies []int
}

func newSink(t *testing.T) *sink {
	s := &sink{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		status := http.StatusOK
		if len(s.replies) > 0 {
			status, s.replies = s.replies[0], s.replies[1:]
		}
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "600")
		}
		if status == http.StatusOK {
			s.bodies, s.headers, s.paths = append(s.bodies, string(b)), append(s.headers, r.Header.Clone()), append(s.paths, r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *sink) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.bodies...)
}

func (s *sink) reply(codes ...int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = append(s.replies, codes...)
}

type env struct {
	t     *testing.T
	clock time.Time
	store *store.Store
	sync  *syncer.Syncer
	fake  *fake.Platform
	n     *Notifier
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migs, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, clock: time.Date(2026, 10, 27, 8, 0, 0, 0, time.UTC), fake: fake.New()}
	e.store = store.New(d, func() time.Time { return e.clock })
	e.sync = syncer.New(e.store, log, 2)
	e.n = New(e.store, log, "UTC")
	return e
}

func (e *env) poll() store.Run {
	e.t.Helper()
	e.clock = e.clock.Add(time.Minute)
	run, err := e.sync.Poll(context.Background(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"})
	if err != nil && run.Status != store.RunFailed {
		e.t.Fatal(err)
	}
	return run
}

func (e *env) tick() {
	e.t.Helper()
	if err := e.n.Tick(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) channel(name, kind string, cfg Config, rules Rules, instant bool, digestAt string) int64 {
	e.t.Helper()
	c := store.NotifyChannel{Name: name, Kind: kind, Config: cfg.JSON(), Rules: rules.JSON(), Enabled: true, Instant: instant, DigestAt: digestAt}
	if digestAt != "" {
		slot := LastSlot(digestAt, e.clock, time.UTC)
		c.DigestSentAt = &slot
	}
	id, err := e.store.SaveNotifyChannel(context.Background(), c)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func prog(handle string, private bool) platform.Program {
	return platform.Program{Handle: handle, Name: strings.ToUpper(handle[:1]) + handle[1:], URL: "https://platform.example/" + handle,
		Private: private, State: platform.StateOpen, OffersBounty: true}
}

func entry(id, ident string) platform.ScopeEntry {
	at := scope.AssetURL
	if strings.HasPrefix(ident, "*.") {
		at = scope.AssetWildcard
	}
	return platform.ScopeEntry{PlatformID: id, InScope: true, AssetType: at, Identifier: ident, BountyEligible: true}
}

func TestPollsAreDelivered(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	discord, tg, hook := newSink(t), newSink(t), newSink(t)
	e.n.TelegramAPI = tg.srv.URL
	e.channel("discord", store.NotifyDiscord, Config{URL: discord.srv.URL + "/api/webhooks/1/tok"}, DefaultRules(), true, "")
	e.channel("phone", store.NotifyTelegram, Config{Token: "123:secret-token", ChatID: "42"}, Rules{Events: []string{EventInvite}}, true, "")
	e.channel("hook", store.NotifyWebhook, Config{URL: hook.srv.URL + "/in", Secret: "s3cret"}, DefaultRules(), true, "")
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		return tx.PutSetting(ctx, BaseURLSetting, "https://huntdeck.example/")
	}); err != nil {
		t.Fatal(err)
	}

	e.fake.SetPrograms(prog("acme", false))
	e.fake.SetScope("acme", entry("1", "*.acme.example"))
	e.poll() // the first import is a baseline: nothing to tell
	e.tick()
	if len(discord.got())+len(tg.got())+len(hook.got()) != 0 {
		t.Fatalf("the first import notified")
	}

	e.fake.SetPrograms(prog("acme", false), prog("secret", true))
	e.fake.SetScope("acme", entry("1", "*.acme.example"), entry("2", "*.new-root.example"), entry("3", "https://app.acme.example"))
	e.fake.SetScope("secret", entry("4", "app.secret.example"))
	e.poll()
	e.tick()
	d := discord.got()
	if len(d) != 1 {
		t.Fatalf("discord got %d messages", len(d))
	}
	var msg struct {
		Content  string `json:"content"`
		Mentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	if err := json.Unmarshal([]byte(d[0]), &msg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"🔒 **New private invite** · fake", "[**Secret**](https://huntdeck.example/programs/fake/secret)",
		"🎯 **2 new in-scope assets**", "• `*.new-root.example` (wildcard, new root domain)", "• `https://app.acme.example`"} {
		if !strings.Contains(msg.Content, want) {
			t.Errorf("discord message lacks %q:\n%s", want, msg.Content)
		}
	}
	if msg.Mentions.Parse == nil || len(msg.Mentions.Parse) != 0 {
		t.Errorf("mentions aren't switched off: %s", d[0])
	}
	if got := tg.got(); len(got) != 1 || !strings.Contains(got[0], `"chat_id":"42"`) || !strings.Contains(got[0], "New private invite") ||
		strings.Contains(got[0], "new in-scope") || tg.paths[0] != "/bot123:secret-token/sendMessage" {
		t.Errorf("telegram got %q at %v", got, tg.paths)
	}
	h := hook.got()
	if len(h) != 1 {
		t.Fatalf("webhook got %d", len(h))
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte(h[0]))
	if hook.headers[0].Get("X-Huntdeck-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) || hook.headers[0].Get("X-Huntdeck-Event") != "poll" {
		t.Errorf("webhook headers = %v", hook.headers[0])
	}
	var payload struct {
		Version int     `json:"version"`
		Type    string  `json:"type"`
		Events  []Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(h[0]), &payload); err != nil || payload.Version != 1 || payload.Type != "poll" || len(payload.Events) != 2 ||
		payload.Events[0].Kind != EventInvite || payload.Events[0].Program.HuntDeckURL != "https://huntdeck.example/programs/fake/secret" ||
		payload.Events[1].Kind != EventScopeAdded || len(payload.Events[1].Assets) != 2 {
		t.Errorf("webhook payload = %+v, %v", payload, err)
	}

	e.tick()
	if len(discord.got()) != 1 || len(hook.got()) != 1 {
		t.Error("a second tick sent again")
	}

	// A failed send is retried later, after Retry-After when the service
	// asks; nothing is lost or repeated.
	discord.reply(http.StatusInternalServerError, http.StatusTooManyRequests)
	e.fake.SetScope("acme", entry("1", "*.acme.example"), entry("2", "*.new-root.example"), entry("3", "https://app.acme.example"),
		entry("5", "*.third.example"))
	e.poll()
	e.tick() // 500
	if len(discord.got()) != 1 {
		t.Fatal("sent despite the error")
	}
	e.tick()
	if len(discord.got()) != 1 {
		t.Fatal("retried before the backoff")
	}
	e.clock = e.clock.Add(2 * time.Minute)
	e.tick() // 429, Retry-After 600
	e.clock = e.clock.Add(5 * time.Minute)
	e.tick()
	if len(discord.got()) != 1 {
		t.Fatal("retried before Retry-After")
	}
	e.clock = e.clock.Add(10 * time.Minute)
	e.tick()
	if got := discord.got(); len(got) != 2 || !strings.Contains(got[1], "*.third.example") {
		t.Fatalf("after retries discord got %d", len(got))
	}

	// A refused address is given up on at once and shown in Settings.
	hook.reply(http.StatusNotFound)
	e.fake.SetScope("acme", entry("1", "*.acme.example"), entry("6", "*.fourth.example"))
	e.poll()
	e.tick()
	chans, err := e.store.NotifyChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chans {
		if c.Name == "hook" && (c.LastFailedAt == nil || !strings.HasPrefix(c.LastError, "HTTP 404") || c.Queued != 0) {
			t.Errorf("hook status = %+v", c)
		}
		if strings.Contains(c.LastError, "secret-token") || strings.Contains(c.LastError, "127.0.0.1") {
			t.Errorf("an error shows the channel's address: %q", c.LastError)
		}
	}
}

func TestDigestsAndPlatformAlerts(t *testing.T) {
	e := newEnv(t)
	hook, alerts := newSink(t), newSink(t)
	e.channel("digest", store.NotifyWebhook, Config{URL: hook.srv.URL}, DefaultRules(), false, "09:00")
	e.channel("alerts", store.NotifyWebhook, Config{URL: alerts.srv.URL}, Rules{Events: []string{EventPlatformProblem}}, true, "")

	e.fake.SetPrograms(prog("acme", false))
	e.fake.SetScope("acme", entry("1", "*.acme.example"))
	e.poll()
	entries := []platform.ScopeEntry{entry("1", "*.acme.example")}
	for i, ident := range []string{"*.a.example", "*.b.example"} {
		entries = append(entries, entry(string(rune('2'+i)), ident))
		e.fake.SetScope("acme", entries...)
		e.poll()
		e.tick()
	}
	if len(hook.got()) != 0 {
		t.Fatal("a digest-only channel got a message before its time")
	}
	e.clock = time.Date(2026, 10, 27, 9, 0, 30, 0, time.UTC)
	e.tick()
	e.tick()
	got := hook.got()
	if len(got) != 1 {
		t.Fatalf("digest messages = %d", len(got))
	}
	var payload struct {
		Type   string  `json:"type"`
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(got[0]), &payload); err != nil || payload.Type != "digest" || len(payload.Events) != 1 ||
		payload.Events[0].count() != 2 {
		t.Errorf("digest = %+v (merged events: %d), %v", payload.Type, len(payload.Events), err)
	}

	// Three failed polls in a row alert once; the next good one says so.
	e.fake.FailListing(errors.New("login failed"), false)
	for range 4 {
		e.poll()
		e.tick()
	}
	e.fake.FailListing(nil, false)
	e.poll()
	e.tick()
	a := alerts.got()
	if len(a) != 2 || !strings.Contains(a[0], `"kind":"platform_problem"`) || !strings.Contains(a[0], "login failed") ||
		!strings.Contains(a[1], `"kind":"platform_recovered"`) {
		t.Errorf("alerts = %q", a)
	}
}

// Saving programs added by hand notifies nothing: it's the user's own edit.
func TestOwnEditsAreNotNotified(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	discord := newSink(t)
	e.channel("discord", store.NotifyDiscord, Config{URL: discord.srv.URL + "/api/webhooks/1/tok"}, DefaultRules(), true, "")
	own := func(handle string, scope ...string) independent.Program {
		p := independent.Program{Program: platform.Program{Handle: handle, Name: handle, URL: "https://example.com/" + handle,
			State: platform.StateOpen, OffersBounty: true}}
		p.Scope, _ = independent.ParseScope(strings.Join(scope, "\n"), "", true)
		return p
	}
	for _, listing := range [][]independent.Program{
		{own("a", "*.a.example")},
		{own("a", "*.a.example", "*.new.example"), own("b", "b.example")}, // a program and scope added
		{own("b", "b.example")}, // one removed
	} {
		e.clock = e.clock.Add(time.Minute)
		if err := e.sync.SaveOwn(ctx, listing); err != nil {
			t.Fatal(err)
		}
		e.tick()
	}
	if got := discord.got(); len(got) != 0 {
		t.Errorf("own edits notified: %q", got)
	}
	runs, err := e.store.UnnotifiedRuns(ctx)
	if err != nil || len(runs) != 0 {
		t.Errorf("runs left to notify: %v, %v", runs, err)
	}
}

// Bark takes a JSON POST to {server}/push with the device key and the text;
// ServerChan takes a form POST to {server}/{SendKey}.send with title and desp.
func TestBarkAndServerChanSends(t *testing.T) {
	sink := newSink(t)
	n := &Notifier{Client: sink.srv.Client(), Log: slog.New(slog.DiscardHandler)}
	ctx := context.Background()

	if err := n.sendBark(ctx, Config{Server: sink.srv.URL, DeviceKey: "aBcD123456"}, "hello bark"); err != nil {
		t.Fatalf("bark: %v", err)
	}
	if got := sink.paths[0]; got != "/push" {
		t.Errorf("bark path = %q", got)
	}
	var barkBody map[string]string
	if err := json.Unmarshal([]byte(sink.got()[0]), &barkBody); err != nil {
		t.Fatal(err)
	}
	if barkBody["device_key"] != "aBcD123456" || barkBody["body"] != "hello bark" || barkBody["title"] != "HuntDeck" {
		t.Errorf("bark body = %v", barkBody)
	}
	if barkBody["group"] != "HuntDeck" {
		t.Errorf("bark group defaults to %q", barkBody["group"])
	}
	if err := n.sendBark(ctx, Config{Server: sink.srv.URL, DeviceKey: "aBcD123456", Group: "Acme", Sound: "alarm", Level: "timeSensitive"}, "second"); err != nil {
		t.Fatalf("bark with a group: %v", err)
	}
	var withGroup map[string]string
	if err := json.Unmarshal([]byte(sink.got()[1]), &withGroup); err != nil {
		t.Fatal(err)
	}
	if withGroup["group"] != "Acme" {
		t.Errorf("bark group = %q", withGroup["group"])
	}
	if withGroup["sound"] != "alarm" || withGroup["level"] != "timeSensitive" {
		t.Errorf("bark sound/level = %q/%q", withGroup["sound"], withGroup["level"])
	}

	if err := n.sendServerChan(ctx, Config{Server: sink.srv.URL, SendKey: "SCT123456Tabcdef"}, "hello wechat"); err != nil {
		t.Fatalf("serverchan: %v", err)
	}
	if got := sink.paths[2]; got != "/SCT123456Tabcdef.send" {
		t.Errorf("serverchan path = %q", got)
	}
	if ct := sink.headers[2].Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		t.Errorf("serverchan content type = %q", ct)
	}
	if form, err := url.ParseQuery(sink.got()[2]); err != nil || form.Get("desp") != "hello wechat" || form.Get("title") != "HuntDeck" {
		t.Errorf("serverchan form = %v (%v)", form, err)
	}
	if form, _ := url.ParseQuery(sink.got()[2]); form.Get("tags") != "HuntDeck" {
		t.Errorf("serverchan tags = %q", form.Get("tags"))
	}
}

func TestBarkAndServerChanValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		kind string
		ok   bool
	}{
		{"bark", Config{DeviceKey: "aBcD123456"}, store.NotifyBark, true},
		{"bark with server", Config{DeviceKey: "aBcD123456", Server: "https://bark.example.com"}, store.NotifyBark, true},
		{"bark without key", Config{}, store.NotifyBark, false},
		{"bark with a slashy key", Config{DeviceKey: "a/b"}, store.NotifyBark, false},
		{"bark with a bad server", Config{DeviceKey: "aBcD123456", Server: "ftp://x"}, store.NotifyBark, false},
		{"bark with a bad level", Config{DeviceKey: "aBcD123456", Level: "loud"}, store.NotifyBark, false},
		{"bark with a good level", Config{DeviceKey: "aBcD123456", Level: "passive"}, store.NotifyBark, true},
		{"serverchan", Config{SendKey: "SCT123456Tabcdef"}, store.NotifyServerChan, true},
		{"serverchan without key", Config{}, store.NotifyServerChan, false},
	}
	for _, c := range cases {
		if err := c.cfg.Validate(c.kind); (err == nil) != c.ok {
			t.Errorf("%s: Validate = %v, want ok=%v", c.name, err, c.ok)
		}
	}
	if got := (Config{DeviceKey: "aBcD123456"}).Masked(store.NotifyBark); !strings.HasSuffix(got, "3456") || strings.Contains(got, "aBcD") {
		t.Errorf("bark masked = %q", got)
	}
}

// A poll's change reaches a Bark device and a ServerChan channel through the
// same outbox as the other kinds.
func TestBarkAndServerChanDeliveries(t *testing.T) {
	e := newEnv(t)
	bark, sc := newSink(t), newSink(t)
	e.channel("phone", store.NotifyBark, Config{Server: bark.srv.URL, DeviceKey: "aBcD123456"}, DefaultRules(), true, "")
	e.channel("wechat", store.NotifyServerChan, Config{Server: sc.srv.URL, SendKey: "SCT123456Tabcdef"}, DefaultRules(), true, "")

	e.fake.SetPrograms(prog("acme", false))
	e.fake.SetScope("acme", entry("1", "*.acme.example"))
	e.poll() // the first import is a baseline: nothing to tell
	e.tick()
	if len(bark.got())+len(sc.got()) != 0 {
		t.Fatal("the first import notified")
	}

	e.fake.SetPrograms(prog("acme", false), prog("secret", true))
	e.fake.SetScope("acme", entry("1", "*.acme.example"), entry("2", "*.new-root.example"))
	e.fake.SetScope("secret", entry("3", "app.secret.example"))
	e.poll()
	e.tick()

	if len(bark.got()) == 0 {
		t.Fatal("bark got nothing")
	}
	if bark.paths[0] != "/push" {
		t.Errorf("bark path = %q", bark.paths[0])
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(bark.got()[0]), &body); err != nil {
		t.Fatal(err)
	}
	if body["device_key"] != "aBcD123456" || !strings.Contains(body["body"], "new in-scope") {
		t.Errorf("bark body = %q", bark.got()[0])
	}

	if len(sc.got()) == 0 {
		t.Fatal("serverchan got nothing")
	}
	if !strings.HasSuffix(sc.paths[0], "/SCT123456Tabcdef.send") {
		t.Errorf("serverchan path = %q", sc.paths[0])
	}
	form, err := url.ParseQuery(sc.got()[0])
	if err != nil || !strings.Contains(form.Get("desp"), "new in-scope") {
		t.Errorf("serverchan desp = %q", form.Get("desp"))
	}
}

// News on the user's reports goes to the channels that choose it, whatever
// their program filters, as one message; the first listing is the
// account's past and sends nothing.
func TestReportNews(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	hook, discord := newSink(t), newSink(t)
	rules := DefaultRules()
	rules.BountyOnly, rules.PrivateOnly = true, true // for programs to hunt: not the user's reports
	e.channel("hook", store.NotifyWebhook, Config{URL: hook.srv.URL + "/hook"}, rules, true, "")
	e.channel("discord", store.NotifyDiscord, Config{URL: discord.srv.URL + "/api/webhooks/1/tok"},
		Rules{Events: []string{EventScopeAdded}}, true, "")
	r := platform.Report{Key: "r1", ProgramName: "Acme", Title: "Stored XSS in <profile>", URL: "https://platform.example/r1",
		State: platform.ReportNew, SubmittedAt: e.clock.Add(-48 * time.Hour), PaymentsKnown: true, Detailed: true}
	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetReportsSynced(ctx, "fake"); err != nil {
		t.Fatal(err)
	}
	e.tick()
	if got := hook.got(); len(got) != 0 {
		t.Fatalf("the first listing notified: %q", got)
	}
	e.clock = e.clock.Add(time.Minute)
	r.State, r.WaitingOn = platform.ReportResolved, "you"
	r.Payments = []platform.ReportPayment{{Kind: "bounty", Amount: 1500, Currency: "USD", AwardedAt: e.clock}}
	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	e.tick()
	got := hook.got()
	if len(got) != 1 {
		t.Fatalf("webhook got %d messages, want 1", len(got))
	}
	var body struct {
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal([]byte(got[0]), &body); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, ev := range body.Events {
		kinds = append(kinds, ev.Kind)
		if ev.Report == nil || ev.Report.Title != "Stored XSS in <profile>" || ev.Report.ProgramName != "Acme" {
			t.Errorf("event without its report: %+v", ev)
		}
	}
	if strings.Join(kinds, ",") != "report_state,report_bounty,report_waiting" {
		t.Errorf("kinds %v", kinds)
	}
	if len(discord.got()) != 0 {
		t.Error("a channel that didn't choose report news got it")
	}
	if ns, _ := e.store.ReportNotices(ctx); len(ns) != 0 {
		t.Errorf("notices left: %d", len(ns))
	}
}

// A report event reads as the program and the report, linked to its page
// here when the address is known.
func TestReportEventRendering(t *testing.T) {
	amount := 1500.0
	e := Event{Kind: EventReportBounty, Platform: "hackerone", Detail: "Bounty of $1,500",
		Report: &Report{ID: 7, Title: "IDOR <b>", URL: "https://platform.example/7", ProgramName: "Acme", Amount: &amount, Currency: "USD"}}
	msg := renderer{st: telegramStyle{}, base: "http://hd.example", loc: time.UTC}.event(e)
	for _, want := range []string{"Bounty awarded", "<b>Acme</b>", `href="http://hd.example/reports/7"`, "IDOR &lt;b&gt;", "Bounty of $1,500"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if msg := (renderer{st: telegramStyle{}, loc: time.UTC}).event(e); !strings.Contains(msg, `href="https://platform.example/7"`) {
		t.Errorf("without an address, not linked to the platform:\n%s", msg)
	}
}

// New comments go only to channels that choose them, saying how many and
// when; a digest adds up one report's and keeps two reports' news apart.
func TestReportComments(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	chat, defaults, digest := newSink(t), newSink(t), newSink(t)
	only := Rules{Events: []string{EventReportComment, EventReportState}}
	e.channel("chat", store.NotifyWebhook, Config{URL: chat.srv.URL}, only, true, "")
	e.channel("defaults", store.NotifyWebhook, Config{URL: defaults.srv.URL}, DefaultRules(), true, "")
	e.channel("digest", store.NotifyWebhook, Config{URL: digest.srv.URL}, only, false, "09:00")
	rs := []platform.Report{
		{Key: "r1", ProgramName: "Acme", Title: "XSS", State: platform.ReportNew, SubmittedAt: e.clock.Add(-48 * time.Hour), Detailed: true},
		{Key: "r2", ProgramName: "Globex", Title: "IDOR", State: platform.ReportNew, SubmittedAt: e.clock.Add(-48 * time.Hour), Detailed: true},
	}
	save := func() {
		t.Helper()
		if _, err := e.store.SaveReports(ctx, "fake", rs); err != nil {
			t.Fatal(err)
		}
		e.tick()
	}
	save()
	if err := e.store.SetReportsSynced(ctx, "fake"); err != nil {
		t.Fatal(err)
	}
	comment := func(i int, at time.Time) {
		rs[i].Events = append(rs[i].Events, platform.ReportEvent{At: at, Kind: platform.EventCommentProgram})
	}
	events := func(body string) []Event {
		t.Helper()
		var p struct {
			Events []Event `json:"events"`
		}
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			t.Fatal(err)
		}
		return p.Events
	}
	start := e.clock
	comment(0, start.Add(time.Minute))
	comment(0, start.Add(2*time.Minute))
	e.clock = start.Add(5 * time.Minute)
	save()
	got := chat.got()
	if len(got) != 1 {
		t.Fatalf("messages: %q", got)
	}
	if ev := events(got[0]); len(ev) != 1 || ev[0].Kind != EventReportComment || ev[0].Report.NewComments != 2 ||
		!ev[0].At.Equal(start.Add(2*time.Minute)) || ev[0].Report.Title != "XSS" {
		t.Errorf("events: %+v", ev)
	}
	if got := defaults.got(); len(got) != 0 {
		t.Errorf("on by default: %q", got)
	}

	comment(0, start.Add(6*time.Minute))
	comment(1, start.Add(7*time.Minute))
	rs[0].State, rs[1].State = platform.ReportTriaged, platform.ReportTriaged
	e.clock = start.Add(10 * time.Minute)
	save()
	e.clock = start.Add(24 * time.Hour)
	e.tick()
	if got = digest.got(); len(got) != 1 {
		t.Fatalf("digests: %d", len(got))
	}
	var lines []string
	for _, ev := range events(got[0]) {
		lines = append(lines, ev.Report.Title+": "+title(ev, nil))
	}
	if got, want := strings.Join(lines, ", "), "XSS: 3 new comments, XSS: Report triaged, IDOR: Report triaged, IDOR: New comment"; got != want {
		t.Errorf("digest %q, want %q", got, want)
	}
}

// A comment's message says when it was made, in the user's time zone.
func TestReportCommentRendering(t *testing.T) {
	at := time.Date(2026, 3, 5, 10, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		n    int
		bot  bool
		want string
	}{
		{1, false, "**New comment** · HackerOne\n**Acme** · XSS\nThe program commented · 5 Mar 12:00"},
		{3, false, "**3 new comments** · HackerOne\n**Acme** · XSS\nThe program commented 3 times · 5 Mar 12:00"},
		{1, true, "**New automated comment** · HackerOne\n**Acme** · XSS\nA bot commented · 5 Mar 12:00"},
		{2, true, "**2 new automated comments** · HackerOne\n**Acme** · XSS\nA bot commented 2 times · 5 Mar 12:00"},
	} {
		rep := &Report{ID: 7, Title: "XSS", ProgramName: "Acme", NewComments: tt.n, Automated: tt.bot}
		e := Event{Kind: EventReportComment, At: at, Platform: "hackerone", Detail: commentDetail(rep), Report: rep}
		if got := (renderer{st: discordStyle{}, loc: time.FixedZone("", 7200)}).event(e); !strings.HasSuffix(got, tt.want) {
			t.Errorf("message %q, want %q", got, tt.want)
		}
	}
}

// "Skip automated comments" leaves out a bot's comments, not a person's.
func TestSkipAutomatedComments(t *testing.T) {
	bot := Event{Kind: EventReportComment, Platform: "hackerone", Report: &Report{ID: 7, NewComments: 1, Automated: true}}
	person := Event{Kind: EventReportComment, Platform: "hackerone", Report: &Report{ID: 7, NewComments: 1}}
	all := Rules{Events: []string{EventReportComment}}
	skip := ParseRules(Rules{Events: all.Events, SkipAutomated: true}.JSON())
	for _, tt := range []struct {
		name  string
		rules Rules
		e     Event
		want  bool
	}{{"all, bot", all, bot, true}, {"all, person", all, person, true}, {"skip, bot", skip, bot, false}, {"skip, person", skip, person, true}} {
		if _, ok := tt.rules.Match(tt.e); ok != tt.want {
			t.Errorf("%s: sent %v", tt.name, ok)
		}
	}
	if got := merge([]Event{person, bot, person}); len(got) != 2 || got[0].Report.NewComments != 2 || !got[1].Report.Automated {
		t.Errorf("a digest mixes a bot's comments with people's: %+v", got)
	}
}

// A HackerOne report's state is announced by HackerOne's name for it, as it
// was at the change even if the report has moved on; the event's own
// fields keep the shared states.
func TestReportStateNames(t *testing.T) {
	notice := func(from, fromRaw, to, toRaw string) store.ReportNotice {
		return store.ReportNotice{Kind: store.ReportChangeState, From: from, FromRaw: fromRaw, To: to, ToRaw: toRaw,
			Report: store.MyReport{ID: 7, Platform: "hackerone", ProgramName: "Acme", Title: "XSS", State: platform.ReportResolved, RawState: "resolved"}}
	}
	for _, tt := range []struct {
		n             store.ReportNotice
		title, detail string
	}{
		{notice("new", "new", "triaged", "pending-program-review"), "Report pending program review", "New → Pending program review"},
		{notice("triaged", "pending-program-review", "accepted", "triaged"), "Report triaged", "Pending program review → Triaged"},
		{notice("accepted", "triaged", "resolved", "retesting"), "Report retesting", "Triaged → Retesting"},
		{notice("resolved", "retesting", "resolved", "resolved"), "Report resolved", "Retesting → Resolved"},
	} {
		ev := FromReportNotices([]store.ReportNotice{tt.n})
		if len(ev) != 1 || title(ev[0], nil) != tt.title || ev[0].Detail != tt.detail || ev[0].New != tt.n.To || ev[0].Report.State != tt.n.To ||
			ev[0].Report.PlatformState != tt.n.ToRaw {
			t.Errorf("event %+v, want %q, %q", ev, tt.title, tt.detail)
		}
	}
}
