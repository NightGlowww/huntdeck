package notify

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestUnreadableChannelIsIsolatedAndNeverSent(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "fixture.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migrations, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	st := store.New(d, func() time.Time { return now })
	n := New(st, log, "UTC")
	sink := newSink(t)
	ids := map[string]int64{}
	for _, name := range []string{"broken", "healthy", "disabled"} {
		id, err := st.SaveNotifyChannel(ctx, store.NotifyChannel{Name: name, Kind: store.NotifyWebhook,
			Config: Config{URL: sink.srv.URL + "/" + name, Secret: "fixture-secret"}.JSON(),
			Rules:  Rules{Events: []string{EventScanHandoff}}.JSON(), Enabled: name != "disabled", Instant: true})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE notify_channels SET config='sealed:v1:broken' WHERE id=?`, ids["broken"]); err != nil {
		t.Fatal(err)
	}
	active, err := n.channels(ctx)
	if err != nil || len(active) != 1 || active[0].ID != ids["healthy"] {
		t.Fatalf("background notification selection did not isolate the bad channel: %v", err)
	}
	ReportHandoff(ctx, st, log, scanhandoff.Summary{Tasks: 1, Targets: 1, Node: "fixture", Programs: []string{"fake/example"}}, nil)
	due, err := st.DueOutbox(ctx, now)
	if err != nil || len(due) != 1 || due[0].ChannelID != ids["healthy"] {
		t.Fatalf("handoff queued a broken or disabled channel: %v", err)
	}
	if err := st.QueueOutbox(ctx, store.OutboxMessage{ChannelID: ids["broken"], Kind: store.OutboxTest, Events: "[]"}); err != nil {
		t.Fatal(err)
	}
	if err := n.sendDue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(sink.got()) != 1 || len(sink.paths) != 1 || sink.paths[0] != "/healthy" {
		t.Fatal("unreadable configuration reached the transport or blocked healthy delivery")
	}
	stats, err := st.DeliveryStats(ctx)
	if err != nil || stats[ids["healthy"]].Sent != 1 || stats[ids["broken"]].Failed != 1 {
		t.Fatalf("unreadable queued delivery was not explicitly failed: %v", err)
	}
	bad, err := st.NotifyChannel(ctx, ids["broken"])
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Test(ctx, *bad); err == nil || len(sink.got()) != 1 {
		t.Fatal("testing an unreadable saved channel was not refused before transport")
	}
	// A caller retaining old decoded bytes must not bypass the unreadable flag.
	retained := *bad
	retained.Config = Config{URL: sink.srv.URL + "/must-not-send"}.JSON()
	if err := n.Test(ctx, retained); err == nil || len(sink.got()) != 1 {
		t.Fatal("unreadable credentials with retained bytes reached the transport")
	}
	// This direct route call isolates the routing guard from channels()'s
	// separate selection guard.
	queued, pending, err := route([]store.NotifyChannel{*bad}, []Event{{Kind: EventScanHandoff, At: now}})
	if err != nil || len(queued)+len(pending) != 0 {
		t.Fatal("the shared event router accepted unreadable credentials")
	}
}
