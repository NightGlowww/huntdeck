package notify

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

func TestScopeRevocationDelivery(t *testing.T) {
	e := newEnv(t)
	hook, muted := newSink(t), newSink(t)
	e.channel("default", store.NotifyWebhook, Config{URL: hook.srv.URL}, DefaultRules(), true, "")
	e.channel("existing", store.NotifyWebhook, Config{URL: muted.srv.URL}, Rules{Events: []string{EventLaunch}}, true, "")
	e.fake.SetPrograms(prog("acme", false))
	a, b, c := entry("1", "a.example.net"), entry("2", "b.example.net"), entry("3", "c.example.net")
	e.fake.SetScope("acme", a, b, c)
	e.poll()
	e.tick()
	e.fake.FailScope("acme", errors.New("interrupted"))
	e.poll()
	e.tick()
	if len(hook.got()) != 0 {
		t.Fatal("baseline or failed fetch sent a removal")
	}
	e.fake.FailScope("acme", nil)
	b.InScope = false
	e.fake.SetScope("acme", b, c)
	e.poll()
	e.tick()
	e.poll()
	e.tick()
	got := hook.got()
	if len(got) != 1 || len(muted.got()) != 0 {
		t.Fatalf("deliveries %d/%d, want 1/0", len(got), len(muted.got()))
	}
	var payload struct {
		Events []struct {
			Kind       string
			Revalidate bool `json:"revalidate_scope"`
			Assets     []struct {
				Identifier string
				RemovedAt  *time.Time `json:"removed_at"`
				InScope    bool       `json:"in_scope"`
				Bounty     bool
			}
		}
	}
	if err := json.Unmarshal([]byte(got[0]), &payload); err != nil || len(payload.Events) != 1 {
		t.Fatalf("events: %v %s", err, got[0])
	}
	ev := payload.Events[0]
	if ev.Kind != EventScopeRemoved || !ev.Revalidate || len(ev.Assets) != 2 {
		t.Fatalf("revocation: %s", got[0])
	}
	seen := map[string]bool{}
	for _, v := range ev.Assets {
		if v.InScope || v.Bounty || v.RemovedAt == nil || v.RemovedAt.IsZero() {
			t.Errorf("invalid removal: %+v", v)
		}
		seen[v.Identifier] = true
	}
	if !seen[a.Identifier] || !seen[b.Identifier] {
		t.Fatalf("missing revocations: %v", seen)
	}
}

func TestScopeWithdrawalKeepsEditSubscription(t *testing.T) {
	e := change(store.ChangeScopeUpdated, "in_scope", "true", "false", &store.NotifyEntry{Identifier: "off.example.com"})
	var edits, withdrawals int
	for _, event := range FromChanges([]store.NotifyChange{e}) {
		if _, ok := (Rules{Events: []string{EventScopeChanged}}).Match(event); ok {
			edits++
		}
		if _, ok := (Rules{Events: []string{EventScopeRemoved}}).Match(event); ok {
			withdrawals++
		}
	}
	if edits != 1 || withdrawals != 1 {
		t.Fatalf("edits %d, withdrawals %d", edits, withdrawals)
	}
	e.OldValue, e.NewValue = "false", "true"
	for _, event := range FromChanges([]store.NotifyChange{e}) {
		if event.Kind == EventScopeRemoved {
			t.Error("restoration sent a withdrawal")
		}
	}
}
