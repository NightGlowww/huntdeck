package notify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

func TestNotifyConfigOnePasswordValidationAndMasking(t *testing.T) {
	// Discord accepts op:// URL and masks it.
	discord := Config{URL: "op://v1/discord/url"}
	if err := discord.Validate(store.NotifyDiscord); err != nil {
		t.Fatalf("discord Validate(op://): %v", err)
	}
	if err := discord.ValidateResolved(store.NotifyDiscord); err == nil {
		t.Fatal("discord ValidateResolved must reject unresolved op://")
	}
	if got := discord.Masked(store.NotifyDiscord); got != "1Password" {
		t.Errorf("discord Masked = %q, want 1Password", got)
	}

	// Telegram accepts op:// token while still validating chat_id.
	tg := Config{Token: "op://v1/tg/token", ChatID: "123456789"}
	if err := tg.Validate(store.NotifyTelegram); err != nil {
		t.Fatalf("telegram Validate(op://): %v", err)
	}
	if got := tg.Masked(store.NotifyTelegram); got != "chat 123456789 · 1Password" {
		t.Errorf("telegram Masked = %q", got)
	}
	tgBadChat := Config{Token: "op://v1/tg/token", ChatID: "bad chat"}
	if err := tgBadChat.Validate(store.NotifyTelegram); err == nil {
		t.Fatal("telegram Validate should reject bad chat_id")
	}

	// Webhook accepts op:// for both URL and signing secret.
	wh := Config{URL: "op://v1/wh/url", Secret: "op://v1/wh/secret"}
	if err := wh.Validate(store.NotifyWebhook); err != nil {
		t.Fatalf("webhook Validate(op://): %v", err)
	}
	if got := wh.OnePasswordRefs(store.NotifyWebhook); len(got) != 2 {
		t.Errorf("webhook OnePasswordRefs = %+v, want 2", got)
	}

	// Bark & ServerChan.
	bark := Config{DeviceKey: "op://v1/bark/key"}
	if err := bark.Validate(store.NotifyBark); err != nil {
		t.Fatalf("bark Validate(op://): %v", err)
	}
	if bark.Masked(store.NotifyBark) != "1Password" {
		t.Errorf("bark Masked = %q", bark.Masked(store.NotifyBark))
	}
	sc := Config{SendKey: "op://v1/sc/key"}
	if err := sc.Validate(store.NotifyServerChan); err != nil {
		t.Fatalf("serverchan Validate(op://): %v", err)
	}
	if sc.Masked(store.NotifyServerChan) != "1Password" {
		t.Errorf("serverchan Masked = %q", sc.Masked(store.NotifyServerChan))
	}

	// Invalid op:// syntax rejected.
	if err := (Config{URL: "op://only-two/segs"}).Validate(store.NotifyWebhook); err == nil {
		t.Fatal("expected invalid op:// error")
	}
}

func TestNotifierResolveConfigDynamicRotationAndErrors(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := &Notifier{
		Log:    slog.New(slog.DiscardHandler),
		Client: srv.Client(),
	}

	// Missing resolver -> permanent error.
	c := Config{URL: "op://v1/wh/url", Secret: "op://v1/wh/secret"}
	if _, err := n.resolveConfig(context.Background(), store.NotifyWebhook, c); err == nil {
		t.Fatal("expected error when ResolveSecret is nil")
	} else {
		var se *sendError
		if !errors.As(err, &se) || !se.permanent {
			t.Errorf("expected permanent sendError, got %#v", err)
		}
	}

	// Dynamic resolution picks up rotated values without restarting.
	var currentSecret atomic.Value
	currentSecret.Store("first-hmac-secret")
	n.ResolveSecret = func(_ context.Context, ref string) (string, error) {
		switch ref {
		case "op://v1/wh/url":
			return srv.URL + "/hook", nil
		case "op://v1/wh/secret":
			return currentSecret.Load().(string), nil
		default:
			return "", errors.New("lookup failed for " + ref)
		}
	}

	resolved, err := n.resolveConfig(context.Background(), store.NotifyWebhook, c)
	if err != nil || resolved.URL != srv.URL+"/hook" || resolved.Secret != "first-hmac-secret" {
		t.Fatalf("first resolveConfig = (%+v, %v)", resolved, err)
	}
	currentSecret.Store("rotated-hmac-secret")
	resolved2, err := n.resolveConfig(context.Background(), store.NotifyWebhook, c)
	if err != nil || resolved2.Secret != "rotated-hmac-secret" {
		t.Fatalf("second resolveConfig = (%+v, %v)", resolved2, err)
	}

	// Deliver end-to-end.
	sent, err := n.deliver(context.Background(), store.NotifyChannel{
		Name:   "op-webhook",
		Kind:   store.NotifyWebhook,
		Config: c.JSON(),
	}, store.OutboxTest, []Event{{Kind: EventTest, At: now}}, now, 0, "", time.UTC)
	if err != nil || sent != 1 || hits.Load() != 1 {
		t.Fatalf("deliver = (sent=%d, err=%v, hits=%d)", sent, err, hits.Load())
	}

	// Lookup failure is retryable and redacts reference.
	_, err = n.resolveConfig(context.Background(), store.NotifyWebhook, Config{URL: "op://v1/missing/url"})
	var se *sendError
	if !errors.As(err, &se) || se.permanent {
		t.Errorf("expected retryable sendError, got %#v", err)
	}
	if strings.Contains(err.Error(), "op://v1/missing/url") {
		t.Errorf("error leaked raw op:// ref: %v", err)
	}

	// Resolved invalid value is permanent and never echoes the value.
	n.ResolveSecret = func(context.Context, string) (string, error) {
		return "not-a-valid-webhook-secret-xyz", nil
	}
	_, err = n.resolveConfig(context.Background(), store.NotifyWebhook, Config{URL: "op://v1/wh/url"})
	if !errors.As(err, &se) || !se.permanent {
		t.Errorf("expected permanent sendError for bad resolved value, got %#v", err)
	}
	if strings.Contains(err.Error(), "not-a-valid-webhook-secret-xyz") {
		t.Errorf("error leaked resolved secret value: %v", err)
	}
}
