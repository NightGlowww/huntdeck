package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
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
