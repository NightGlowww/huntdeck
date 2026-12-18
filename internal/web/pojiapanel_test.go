package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

func waitPojiaIdle(t *testing.T, s *server, programID int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.pojia.mu.Lock()
		busy := s.pojia.inflight[programID]
		s.pojia.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("pojia refresh for program %d did not finish", programID)
}

func TestPojiaRefreshCoalescesConcurrentRequests(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SavePojiaProfile(ctx, store.PojiaProfile{
		ProgramID: p.ID,
		Handle:    p.Handle,
		Profile:   "old profile",
		Found:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.W.ExecContext(ctx, `UPDATE pojia_profiles SET fetched_at = ? WHERE program_id = ?`,
		time.Now().Add(-8*24*time.Hour).UTC().Format(time.RFC3339), p.ID); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"content": []map[string]string{{"text": "fresh profile"}},
			},
		})
	}))
	t.Cleanup(srv.Close)

	// Construct &server directly (like tests do) to prove zero-value pojiaRefresher is safe.
	s := &server{Deps: Deps{
		Log:      slog.New(slog.DiscardHandler),
		Store:    e.store,
		PojiaURL: srv.URL,
		PojiaKey: config.Secret("test-key"),
	}}

	// First stale visit kicks off the single upstream request.
	s.pojiaPanel(ctx, httptest.NewRequest(http.MethodGet, "/programs/fake/acme", nil), p, &programData{})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first upstream pojia request")
	}

	// Concurrent stale visits and a done-signaled call while inflight must coalesce.
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.pojiaPanel(ctx, httptest.NewRequest(http.MethodGet, "/programs/fake/acme", nil), p, &programData{})
		}()
	}
	done := make(chan struct{})
	s.pojiaRefresh(ctx, p, done)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("inflight pojiaRefresh did not close done immediately")
	}
	wg.Wait()

	close(release)
	waitPojiaIdle(t, s, p.ID)

	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	cached, err := e.store.PojiaProfileFor(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cached.Profile != "fresh profile" {
		t.Fatalf("cached profile = %q, want %q", cached.Profile, "fresh profile")
	}
}

func TestPojiaRefreshCooldownOnFailure(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SavePojiaProfile(ctx, store.PojiaProfile{
		ProgramID: p.ID,
		Handle:    p.Handle,
		Profile:   "stale profile",
		Found:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.W.ExecContext(ctx, `UPDATE pojia_profiles SET fetched_at = ? WHERE program_id = ?`,
		time.Now().Add(-8*24*time.Hour).UTC().Format(time.RFC3339), p.ID); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var failUpstream atomic.Bool
	failUpstream.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if failUpstream.Load() {
			w.WriteHeader(525)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"content": []map[string]string{{"text": "recovered profile"}},
			},
		})
	}))
	t.Cleanup(srv.Close)

	s := &server{Deps: Deps{
		Log:      slog.New(slog.DiscardHandler),
		Store:    e.store,
		PojiaURL: srv.URL,
		PojiaKey: config.Secret("test-key"),
	}}

	// Background refresh fails with 525 -> sets cooldown.
	s.pojiaPanel(ctx, httptest.NewRequest(http.MethodGet, "/programs/fake/acme", nil), p, &programData{})
	waitPojiaIdle(t, s, p.ID)
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls after first failure = %d, want 1", got)
	}

	// Repeated stale visits during cooldown do not hit upstream.
	for range 5 {
		s.pojiaPanel(ctx, httptest.NewRequest(http.MethodGet, "/programs/fake/acme", nil), p, &programData{})
	}
	waitPojiaIdle(t, s, p.ID)
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls during cooldown = %d, want 1", got)
	}

	// An explicit done != nil refresh bypasses cooldown and clears it on success.
	failUpstream.Store(false)
	done := make(chan struct{})
	s.pojiaRefresh(ctx, p, done)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("explicit pojiaRefresh timed out")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls after explicit refresh = %d, want 2", got)
	}
	s.pojia.mu.Lock()
	_, onCooldown := s.pojia.cooldownUntil[p.ID]
	s.pojia.mu.Unlock()
	if onCooldown {
		t.Fatal("cooldown was not cleared after successful refresh")
	}
}
