package scheduler

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

type expiringSession struct {
	due   time.Time
	calls int
	stop  context.CancelFunc
}

func (s *expiringSession) NextSessionCheck() time.Time { return s.due }
func (s *expiringSession) KeepAlive(context.Context) error {
	s.calls++
	if s.stop != nil {
		s.stop()
	}
	return nil
}

func TestIdleSessionChecks(t *testing.T) {
	if keepAliveEvery != 24*time.Hour {
		t.Errorf("idle fallback = %s, want one day", keepAliveEvery)
	}
	t.Run("long cookie skips the fallback interval", func(t *testing.T) {
		s := &expiringSession{due: time.Now().Add(time.Hour)}
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		keepAlive(ctx, slog.New(slog.DiscardHandler), s, 3*time.Millisecond, func() bool { return true })
		if s.calls != 0 {
			t.Errorf("unexpired session got %d probes", s.calls)
		}
	})
	t.Run("an early deadline wins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
		defer cancel()
		s := &expiringSession{due: time.Now().Add(20 * time.Millisecond), stop: cancel}
		keepAlive(ctx, slog.New(slog.DiscardHandler), s, time.Hour, func() bool { return true })
		if s.calls != 1 {
			t.Errorf("expected one expiry check, got %d", s.calls)
		}
	})
	t.Run("stale deadline never spins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		defer cancel()
		s := &expiringSession{due: time.Now().Add(-time.Second)}
		keepAlive(ctx, slog.New(slog.DiscardHandler), s, time.Hour, func() bool { return true })
		if s.calls != 1 {
			t.Errorf("stale deadline got %d probes", s.calls)
		}
	})
}
