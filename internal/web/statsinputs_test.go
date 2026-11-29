package web

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// These compare every input, including visibility, rather than only the
// rendered totals: accidentally dropping a series must not make Stats faster.
func TestStatsInputsMatchSerialReads(t *testing.T) {
	e := newTestEnv(t)
	e.db.R.SetMaxOpenConns(4)
	now := e.store.Now()
	for _, visibility := range []string{"", "public", "private"} {
		t.Run("visibility="+visibility, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			want := statsInputs{Start: statsStart(now), Days: map[string]map[string][]store.ProgramDay{}}
			var err error
			want.Overviews, err = e.store.PlatformOverviews(ctx, now, want.Start, overviewMonths, "", visibility)
			if err != nil {
				t.Fatal(err)
			}
			want.Items, _, err = e.store.Programs(ctx, store.ProgramFilter{State: "open", Ignored: "include", Visibility: visibility, Limit: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			for _, col := range statsDays {
				want.Days[col], err = e.store.PlatformDays(ctx, col, now.AddDate(-1, 0, 0), "", visibility)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := readStatsInputs(ctx, e.store, now, visibility)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("concurrent inputs differ from serial reads")
			}
			if len(got.Overviews) == 0 || len(got.Items) == 0 || len(got.Days) != len(statsDays) {
				t.Fatal("fixture did not exercise every input")
			}
			if visibility != "" {
				for _, item := range got.Items {
					if item.Private != (visibility == "private") {
						t.Fatal("program visibility leaked into another view")
					}
				}
			}
		})
	}
}

// Simultaneous visibility views are different memo keys. Exercise the actual
// store at the minimum pool size, including Memo's permanently held connection.
func TestStatsInputsMinimumReaderPool(t *testing.T) {
	e := newTestEnv(t)
	e.db.R.SetMaxOpenConns(4)
	s := &server{Deps: Deps{Store: e.store}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 3)
	for _, visibility := range []string{"", "public", "private"} {
		go func() { _, err := s.statsInputs(ctx, visibility); done <- err }()
	}
	for range 3 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("concurrent Stats views exhausted the minimum reader pool")
		}
	}
}

// faultStatsReader forces one real worker to fail while the other is blocked
// in a context-aware read. Returning before the blocked read finishes, losing
// its cause, or serialising the workers all break this fixture.
type faultStatsReader struct {
	fail    string
	cause   error
	started chan struct{}
	active  atomic.Int32
	maximum atomic.Int32
}

func (r *faultStatsReader) enter() func() {
	n := r.active.Add(1)
	for old := r.maximum.Load(); n > old && !r.maximum.CompareAndSwap(old, n); old = r.maximum.Load() {
	}
	return func() { r.active.Add(-1) }
}

func (r *faultStatsReader) PlatformOverviews(ctx context.Context, _, _ time.Time, _ int, _, _ string) ([]store.PlatformOverview, error) {
	defer r.enter()()
	close(r.started)
	if r.fail == "overview" {
		return nil, r.cause
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (r *faultStatsReader) Programs(ctx context.Context, _ store.ProgramFilter) ([]store.ProgramListItem, int, error) {
	defer r.enter()()
	select {
	case <-r.started:
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	if r.fail == "programs" {
		return nil, 0, r.cause
	}
	if r.fail == "overview" || r.fail == "deadline" || r.fail == "cancel" {
		<-ctx.Done()
		return nil, 0, ctx.Err()
	}
	return nil, 0, nil
}

func (r *faultStatsReader) PlatformStatsDays(_ context.Context, _ time.Time, _, _ string) (map[string]map[string][]store.ProgramDay, error) {
	defer r.enter()()
	if r.fail == "days" {
		return nil, r.cause
	}
	return nil, nil
}

func TestStatsInputsCancelSiblingOnFailure(t *testing.T) {
	for _, stage := range []string{"overview", "programs", "days"} {
		t.Run(stage, func(t *testing.T) {
			cause := errors.New("unreadable stats fixture")
			reader := &faultStatsReader{fail: stage, cause: cause, started: make(chan struct{})}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := readStatsInputs(ctx, reader, time.Now().UTC(), "private")
			if !errors.Is(err, cause) {
				t.Fatalf("lost original failure: %v", err)
			}
			if reader.active.Load() != 0 {
				t.Fatal("returned before sibling read stopped")
			}
			if reader.maximum.Load() > 2 {
				t.Fatal("more than two reads ran concurrently")
			}
		})
	}
}

func TestStatsInputsHonorsCancellation(t *testing.T) {
	for _, mode := range []string{"deadline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			reader := &faultStatsReader{fail: mode, started: make(chan struct{})}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			want := context.DeadlineExceeded
			if mode == "cancel" {
				want = context.Canceled
				go func() { <-reader.started; cancel() }()
			}
			_, err := readStatsInputs(ctx, reader, time.Now().UTC(), "")
			if !errors.Is(err, want) {
				t.Fatalf("cancellation = %v, want %v", err, want)
			}
			if reader.active.Load() != 0 {
				t.Fatal("returned before cancelled reads stopped")
			}
		})
	}
}

// A real query failure must produce an error page, then recover when its input
// is readable again. A failed or partial Stats result must never enter the memo.
func TestStatsInputsSQLFailureRecovers(t *testing.T) {
	e := newTestEnv(t)
	e.db.R.SetMaxOpenConns(4)
	ctx := context.Background()
	if _, err := e.db.W.ExecContext(ctx, `ALTER TABLE program_public_stats RENAME TO stats_inputs_unavailable`); err != nil {
		t.Fatal(err)
	}
	res, _ := e.do(e.client(), "GET", "/stats", nil, nil)
	if res.StatusCode != 500 {
		t.Fatalf("unreadable Stats returned %d, want 500", res.StatusCode)
	}
	if _, err := e.db.W.ExecContext(ctx, `ALTER TABLE stats_inputs_unavailable RENAME TO program_public_stats`); err != nil {
		t.Fatal(err)
	}
	res, _ = e.do(e.client(), "GET", "/stats", nil, nil)
	if res.StatusCode != 200 {
		t.Fatalf("repaired Stats returned %d, want 200", res.StatusCode)
	}
}
