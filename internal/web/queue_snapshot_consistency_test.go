package web

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// Real requests and real atomic rebuilds overlap. A request's page fits the
// entire tiny fixture, so a count that differs from its rows cannot be explained
// by pagination. Assert that the writer actually committed, not just that a
// quiet response happened to be consistent.
func TestQueueAPIConcurrentRebuildsKeepOneReadView(t *testing.T) {
	e := newTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.store.RefreshHuntQueue(ctx, e.store.Now()); err != nil {
		t.Fatal(err)
	}
	program, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	const iterations = 24
	ticks := make(chan struct{}, iterations)
	done := make(chan error, 1)
	var commits atomic.Int32
	go func() {
		for i := 0; i < iterations; i++ {
			select {
			case <-ticks:
			case <-ctx.Done():
				done <- ctx.Err()
				return
			}
			if err := e.store.SetIgnored(ctx, program.ID, i%2 == 0); err != nil {
				done <- err
				return
			}
			if err := e.store.RefreshHuntQueue(ctx, e.store.Now()); err != nil {
				done <- err
				return
			}
			commits.Add(1)
		}
		done <- nil
	}()
	client := e.client()
	client.Timeout = 3 * time.Second
	requests := 0
	for requests < 80 || commits.Load() < iterations {
		if requests < iterations {
			ticks <- struct{}{}
		}
		res, body := e.do(client, http.MethodGet, "/api/v1/queue?limit=100&explain=1", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("request failed: %d %.120s", res.StatusCode, body)
		}
		var out apiQueueJSON
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if out.Total != len(out.Rows) || out.HasMore {
			t.Fatalf("mixed response during rebuild: total=%d rows=%d has_more=%v", out.Total, len(out.Rows), out.HasMore)
		}
		requests++
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		if requests > 1000 {
			t.Fatal("writer did not make progress while requests were running")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if commits.Load() != iterations {
		t.Fatal("concurrency fixture did not actually rebuild the queue")
	}
	t.Logf("%d real HTTP responses remained consistent across %d committed rebuilds", requests, commits.Load())
}
