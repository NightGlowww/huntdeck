package yeswehack

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestInvitesListProgramsCacheAndAccept(t *testing.T) {
	var (
		mu          sync.Mutex
		invHits     int
		acceptPath  string
		acceptedIDs = map[string]bool{}
		now         = t0
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer tok-test" {
			http.Error(w, `{"code":401}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/programs":
			_, _ = w.Write([]byte(`{"pagination":{"page":1,"nb_pages":1,"nb_results":1},"items":[{"slug":"acme-public","title":"Acme Public","public":true,"bounty":true}]}`))
		case "/user/invitations":
			mu.Lock()
			invHits++
			accepted := acceptedIDs["42"]
			mu.Unlock()
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`{"pagination":{"page":2,"nb_pages":2},"items":[{"id":"inv-str-2","type":"program_hunter","status":"pending","sent_at":"2026-11-28T09:00:00Z","bounty_value":1500,"program":{"slug":"beta-priv","title":"Beta Priv","public":false,"bounty":true}}]}`))
				return
			}
			items := `[`
			if !accepted {
				items += `{"id":42,"type":"program_hunter","status":"pending","sent_at":"2026-11-29T10:00:00Z","program":{"slug":"acme-private","title":"Acme Private","public":false,"bounty":true,"bounty_reward_min":100,"bounty_reward_max":3000}},`
			}
			items += `{"id":77,"type":"business_unit_member","status":"pending","created_at":"2026-11-29T10:00:00Z","program":{"slug":"org-only","title":"Org Only"}},`
			items += `{"id":88,"type":"report_collaborator","status":"pending","created_at":"2026-11-29T10:00:00Z","program":{"slug":"collab-only","title":"Collab Only"}}`
			items += `]`
			_, _ = w.Write([]byte(`{"pagination":{"page":1,"nb_pages":2},"items":` + items + `}`))
		case "/user/invitations/42/accept":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			mu.Lock()
			acceptPath = r.URL.Path
			acceptedIDs["42"] = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(Options{
		Token:   "tok-test",
		BaseURL: srv.URL,
		HTTP:    httpclient.New(httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1}),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !listing.Complete || len(listing.Programs) != 3 {
		t.Fatalf("programs = %d (complete=%v), want 3 (public + 2 invited)", len(listing.Programs), listing.Complete)
	}
	if listing.Programs[1].Handle != "acme-private" || !listing.Programs[1].Private || listing.Programs[1].Currency != "EUR" {
		t.Fatalf("invited program[1] = %+v", listing.Programs[1])
	}
	if listing.Programs[2].Handle != "beta-priv" || listing.Programs[2].BountyMax == nil || *listing.Programs[2].BountyMax != 1500 {
		t.Fatalf("invited program[2] = %+v", listing.Programs[2])
	}

	// ListInvites right after ListPrograms must reuse the fresh cache.
	invites, err := c.ListInvites(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	hitsAfterList := invHits
	mu.Unlock()
	if hitsAfterList != 2 { // page 1 + page 2 once
		t.Fatalf("/user/invitations hits = %d, want 2 (cached)", hitsAfterList)
	}
	if len(invites) != 2 || invites[0].Handle != "acme-private" || invites[0].InvitedAt.IsZero() {
		t.Fatalf("invites = %+v", invites)
	}

	if err := c.AcceptInvite(context.Background(), "acme-private"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotAccept := acceptPath
	mu.Unlock()
	if gotAccept != "/user/invitations/42/accept" {
		t.Fatalf("acceptPath = %q", gotAccept)
	}

	// Missing invitation errors cleanly.
	if err := c.AcceptInvite(context.Background(), "missing-prog"); err == nil {
		t.Fatal("AcceptInvite(missing) error = nil, want error")
	}

	// Cache invalidated on AcceptInvite: next ListInvites re-fetches and sees 1 remaining invite.
	invitesAfter, err := c.ListInvites(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(invitesAfter) != 1 || invitesAfter[0].Handle != "beta-priv" {
		t.Fatalf("invites after accept = %+v, want [beta-priv]", invitesAfter)
	}
}

func TestInvitesRequireAuthAndPublicListUnaffected(t *testing.T) {
	f := newFake(t)
	c := f.client(t, Options{})

	if _, err := c.ListInvites(context.Background()); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("ListInvites unauthed err = %v, want ErrNoWebLogin", err)
	}
	if err := c.AcceptInvite(context.Background(), "acme-private"); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("AcceptInvite unauthed err = %v, want ErrNoWebLogin", err)
	}
	l, err := c.ListPrograms(context.Background())
	if err != nil || !l.Complete {
		t.Fatalf("public ListPrograms complete=%v err=%v", l.Complete, err)
	}
	f.mu.Lock()
	invCalls := f.hits["/user/invitations"]
	f.mu.Unlock()
	if invCalls != 0 {
		t.Fatalf("/user/invitations hits = %d in public mode, want 0", invCalls)
	}
}
