package yeswehack

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestYWHTestCredentialsLifecycle(t *testing.T) {
	var (
		mu      sync.Mutex
		claimed bool
		empty   bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer tok-creds" {
			http.Error(w, `{"code":401}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/programs/acme-bounty/credential-pools":
			mu.Lock()
			isClaimed := claimed
			mu.Unlock()
			rem := 3
			if isClaimed {
				rem = 2
			}
			_, _ = w.Write([]byte(`{"items":[
				{"slug":"pool-app","name":"Web App","description":"Use VPN first","type":"classic","status":"A","remaining_credential_number":` + string(rune('0'+rem)) + `,"counters":{"credentials":5,"credentials_available":` + string(rune('0'+rem)) + `}},
				{"slug":"pool-admin","name":"Admin","type":"classic","status":"A","remaining_credential_number":0},
				{"slug":"pool-email","name":"SSO Alias","type":"email","status":"A","remaining_credential_number":1}
			]}`))
		case "/programs/acme-bounty/hunter/credentials":
			mu.Lock()
			isClaimed := claimed
			mu.Unlock()
			creds := `{"id":10,"status":"R","username":"old_user","revoked_at":"2026-11-20T00:00:00Z","credential_pool":{"slug":"pool-old","name":"Legacy Pool"}}`
			if isClaimed {
				creds = `{"id":11,"status":"A","username":"qa_alice","password":"pw-example-1","details":"role: basic","assigned_at":"2026-12-01T08:00:00Z","credential_pool":{"slug":"pool-app","name":"Web App"}},` + creds
			}
			reqs := `{"id":99,"created_at":"2026-12-01T07:00:00Z","status":"REQ","credential_pool":{"slug":"pool-email","name":"SSO Alias"}}`
			_, _ = w.Write([]byte(`{"credentials":[` + creds + `],"credential_requests":[` + reqs + `]}`))
		case "/programs/acme-bounty/hunter/ask-credentials/pool-app/classic":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			mu.Lock()
			isEmpty := empty
			if !isEmpty {
				claimed = true
			}
			mu.Unlock()
			if isEmpty {
				http.Error(w, `{"code":400,"message":"no credentials left"}`, http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case "/programs/missing-prog/credential-pools", "/programs/missing-prog":
			http.NotFound(w, r)
		case "/programs/no-pools/credential-pools":
			http.NotFound(w, r)
		case "/programs/no-pools":
			_, _ = w.Write([]byte(`{"slug":"no-pools"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(Options{
		Token:   "tok-creds",
		BaseURL: srv.URL,
		HTTP:    httpclient.New(httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1}),
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := c.TestCredentials(context.Background(), "acme-bounty", []string{"pool-old"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("TestCredentials count = %d, want 4", len(got))
	}
	if got[0].ScopeID != "pool-app" || !got[0].Offered || got[0].Available == nil || *got[0].Available != 3 || got[0].Instructions != "Use VPN first" {
		t.Fatalf("pool-app = %+v", got[0])
	}
	if !got[2].Asked || got[2].AskedAt == nil {
		t.Fatalf("pool-email pending request = %+v", got[2])
	}
	if got[3].ScopeID != "pool-old" || !got[3].Held || !got[3].Revoked || got[3].Offered {
		t.Fatalf("pool-old revoked = %+v", got[3])
	}

	// Claim a classic credential.
	claimedEntry, err := c.ClaimTestCredential(context.Background(), "acme-bounty", "pool-app")
	if err != nil {
		t.Fatal(err)
	}
	if !claimedEntry.Held || claimedEntry.Values["username"] != "qa_alice" || claimedEntry.Values["password"] != "pw-example-1" {
		t.Fatalf("claimedEntry = %+v", claimedEntry)
	}

	// Claim from pool with 0 available returns ErrNoneLeft.
	if _, err := c.ClaimTestCredential(context.Background(), "acme-bounty", "pool-admin"); !errors.Is(err, platform.ErrNoneLeft) {
		t.Fatalf("empty pool err = %v, want ErrNoneLeft", err)
	}

	// Claim unknown pool returns ErrNotOffered.
	if _, err := c.ClaimTestCredential(context.Background(), "acme-bounty", "unknown-pool"); !errors.Is(err, platform.ErrNotOffered) {
		t.Fatalf("unknown pool err = %v, want ErrNotOffered", err)
	}

	// Program not found returns ErrProgramNotFound; existing program without pools returns nil.
	if _, err := c.TestCredentials(context.Background(), "missing-prog", nil); !errors.Is(err, platform.ErrProgramNotFound) {
		t.Fatalf("missing program err = %v, want ErrProgramNotFound", err)
	}
	if none, err := c.TestCredentials(context.Background(), "no-pools", nil); err != nil || len(none) != 0 {
		t.Fatalf("no-pools = (%+v, %v), want empty nil", none, err)
	}

	// Server returning 400 on claim maps to ErrNoneLeft.
	mu.Lock()
	empty = true
	mu.Unlock()
	if _, err := c.ClaimTestCredential(context.Background(), "acme-bounty", "pool-app"); !errors.Is(err, platform.ErrNoneLeft) {
		t.Fatalf("400 claim err = %v, want ErrNoneLeft", err)
	}
}

func TestYWHTestCredentialsRequireAuth(t *testing.T) {
	f := newFake(t)
	c := f.client(t, Options{})
	if _, err := c.TestCredentials(context.Background(), "acme-bug-bounty", nil); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("TestCredentials unauthed err = %v, want ErrNoWebLogin", err)
	}
	if _, err := c.ClaimTestCredential(context.Background(), "acme-bug-bounty", "pool"); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("ClaimTestCredential unauthed err = %v, want ErrNoWebLogin", err)
	}
}
