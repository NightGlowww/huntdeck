package inspectiv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestIncompleteReportPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/user":
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/accounts/profile/":
			_, _ = w.Write(readFixture(t, "profile.json"))
		case "/transactions/list/", "/transactions/researcher-pending/":
			_, _ = w.Write([]byte(`{"results":[]}`))
		case "/submissions/list/":
			_, _ = w.Write([]byte(`{"count":1,"total_pages":2,"results":[]}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})
	complete, err := c.FetchReports(t.Context(), nil, 0, func(context.Context, []platform.Report) error { return nil })
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}

func TestIncompleteTransactionsPreservePayments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/user":
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/accounts/profile/":
			_, _ = w.Write(readFixture(t, "profile.json"))
		case "/transactions/list/":
			if r.URL.Query().Get("page") == "1" {
				_, _ = w.Write([]byte(`{"total_pages":2,"results":[{"uuid":"sample-entry"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"total_pages":2,"results":[]}`))
		case "/transactions/researcher-pending/":
			_, _ = w.Write([]byte(`{"results":[]}`))
		case "/submissions/list/":
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write(readFixture(t, "submissions_p2.json"))
			} else {
				_, _ = w.Write(readFixture(t, "submissions_p1.json"))
			}
		default:
			t.Error("unexpected call")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})
	var read, known int
	complete, err := c.FetchReports(t.Context(), nil, 0, func(_ context.Context, batch []platform.Report) error {
		read += len(batch)
		for _, r := range batch {
			if r.PaymentsKnown {
				known++
			}
		}
		return nil
	})
	if !complete || err == nil || read == 0 || known != 0 {
		t.Fatalf("listing complete %v, warning %v, rows %d, authoritative payments %d", complete, err != nil, read, known)
	}
}
