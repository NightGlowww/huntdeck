package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentTransportCredentialsDoNotUseOrChangeSharedJar(t *testing.T) {
	type credentials struct {
		Authorization, Session string
		Other                  bool
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := ""
		if cookie, err := r.Cookie("hd_session"); err == nil {
			value = cookie.Value
		}
		_, other := r.Cookie("unrelated")
		http.SetCookie(w, &http.Cookie{Name: "hd_session", Value: "response-poison", Path: "/"})
		_ = json.NewEncoder(w).Encode(credentials{r.Header.Get("Authorization"), value, other == nil})
	}))
	defer api.Close()
	s := New(api.URL, "fixture-password", "fixture", false)
	s.Token = "stdio-token"
	base, _ := url.Parse(api.URL)
	s.jar.SetCookies(base, []*http.Cookie{{Name: "hd_session", Value: "stdio-session", Path: "/"}, {Name: "unrelated", Value: "never-forward", Path: "/"}})
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := WithBearerToken(t.Context(), "")
			want := credentials{}
			switch i % 3 {
			case 0:
				want.Authorization = fmt.Sprintf("Bearer token-%d", i)
				ctx = WithBearerToken(t.Context(), fmt.Sprintf("token-%d", i))
			case 1:
				want.Session = fmt.Sprintf("session-%d", i)
				ctx = WithSessionCookie(t.Context(), want.Session)
			}
			body, err := s.get(ctx, "/", nil)
			var got credentials
			if err != nil || json.Unmarshal([]byte(body), &got) != nil || got != want {
				errs <- fmt.Errorf("request %d inherited another request or stdio credential", i)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if s.Token != "stdio-token" {
		t.Error("HTTP callers changed the default stdio token")
	}
	for _, cookie := range s.jar.Cookies(base) {
		if cookie.Name == "hd_session" && cookie.Value != "stdio-session" {
			t.Error("a scoped response poisoned the shared cookie jar")
		}
	}
}

func TestBoundCredentialsNeverFallBackToPasswordLogin(t *testing.T) {
	var logins atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			logins.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "hd_session", Value: "fallback-session", Path: "/"})
			w.WriteHeader(303)
			return
		}
		http.Error(w, "refused", http.StatusUnauthorized)
	}))
	defer api.Close()
	s := New(api.URL, "configured-fallback-password", "fixture", false)
	for _, ctx := range []struct {
		name   string
		cookie bool
	}{{"anonymous", false}, {"cookie", true}} {
		t.Run(ctx.name, func(t *testing.T) {
			bound := WithBearerToken(t.Context(), "")
			if ctx.cookie {
				bound = WithSessionCookie(t.Context(), "refused-session")
			}
			if _, err := s.get(bound, "/private", nil); !errors.Is(err, errUnauthorized) {
				t.Fatalf("refused credential: %v", err)
			}
		})
	}
	if logins.Load() != 0 {
		t.Fatalf("scoped credentials triggered %d password logins", logins.Load())
	}
}
