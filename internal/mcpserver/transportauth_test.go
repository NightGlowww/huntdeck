package mcpserver

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestRequestBearerTokensStayWithConcurrentCalls(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Authorization")))
	}))
	defer api.Close()
	s := New(api.URL, "", "fixture", false)
	s.Token = "stdio-fixture"
	var wg sync.WaitGroup
	errs := make(chan error, 24)
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token := fmt.Sprintf("request-fixture-%d", i)
			body, err := s.get(WithBearerToken(t.Context(), token), "/", nil)
			if err != nil || body != "Bearer "+token {
				errs <- fmt.Errorf("request %d used another call's credential", i)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"stdio default", t.Context(), "Bearer stdio-fixture"},
		{"explicit anonymous", WithBearerToken(t.Context(), ""), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.get(tc.ctx, "/", nil)
			if err != nil || got != tc.want {
				t.Fatal("request credential isolation failed")
			}
		})
	}
}
