package ai

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// An opaque caller transport also owns its lifecycle; the application may
// neither replace it nor close its idle connections after a call.
type proxyPolicyTransport struct {
	base   http.RoundTripper
	closed atomic.Int32
}

func (p *proxyPolicyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return p.base.RoundTrip(r)
}
func (p *proxyPolicyTransport) CloseIdleConnections() { p.closed.Add(1) }

func TestApplicationProxyPolicyDefaultDirectAndInjectedPreserved(t *testing.T) {
	endpoint := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}]}`, name)
		}))
	}
	origin := endpoint("direct")
	defer origin.Close()
	inheritedProxy := endpoint("inherited")
	defer inheritedProxy.Close()
	callerProxy := endpoint("caller")
	defer callerProxy.Close()
	inheritedURL, _ := url.Parse(inheritedProxy.URL)
	callerURL, _ := url.Parse(callerProxy.URL)
	original := http.DefaultTransport
	inherited := original.(*http.Transport).Clone()
	inherited.Proxy = http.ProxyURL(inheritedURL)
	http.DefaultTransport = inherited
	defer func() { inherited.CloseIdleConnections(); http.DefaultTransport = original }()
	call := func(t *testing.T, c *Client, want string) {
		t.Helper()
		got, err := c.Complete(context.Background(), "fixture", "fixture", 1)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("route=%q want=%q", got, want)
		}
	}
	transport := original.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(callerURL)
	defer transport.CloseIdleConnections()
	owned := &proxyPolicyTransport{base: transport}
	caller := &http.Client{Transport: owned, Timeout: 3 * time.Second}
	c := &Client{BaseURL: origin.URL, Model: "fixture", HTTP: caller}
	t.Run("injected client", func(t *testing.T) {
		call(t, c, "caller")
		if c.HTTP != caller || caller.Transport != owned || caller.Timeout != 3*time.Second || owned.closed.Load() != 0 {
			t.Fatal("injected client was rewritten")
		}
	})
	c.HTTP = nil
	t.Run("default after clearing", func(t *testing.T) { call(t, c, "direct") })
	t.Run("concurrent default calls", func(t *testing.T) {
		results := make(chan error, 8)
		for i := 0; i < 8; i++ {
			go func() {
				got, err := c.Complete(context.Background(), "fixture", "fixture", 1)
				if err == nil && got != "direct" {
					err = fmt.Errorf("route=%q, want direct", got)
				}
				results <- err
			}()
		}
		for i := 0; i < 8; i++ {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if c.HTTP != nil {
			t.Fatal("default client was written into the caller's injection slot")
		}
	})
	c.HTTP = &http.Client{Timeout: 2 * time.Second}
	t.Run("global remains caller owned", func(t *testing.T) {
		call(t, c, "inherited")
		if http.DefaultTransport != inherited || c.HTTP.Transport != nil {
			t.Fatal("global transport changed")
		}
	})
}
