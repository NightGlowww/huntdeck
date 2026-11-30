package notify

import (
	"context"
	"log/slog"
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
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(name)) }))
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
	call := func(t *testing.T, n *Notifier, want string) {
		t.Helper()
		body, err := n.post(context.Background(), origin.URL, []byte(`{"fixture":true}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("route=%q want=%q", body, want)
		}
	}
	transport := original.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(callerURL)
	defer transport.CloseIdleConnections()
	owned := &proxyPolicyTransport{base: transport}
	caller := &http.Client{Transport: owned, Timeout: 3 * time.Second}
	n := New(nil, slog.New(slog.DiscardHandler), "UTC")
	n.Client = caller
	t.Run("injected client", func(t *testing.T) {
		call(t, n, "caller")
		if n.Client != caller || caller.Transport != owned || caller.Timeout != 3*time.Second || owned.closed.Load() != 0 {
			t.Fatal("injected client was rewritten")
		}
	})
	direct := New(nil, slog.New(slog.DiscardHandler), "UTC")
	defer direct.Client.CloseIdleConnections()
	t.Run("default client", func(t *testing.T) { call(t, direct, "direct") })
	n.Client = &http.Client{Timeout: 2 * time.Second}
	t.Run("global remains unchanged", func(t *testing.T) {
		call(t, n, "inherited")
		if http.DefaultTransport != inherited || n.Client.Transport != nil {
			t.Fatal("global transport changed")
		}
	})
}
