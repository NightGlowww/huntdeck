package huntmail

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
)

func TestApplicationProxyPolicyDefaultExplicitAndInjected(t *testing.T) {
	endpoint := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprintf(w, `{"version":%q}`, name) }))
	}
	origin := endpoint("direct")
	defer origin.Close()
	inheritedProxy := endpoint("inherited")
	defer inheritedProxy.Close()
	applicationProxy := endpoint("application")
	defer applicationProxy.Close()
	callerProxy := endpoint("caller")
	defer callerProxy.Close()
	inheritedURL, _ := url.Parse(inheritedProxy.URL)
	applicationURL, _ := url.Parse(applicationProxy.URL)
	callerURL, _ := url.Parse(callerProxy.URL)
	original := http.DefaultTransport
	inherited := original.(*http.Transport).Clone()
	inherited.Proxy = http.ProxyURL(inheritedURL)
	http.DefaultTransport = inherited
	defer func() { inherited.CloseIdleConnections(); http.DefaultTransport = original }()
	call := func(t *testing.T, o Options, want string) *Client {
		t.Helper()
		o.URL = origin.URL + "/fixture"
		o.Key = "fixture-key"
		c, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		stats, err := c.Stats(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if stats.Version != want {
			t.Fatalf("route=%q want=%q", stats.Version, want)
		}
		return c
	}
	t.Run("explicit application proxy", func(t *testing.T) { call(t, Options{Proxy: applicationURL}, "application") })
	t.Run("cleared application proxy", func(t *testing.T) { call(t, Options{}, "direct") })
	caller := httpclient.New(httpclient.Options{Proxy: callerURL, MaxAttempts: 1, Timeout: 2 * time.Second})
	t.Run("injected client wins", func(t *testing.T) {
		c := call(t, Options{HTTP: caller, Proxy: applicationURL}, "caller")
		if c.http != caller {
			t.Fatal("injected HuntMail client was replaced")
		}
	})
}
