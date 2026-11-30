package setup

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

func TestApplicationProxyPolicyCloudflareDefaultAndInjected(t *testing.T) {
	endpoint := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"route":%q}}`, name)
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
	call := func(t *testing.T, c *cloudflare, want string) {
		t.Helper()
		var out struct {
			Route string `json:"route"`
		}
		if err := c.call(context.Background(), http.MethodGet, "/fixture", nil, &out, "fixture", "fixture"); err != nil {
			t.Fatal(err)
		}
		if out.Route != want {
			t.Fatalf("route=%q want=%q", out.Route, want)
		}
	}
	t.Run("default client", func(t *testing.T) { call(t, newCloudflare(origin.URL, "fixture-key", nil), "direct") })
	caller := httpclient.New(httpclient.Options{Proxy: callerURL, MaxAttempts: 1, Timeout: 2 * time.Second})
	t.Run("injected client", func(t *testing.T) {
		c := newCloudflare(origin.URL, "fixture-key", caller)
		call(t, c, "caller")
		if c.http != caller {
			t.Fatal("injected Cloudflare client was replaced")
		}
	})
}
