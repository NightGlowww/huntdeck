package httpclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestApplicationProxyPolicyClearedProxyIsDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("direct")) }))
	defer origin.Close()
	inheritedProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("inherited")) }))
	defer inheritedProxy.Close()
	applicationProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			t.Error("proxy did not receive the original absolute URL")
		}
		_, _ = w.Write([]byte("application"))
	}))
	defer applicationProxy.Close()
	inheritedURL, _ := url.Parse(inheritedProxy.URL)
	applicationURL, _ := url.Parse(applicationProxy.URL)
	original := http.DefaultTransport
	inherited := original.(*http.Transport).Clone()
	inherited.Proxy = http.ProxyURL(inheritedURL)
	http.DefaultTransport = inherited
	defer func() { inherited.CloseIdleConnections(); http.DefaultTransport = original }()
	for _, test := range []struct {
		name  string
		proxy *url.URL
		want  string
	}{{"explicit application proxy", applicationURL, "application"}, {"cleared application proxy", nil, "direct"}} {
		t.Run(test.name, func(t *testing.T) {
			c := New(Options{Proxy: test.proxy, MaxAttempts: 1, Timeout: 2 * time.Second})
			defer c.hc.CloseIdleConnections()
			res, err := get(t, c, origin.URL)
			if err != nil {
				t.Fatal(err)
			}
			if string(res.Body) != test.want {
				t.Fatalf("route=%q want=%q", res.Body, test.want)
			}
		})
	}
	// This control still takes the inherited route: only the application's
	// private clone may be changed, never the global transport itself.
	control := &http.Client{Transport: inherited, Timeout: 2 * time.Second}
	res, err := control.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "inherited" || http.DefaultTransport != inherited {
		t.Fatal("application construction changed the global transport")
	}
}
