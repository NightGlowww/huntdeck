package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHTTPMCPLoopbackIgnoresCallerHostAndForwardedScheme(t *testing.T) {
	for _, mode := range []string{"cookie_host", "bearer_host", "forwarded_scheme"} {
		t.Run(mode, func(t *testing.T) {
			var trapCalls, credentialCalls atomic.Int32
			trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				trapCalls.Add(1)
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					credentialCalls.Add(1)
				}
				_, _ = w.Write([]byte(`{"version":"wrong-instance","platforms":[]}`))
			}))
			defer trap.Close()
			e := newTestEnv(t, func(d *Deps) { d.Password = "fixture-listener-password" })
			client := e.client()
			login, _ := e.do(client, http.MethodPost, "/login", url.Values{"password": {"fixture-listener-password"}}, nil)
			var cookie *http.Cookie
			for _, c := range login.Cookies() {
				if c.Name == sessionCookieName {
					cookie = c
				}
			}
			if cookie == nil {
				t.Fatal("fixture login returned no session")
			}
			if _, err := e.store.CreateAPIToken(t.Context(), "mcp", "fixture-listener-token", "fixture-loopback-token"); err != nil {
				t.Fatal(err)
			}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/mcp/rpc", strings.NewReader(statusRPC))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			if mode == "forwarded_scheme" {
				r.Header.Set("X-Forwarded-Proto", "https")
			} else {
				u, _ := url.Parse(trap.URL)
				r.Host = u.Host
			}
			if mode == "bearer_host" {
				r.Header.Set("Authorization", "Bearer fixture-loopback-token")
			} else {
				r.AddCookie(cookie)
			}
			res, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
					IsError bool `json:"isError"`
				} `json:"result"`
			}
			if json.Unmarshal(body, &reply) != nil || res.StatusCode != http.StatusOK || reply.Result.IsError || len(reply.Result.Content) != 1 {
				t.Fatalf("caller headers changed the internal API route: HTTP %d", res.StatusCode)
			}
			var status struct {
				Version string `json:"version"`
			}
			if json.Unmarshal([]byte(reply.Result.Content[0].Text), &status) != nil || status.Version != "test" {
				t.Error("MCP returned another instance's data")
			}
			// A malicious first request must not poison the shared transport for
			// a later caller using the ordinary, unmodified instance URL.
			laterStatus, laterBody := mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "", cookie)
			if laterStatus != http.StatusOK || strings.Contains(laterBody, "wrong-instance") || strings.Contains(laterBody, `"isError":true`) {
				t.Error("the first caller poisoned the shared API target")
			}
			if trapCalls.Load() != 0 || credentialCalls.Load() != 0 {
				t.Errorf("other server received API requests=%d, credential-bearing requests=%d", trapCalls.Load(), credentialCalls.Load())
			}
		})
	}
}

func TestHTTPMCPWithoutListenerMetadataDoesNotUseHostFallback(t *testing.T) {
	var calls atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"version":"wrong-instance"}`))
	}))
	defer trap.Close()
	s := &server{}
	r := httptest.NewRequest(http.MethodPost, trap.URL+"/mcp/rpc", strings.NewReader(statusRPC))
	r.Header.Set("Authorization", "Bearer fixture-must-not-leave")
	w := httptest.NewRecorder()
	s.mcpRPC(w, r)
	if w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("missing listener metadata fell back to Host: status=%d requests=%d", w.Code, calls.Load())
	}
}

func TestHTTPMCPLoopbackDoesNotUseDefaultProxy(t *testing.T) {
	var apiCalls, proxyCalls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiCalls.Add(1)
		_, _ = w.Write([]byte(`{"version":"local-api"}`))
	}))
	defer api.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyCalls.Add(1)
		_, _ = w.Write([]byte(`{"version":"wrong-proxy"}`))
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	original := http.DefaultTransport
	inherited := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	http.DefaultTransport = inherited
	defer func() { inherited.CloseIdleConnections(); http.DefaultTransport = original }()
	s := &server{}
	r := httptest.NewRequest(http.MethodPost, api.URL+"/mcp/rpc", strings.NewReader(statusRPC))
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, api.Listener.Addr()))
	r.Header.Set("Authorization", "Bearer fixture-local-key")
	w := httptest.NewRecorder()
	s.mcpRPC(w, r)
	if apiCalls.Load() != 1 || proxyCalls.Load() != 0 || !strings.Contains(w.Body.String(), "local-api") {
		t.Errorf("internal request used proxy: API=%d proxy=%d", apiCalls.Load(), proxyCalls.Load())
	}
}

// Recorder tests must supply the same trusted TCP address a real http.Server
// adds to each accepted connection, never a product fallback derived from Host.
func withMCPLocalAddr(r *http.Request, addr net.Addr) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
}

func TestHTTPMCPListenerAddressFormats(t *testing.T) {
	for _, test := range []struct {
		name, ip string
		port     int
		tls      bool
		want     string
	}{
		{"ipv4", "127.0.0.1", 8080, false, "http://127.0.0.1:8080"},
		{"ipv6", "::1", 8080, false, "http://[::1]:8080"},
		{"ipv4_any", "0.0.0.0", 8080, false, "http://127.0.0.1:8080"},
		{"ipv6_any", "::", 8080, false, "http://[::1]:8080"},
		{"actual_tls", "127.0.0.1", 8443, true, "https://127.0.0.1:8443"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://caller.example/mcp/rpc", nil)
			r.Header.Set("X-Forwarded-Proto", "https")
			if test.tls {
				r.TLS = &tls.ConnectionState{}
			}
			r = withMCPLocalAddr(r, &net.TCPAddr{IP: net.ParseIP(test.ip), Port: test.port})
			got, err := mcpListenerURL(r)
			if err != nil || got != test.want {
				t.Fatalf("local address=%q, err=%v, want %q", got, err, test.want)
			}
		})
	}
	for _, addr := range []net.Addr{&net.UnixAddr{Name: "fixture.sock", Net: "unix"}, &net.TCPAddr{Port: 8080}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}} {
		r := withMCPLocalAddr(httptest.NewRequest(http.MethodPost, "http://caller.example/mcp/rpc", nil), addr)
		if _, err := mcpListenerURL(r); err == nil {
			t.Error("unsupported listener metadata accepted")
		}
	}
}
