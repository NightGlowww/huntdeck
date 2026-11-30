package web

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
	"github.com/mdpsec/huntdeck/internal/version"
)

// One transport belongs to one running configuration. A settings restart
// creates a new server, while requests within that lifetime share budgets.
type mcpHTTPState struct {
	once   sync.Once
	server *mcpserver.Server
}

func (s *server) sharedMCP(r *http.Request) (*mcpserver.Server, error) {
	base, err := mcpListenerURL(r)
	if err != nil {
		return nil, err
	}
	s.mcp.once.Do(func() {
		s.mcp.server = mcpserver.New(base, "", version.Version, s.ReadOnly)
		// Internal requests must neither inherit environment proxies nor a
		// process-global transport replacement. Stdio retains its own explicit
		// external URL and ordinary client transport behavior.
		s.mcp.server.HTTP.Transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:          16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
		applyJev(s.mcp.server, s)
	})
	return s.mcp.server, nil
}

// The accepted TCP connection, not Host or forwarded headers, identifies this
// instance's listener. A wildcard listener is reached through its loopback
// address. Missing metadata is an error, never permission to contact a caller's
// chosen address with its (or a later caller's) access credentials.
func mcpListenerURL(r *http.Request) (string, error) {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || addr == nil || addr.IP.To16() == nil || addr.Port < 1 || addr.Port > 65535 {
		return "", errors.New("local TCP listener is unavailable")
	}
	ip := addr.IP
	if ip.IsUnspecified() {
		if ip.To4() != nil {
			ip = net.IPv4(127, 0, 0, 1)
		} else {
			ip = net.IPv6loopback
		}
	}
	host := ip.String()
	if addr.Zone != "" {
		host += "%" + addr.Zone
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(addr.Port))}).String(), nil
}

// mcpRPC is the streamable-HTTP MCP endpoint. The outer single access gate
// has already authenticated the bearer key or access session. Forward only that
// request's credential to the loopback API; the shared transport keeps budgets,
// not identities or a mutable last-caller token/cookie jar.
func (s *server) mcpRPC(w http.ResponseWriter, r *http.Request) {
	transport, err := s.sharedMCP(r)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"the local HuntDeck API address is unavailable"}}`))
		return
	}
	ctx := mcpserver.WithBearerToken(r.Context(), "")
	if header := r.Header.Get("Authorization"); strings.HasPrefix(header, "Bearer ") {
		ctx = mcpserver.WithBearerToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")))
	} else if cookie, err := r.Cookie(sessionCookieName); err == nil {
		ctx = mcpserver.WithSessionCookie(r.Context(), cookie.Value)
	}
	transport.HTTPHandler().ServeHTTP(w, r.WithContext(ctx))
}

// applyJev copies the decision model settings onto the shared server: the
// triage tool asks them, and a settings restart creates a fresh transport.
func applyJev(srv *mcpserver.Server, s *server) {
	srv.JevURL = s.JevURL
	srv.JevKey = s.JevKey.Reveal()
	srv.JevModel = s.JevModel
	srv.JevProxy = s.JevProxy
	srv.JevProvider = s.JevProvider
	srv.JevAccountID = s.JevAccountID
	srv.JevWorkspaceID = s.JevWorkspaceID
}
