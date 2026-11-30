package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const statusRPC = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_status","arguments":{}}}`

func mcpRequest(t *testing.T, client *http.Client, endpoint, body, authorization string, cookie *http.Cookie) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(data)
}

func TestHTTPMCPCookieAndAnonymousUseTheExistingGate(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.Password = "fixture-mcp-access-password" })
	client := e.client()
	status, _ := mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "", nil)
	if status != http.StatusSeeOther && status != http.StatusUnauthorized {
		t.Fatalf("anonymous MCP reached tools: %d", status)
	}
	login, _ := e.do(client, http.MethodPost, "/login", url.Values{"password": {"fixture-mcp-access-password"}, "next": {"/mcp"}}, nil)
	var session *http.Cookie
	for _, cookie := range login.Cookies() {
		if cookie.Name == sessionCookieName {
			session = cookie
		}
	}
	if session == nil {
		t.Fatal("fixture login returned no session")
	}
	status, body := mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "", session)
	if status != http.StatusOK || strings.Contains(body, `"isError":true`) || !strings.Contains(body, "platforms") {
		t.Fatalf("authenticated MCP cookie could not reach the API: HTTP %d", status)
	}
	status, body = mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "Basic ignored-fixture", session)
	if status != http.StatusOK || strings.Contains(body, `"isError":true`) {
		t.Fatal("an unrelated authorization scheme replaced the accepted session")
	}
	if _, err := e.store.CreateAPIToken(t.Context(), "mcp", "fixture", "fixture-mcp-token"); err != nil {
		t.Fatal(err)
	}
	status, body = mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "Bearer fixture-mcp-token", nil)
	if status != http.StatusOK || strings.Contains(body, `"isError":true`) {
		t.Fatalf("bearer MCP stopped working: HTTP %d", status)
	}
	status, body = mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "Bearer fixture-mcp-token", &http.Cookie{Name: sessionCookieName, Value: "invalid-session"})
	if status != http.StatusOK || strings.Contains(body, `"isError":true`) {
		t.Fatal("an invalid cookie replaced the accepted bearer credential")
	}
	status, _ = mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "Bearer invalid-fixture-token", session)
	if status != http.StatusUnauthorized {
		t.Fatalf("invalid bearer fell back to cookie: %d", status)
	}
	status, _ = mcpRequest(t, client, e.srv.URL+"/mcp/rpc", statusRPC, "", nil)
	if status != http.StatusSeeOther && status != http.StatusUnauthorized {
		t.Fatalf("anonymous inherited the previous session: %d", status)
	}
}

func TestHTTPMCPConcurrentRequestsKeepTheirOwnCredentials(t *testing.T) {
	type authEcho struct {
		Token, Session string
		Other          bool
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		echo := authEcho{Token: r.Header.Get("Authorization")}
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			echo.Session = cookie.Value
		}
		_, err := r.Cookie("platform_cookie")
		echo.Other = err == nil
		http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "must-not-persist", Path: "/"})
		_ = json.NewEncoder(w).Encode(echo)
	}))
	defer api.Close()
	s := &server{}
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, api.URL+"/mcp/rpc", strings.NewReader(statusRPC))
			want := authEcho{}
			switch i % 3 {
			case 0:
				want.Token = fmt.Sprintf("Bearer fixture-request-%d", i)
				r.Header.Set("Authorization", want.Token)
			case 1:
				want.Session = fmt.Sprintf("fixture-session-%d", i)
				r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: want.Session})
				r.AddCookie(&http.Cookie{Name: "platform_cookie", Value: "never-forward"})
			}
			r = withMCPLocalAddr(r, api.Listener.Addr())
			w := httptest.NewRecorder()
			s.mcpRPC(w, r)
			var reply struct {
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
					IsError bool `json:"isError"`
				} `json:"result"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 {
				errs <- fmt.Errorf("request %d did not reach its API", i)
				return
			}
			var got authEcho
			if json.Unmarshal([]byte(reply.Result.Content[0].Text), &got) != nil || got != want {
				errs <- fmt.Errorf("request %d borrowed another caller's credentials", i)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
