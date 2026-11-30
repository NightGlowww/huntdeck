package web

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type accountReturnKey struct{}

// Configuration return links restore a read-only feature view. They never
// authorize an action or replace the scanner's separately reviewed targets.
func safeAccountReturn(raw string) string {
	if len(raw) > 4096 {
		return ""
	}
	if back := safeDecisionReturn(raw); back != "" {
		return back
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || strings.ContainsAny(raw, "\\\r\n\x00") ||
		path.Clean(u.Path) != u.Path || strings.ContainsAny(u.Path, "\\\r\n\x00") {
		return ""
	}
	if u.Path != "/scan" && u.Path != "/llm" && u.Path != "/pojia" {
		return ""
	}
	return u.String()
}

func accountReturn(r *http.Request) string {
	raw := r.URL.Query().Get("from")
	if r.Method == http.MethodPost {
		raw = r.PostFormValue("from")
	}
	return safeAccountReturn(raw)
}

func accountReturnFromContext(ctx context.Context) string {
	back, _ := ctx.Value(accountReturnKey{}).(string)
	return back
}

func accountsURLWithReturn(group, message, back string) string {
	if message != "" && safeAccountReturn(back) == "" {
		return accountsURL(group, message)
	}
	u, _ := url.Parse(accountsURL(group, message))
	q := u.Query()
	if message == "" {
		q.Del("msg")
	}
	if target := safeAccountReturn(back); target != "" {
		q.Set("from", target)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func actionWithAccountReturn(target, back string) string {
	if target == "" || safeAccountReturn(back) == "" {
		return target
	}
	u, err := url.Parse(target)
	if err != nil || u.IsAbs() || u.Host != "" || u.Path != "/settings" {
		return target
	}
	q := u.Query()
	q.Set("from", back)
	u.RawQuery = q.Encode()
	return u.String()
}
