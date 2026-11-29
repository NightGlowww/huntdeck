package web

import (
	"net/url"
	"path"
	"strings"
)

// A return link restores a decision, never an arbitrary external destination.
func safeDecisionReturn(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || strings.ContainsAny(raw, "\\\r\n\x00") {
		return ""
	}
	if path.Clean(u.Path) != u.Path || strings.ContainsAny(u.Path, "\\\r\n\x00") {
		return ""
	}
	if u.Path != "/" && u.Path != "/queue" && !strings.HasPrefix(u.Path, "/programs/") {
		return ""
	}
	return u.String()
}

func decisionURL(path string, values url.Values, from string) string {
	if back := safeDecisionReturn(from); back != "" {
		values.Set("from", back)
	}
	if query := values.Encode(); query != "" {
		return path + "?" + query
	}
	return path
}
