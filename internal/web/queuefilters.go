package web

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/store"
)

// queueFilterFromQuery keeps the API and page on the same selection. Values are
// bound by the store; invalid filters must not silently broaden the result.
func queueFilterFromQuery(q url.Values) (store.QueueFilter, error) {
	f := store.QueueFilter{
		Platform: q.Get("platform"), Program: q.Get("program"), Kind: q.Get("kind"),
		Paying: truthy(q.Get("paying")), BountyOnly: truthy(q.Get("bounty")), Ready: truthy(q.Get("ready")), Artex: truthy(q.Get("artex")), OnePerProgram: truthy(q.Get("one")),
		Added: q.Get("added"), Scanned: q.Get("scanned"),
	}
	if q.Has("program") && (len(q["program"]) != 1 || f.Program == "") {
		return f, fmt.Errorf("program must be one non-empty platform/handle reference")
	}
	if f.Program != "" {
		p, h, ok := strings.Cut(f.Program, "/")
		if !ok || p == "" || h == "" || strings.ContainsAny(p+h, "/\\?#\x00\r\n") {
			return f, fmt.Errorf("program must be platform/handle")
		}
	}
	if f.Added != "" {
		if _, ok := store.AddedDays(f.Added); !ok {
			return f, fmt.Errorf("added must be a number of days, like 7d")
		}
	}
	if f.Scanned != "" && f.Scanned != "yes" && f.Scanned != "no" {
		return f, fmt.Errorf("scanned must be yes or no")
	}
	return f, nil
}
