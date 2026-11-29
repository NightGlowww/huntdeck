package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/mdpsec/huntdeck/internal/store"
)

const (
	// These are encoded query bytes, leaving room for a bounded result message
	// under common proxy header/request-line limits. Execution targets stay in
	// the POST body and are deliberately not subject to this navigation budget.
	maxScanReturnQuery = 2048
	maxScanReturnToken = 4096
	maxScanResultText  = 512
)

// scanContext is request-local. It is never saved as scanner configuration:
// a one-off program selection must not change the scheduled global backlog.
type scanContext struct {
	Selection store.ScanSelection
	BackURL   string
}

func readScanContext(values url.Values) (scanContext, error) {
	c := scanContext{Selection: store.ScanSelection{Program: values.Get("program"), Targets: values["target"]}}
	if values.Has("program") && (len(values["program"]) != 1 || c.Selection.Program == "") {
		return c, fmt.Errorf("empty or repeated program")
	}
	if values.Has("exact") {
		if len(values["exact"]) != 1 || values.Get("exact") != "1" {
			return c, fmt.Errorf("invalid exact selection")
		}
		c.Selection.ExactTargets = true
	}
	if values.Has("selected") && (len(values["selected"]) != 1 || values.Get("selected") != "1" || !c.Selection.Active()) {
		return c, fmt.Errorf("empty selection")
	}
	if err := c.Selection.Validate(); err != nil {
		return c, err
	}
	c.BackURL = "/queue"
	if c.Selection.Program != "" {
		platform, handle, _ := strings.Cut(c.Selection.Program, "/")
		c.BackURL = "/programs/" + url.PathEscape(platform) + "/" + url.PathEscape(handle) + "?tab=scope"
	}
	if len(values["from"]) > 1 {
		return c, fmt.Errorf("repeated return location")
	}
	if raw := values.Get("from"); raw != "" {
		back := safeDecisionReturn(raw)
		if back == "" {
			return c, fmt.Errorf("invalid return location")
		}
		c.BackURL = back
	}

	return c, nil
}

func (c scanContext) values() url.Values {
	q := url.Values{}
	if c.Selection.Program != "" {
		q.Set("program", c.Selection.Program)
	}
	for _, target := range c.Selection.Targets {
		q.Add("target", target)
	}
	if c.Selection.ExactTargets {
		q.Set("exact", "1")
	}
	if c.Selection.Active() {
		q.Set("selected", "1")
	}
	if c.BackURL != "" {
		q.Set("from", c.BackURL)
	}
	return q
}

func (c scanContext) redirect(w http.ResponseWriter, r *http.Request, key, value string) {
	q := c.values()
	if len(value) > maxScanResultText {
		// A remote scanner can also return a long error. Keep the full error in
		// the existing server log, rather than creating another oversized URL.
		value = strings.ToValidUTF8(value[:maxScanResultText-3], "") + "..."
	}
	q.Set(key, value)
	//nolint:gosec // destination is fixed at /scan; all selection data is query-encoded
	http.Redirect(w, r, "/scan?"+q.Encode(), http.StatusSeeOther)
}

// compactScanReturn contains only navigation state. Execution lists can have
// thousands of entries, but a return context must fit in a normal page URL.
func compactScanReturn(c scanContext) (string, error) {
	if err := c.Selection.Validate(); err != nil {
		return "", err
	}
	if c.BackURL == "" || safeDecisionReturn(c.BackURL) != c.BackURL {
		return "", fmt.Errorf("invalid return location")
	}
	query := c.values().Encode()
	if len(query) > maxScanReturnQuery {
		return "", fmt.Errorf("return context is too long")
	}
	return query, nil
}

func readScanPageContext(values url.Values) (scanContext, error) {
	if values.Has("return_context") {
		return scanContext{}, fmt.Errorf("return context belongs in the form, not the URL")
	}
	c, err := readScanContext(values)
	if err != nil {
		return c, err
	}
	_, err = compactScanReturn(c)
	return c, err
}

// scanScopeDigest binds the form's reviewed execution list to its return token.
// It does not authorize anything: RunWith still rechecks every scope entry.
func scanScopeDigest(c scanContext) string {
	targets := append([]string(nil), c.Selection.Targets...)
	sort.Strings(targets)
	parts := []string{c.Selection.Program, fmt.Sprint(c.Selection.ExactTargets), c.BackURL}
	parts = append(parts, targets...)
	// ScanSelection and safeDecisionReturn both reject NULs, so delimiters
	// cannot be manufactured inside one field to change the digest's meaning.
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (s *server) scanReturnMAC(payload string) string {
	mac := hmac.New(sha256.New, []byte(s.ScanKey.Reveal()))
	_, _ = mac.Write([]byte("huntdeck scan return v1\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// The configured scanner key provides integrity without new account/session
// state. A changed key invalidates old previews; it is never sent to the page.
func (s *server) scanReturnToken(original, reviewed scanContext, purpose string) (string, error) {
	query, err := compactScanReturn(original)
	if err != nil {
		return "", err
	}
	if s.ScanKey.Reveal() == "" || (purpose != "handoff" && purpose != "settings") {
		return "", fmt.Errorf("cannot create return context")
	}
	payload := "v1." + purpose + "." + base64.RawURLEncoding.EncodeToString([]byte(query)) + "." + scanScopeDigest(reviewed)
	return payload + "." + s.scanReturnMAC(payload), nil
}

// readScanPostContext returns execution and navigation separately. A valid
// return token cannot replace the exact targets supplied for execution.
func (s *server) readScanPostContext(values url.Values, purpose string) (scanContext, scanContext, error) {
	execution, err := readScanContext(values)
	if err != nil {
		return execution, scanContext{}, err
	}
	tokens, present := values["return_context"]
	if !present {
		// Keep legacy no-selection forms working. A small explicit legacy
		// selection can also return to itself safely; a large one must supply
		// the compact preview token BEFORE anything is created or saved.
		_, err = compactScanReturn(execution)
		return execution, execution, err
	}
	if len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > maxScanReturnToken || s.ScanKey.Reveal() == "" {
		return execution, scanContext{}, fmt.Errorf("invalid return context")
	}
	parts := strings.Split(tokens[0], ".")
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != purpose ||
		!hmac.Equal([]byte(parts[4]), []byte(s.scanReturnMAC(strings.Join(parts[:4], ".")))) ||
		!hmac.Equal([]byte(parts[3]), []byte(scanScopeDigest(execution))) {
		return execution, scanContext{}, fmt.Errorf("return context does not match the reviewed form")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(raw) > maxScanReturnQuery {
		return execution, scanContext{}, fmt.Errorf("invalid return context payload")
	}
	query, err := url.ParseQuery(string(raw))
	if err != nil {
		return execution, scanContext{}, fmt.Errorf("invalid return context query")
	}
	// No nesting, outcome messages or arbitrary destinations are accepted.
	for key := range query {
		switch key {
		case "program", "target", "from", "selected", "exact":
		default:
			return execution, scanContext{}, fmt.Errorf("unexpected return context field")
		}
	}
	back, err := readScanContext(query)
	if err != nil {
		return execution, scanContext{}, err
	}
	if _, err := compactScanReturn(back); err != nil {
		return execution, scanContext{}, err
	}
	if back.Selection.Program != execution.Selection.Program || back.BackURL != execution.BackURL {
		return execution, scanContext{}, fmt.Errorf("return context changes the selected program or source")
	}
	return execution, back, nil
}
