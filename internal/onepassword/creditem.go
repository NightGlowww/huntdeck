package onepassword

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// TestCredentialItemInput describes a held program test credential set to be
// formatted into a 1Password Login item.
type TestCredentialItemInput struct {
	Platform     string
	Handle       string
	ProgramName  string
	ProgramURL   string
	ScopeID      string
	Scope        string
	Username     string
	Password     string
	Details      string
	Instructions string
	Values       map[string]string
	ClaimedAt    *time.Time
	ChangedAt    *time.Time
}

var credSecretKeyRe = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|otp|totp|pin|cookie)`)

// DeriveScopeURL turns a bug bounty scope identifier into an HTTP(S) URL for
// 1Password autofill when possible; it returns "" for non-URL assets such as
// program-wide markers, IPs, CIDRs, or mobile app names.
func DeriveScopeURL(scope string) string {
	s := strings.TrimSpace(scope)
	if s == "" || strings.HasPrefix(s, "(") || strings.EqualFold(s, "program") {
		return ""
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil {
			return ""
		}
		return s
	}
	if strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	if strings.Contains(s, "*") {
		return ""
	}
	hostPart := s
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		hostPart = s[:idx]
	}
	hostname := hostPart
	if h, _, err := net.SplitHostPort(hostPart); err == nil {
		hostname = h
	}
	if hostname == "" || !strings.Contains(hostname, ".") || net.ParseIP(hostname) != nil {
		return ""
	}
	for i := 0; i < len(hostname); i++ {
		c := hostname[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if !ok {
			return ""
		}
	}
	candidate := "https://" + s
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	return candidate
}

// BuildTestCredentialItem formats a held program test credential set into an
// idempotent 1Password Login ItemWriteParams, returning the write parameters,
// the deterministic sync tag, and secret values that must be redacted from logs
// and errors.
func BuildTestCredentialItem(vaultID string, in TestCredentialItemInput) (ItemWriteParams, string, []string) {
	platform := strings.TrimSpace(in.Platform)
	handle := strings.TrimSpace(in.Handle)
	scopeID := strings.TrimSpace(in.ScopeID)
	scope := strings.TrimSpace(in.Scope)
	progName := strings.TrimSpace(in.ProgramName)
	if progName == "" {
		progName = handle
	}
	scopeLabel := scope
	if scopeLabel == "" {
		scopeLabel = scopeID
	}

	syncTag := SyncTag("cred", platform+"|"+handle+"|"+scopeID)
	rawTags := []string{"huntdeck", "huntdeck-test-cred"}
	if platform != "" {
		rawTags = append(rawTags, "platform:"+platform)
	}
	if handle != "" {
		rawTags = append(rawTags, "program:"+handle)
	}
	rawTags = append(rawTags, syncTag)

	var fields []ItemWriteField
	var secrets []string

	if in.Username != "" {
		fields = append(fields, ItemWriteField{
			ID:      "username",
			Title:   "username",
			Type:    "text",
			Purpose: "USERNAME",
			Value:   in.Username,
		})
	}
	if in.Password != "" {
		fields = append(fields, ItemWriteField{
			ID:      "password",
			Title:   "password",
			Type:    "concealed",
			Purpose: "PASSWORD",
			Value:   in.Password,
		})
		secrets = append(secrets, in.Password)
	}

	if len(in.Values) > 0 {
		keys := make([]string, 0, len(in.Values))
		for k, v := range in.Values {
			if strings.TrimSpace(k) != "" && v != "" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := in.Values[k]
			ft := "text"
			if credSecretKeyRe.MatchString(k) {
				ft = "concealed"
				secrets = append(secrets, v)
			}
			fields = append(fields, ItemWriteField{
				Title:        k,
				SectionTitle: "Test Credentials",
				Type:         ft,
				Value:        v,
			})
		}
	}

	var rawURLs []string
	if su := DeriveScopeURL(scope); su != "" {
		rawURLs = append(rawURLs, su)
	}
	if pu := strings.TrimSpace(in.ProgramURL); pu != "" {
		if u, err := url.Parse(pu); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil {
			rawURLs = append(rawURLs, pu)
		}
	}

	var noteParts []string
	if d := strings.TrimSpace(in.Details); d != "" {
		noteParts = append(noteParts, d)
	}
	if ins := strings.TrimSpace(in.Instructions); ins != "" {
		noteParts = append(noteParts, "Instructions:\n"+ins)
	}
	if in.ClaimedAt != nil {
		noteParts = append(noteParts, "Claimed: "+in.ClaimedAt.UTC().Format("2006-01-02"))
	}
	if in.ChangedAt != nil {
		noteParts = append(noteParts, "Rotated: "+in.ChangedAt.UTC().Format("2006-01-02"))
	}

	params := ItemWriteParams{
		VaultID:  strings.TrimSpace(vaultID),
		Title:    fmt.Sprintf("[HuntDeck] %s — %s", progName, scopeLabel),
		Category: "LOGIN",
		Notes:    strings.Join(noteParts, "\n\n"),
		URLs:     mergeUniqueStrings(nil, rawURLs),
		Tags:     mergeUniqueStrings(nil, rawTags),
		Fields:   fields,
	}
	return params, syncTag, mergeUniqueStrings(nil, secrets)
}
