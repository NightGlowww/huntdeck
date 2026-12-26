package onepassword

import (
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// LoginGroup is deliberately stricter than the manual picker's search.
// A short substring like "bc" in "abc" cannot identify an account.
func LoginGroup(item ItemSummary) string {
	switch strings.ToLower(item.Category) {
	case "", "login", "api_credential", "apicredentials", "api_credentials":
	default:
		return ""
	}
	for _, tag := range item.Tags {
		if tag == "huntdeck-test-cred" || strings.HasPrefix(tag, "huntdeck:cred:") {
			return ""
		}
	}
	title := strings.ToLower(strings.TrimSpace(item.Title))
	words := strings.FieldsFunc(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	var result string
	for _, group := range []string{"hackerone", "bugcrowd", "intigriti", "yeswehack", "vulbox", "issuehunt", "gobugfree", "inspectiv", "cyberbay"} {
		match := slices.Contains(words, group) || (group == "vulbox" && strings.Contains(title, "漏洞盒子"))
		domain := group + ".com"
		switch group {
		case "issuehunt":
			domain = "issuehunt.io"
		case "cyberbay":
			domain = "cyberbay.tech"
		}
		for _, raw := range item.URLs {
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.User != nil {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if host == domain || strings.HasSuffix(host, "."+domain) {
				match = true
				break
			}
		}
		if match {
			if result != "" {
				return ""
			}
			result = group
		}
	}
	return result
}

// LoginBindings returns a complete connection from one Login item. API-only
// platforms need an actual API key; never substitute their website password.
// Leave mixed methods, backup codes and ambiguous fields to the manual picker.
func LoginBindings(vaultID string, item Item, group string) []FieldSuggestion {
	spec, ok := groupBindings[group]
	if !ok || group == "" || LoginGroup(item.ItemSummary) != group {
		return nil
	}
	byName := make(map[string]FieldSuggestion)
	for _, f := range item.Fields {
		label := strings.ToLower(strings.TrimSpace(f.Label + " " + f.Title))
		if containsAny(label, "recovery", "backup", "备用码", "恢复码", "备份码") {
			continue
		}
		if group == "issuehunt" && !isTokenField(label) {
			continue
		}
		single := Item{ItemSummary: item.ItemSummary, Fields: []ItemField{f}}
		for _, sg := range SuggestGroupBindings(vaultID, single, group) {
			if _, duplicate := byName[sg.FieldName]; duplicate {
				return nil
			}
			byName[sg.FieldName] = sg
		}
	}
	has := func(k string) bool { return k != "" && byName[k].OpRef != "" }
	login := has(spec.email) && has(spec.password)
	if has(spec.email) != has(spec.password) || (has(spec.totp) && !login) {
		return nil
	}
	switch group {
	case "hackerone":
		if !has(spec.apiUsername) || !has(spec.token) {
			return nil
		}
	case "intigriti", "issuehunt":
		if !has(spec.token) {
			return nil
		}
	default:
		if !login {
			return nil
		}
		delete(byName, spec.token)
		delete(byName, spec.session)
	}
	var result []FieldSuggestion
	for _, name := range spec.ordered {
		if sg, found := byName[name]; found {
			result = append(result, sg)
		}
	}
	return result
}
