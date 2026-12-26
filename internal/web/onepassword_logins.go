package web

import (
	"context"
	"maps"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/totp"
)

// platformLoginMatches proposes whole accounts. Never merge fields from
// multiple items, guess between accounts, or expose a resolved value.
func (s *server) platformLoginMatches(ctx context.Context, r *http.Request, client onepassword.Client, vault string, items []onepassword.ItemSummary) ([]onePasswordDiscoverMatch, error) {
	src, _, err := s.Accounts.Source(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make(map[string][]onepassword.ItemSummary)
	for _, item := range items {
		if group := onepassword.LoginGroup(item); group != "" {
			candidates[group] = append(candidates[group], item)
		}
	}
	var result []onePasswordDiscoverMatch
	for _, group := range accountPlatforms {
		hits := candidates[group]
		if len(hits) == 0 {
			continue
		}
		match := onePasswordDiscoverMatch{Group: group, Label: s.translateOrRaw(r, platformLabel(group))}
		if len(hits) > 1 {
			match.Problem = s.translateOrRaw(r, "Multiple logins. Choose an item in Accounts.")
			result = append(result, match)
			continue
		}
		item, err := client.GetItem(ctx, vault, hits[0].ID)
		if err != nil {
			return nil, err
		}
		if item.ID == "" || item.ID != hits[0].ID || (item.VaultID != "" && item.VaultID != vault) {
			continue
		}
		match.ItemID, match.ItemTitle = item.ID, item.Title
		suggestions := onepassword.LoginBindings(vault, item, group)
		for _, sg := range suggestions {
			field, ok := config.ManagedField(sg.FieldName)
			if !ok || field.Group != group {
				continue
			}
			current, _ := src.Lookup(field)
			match.Suggestions = append(match.Suggestions, onePasswordDiscoverSuggestion{
				Field: sg.FieldName, OpRef: sg.OpRef, AlreadyOP: current == sg.OpRef, SourceLabel: s.translateOrRaw(r, field.Label),
			})
		}
		// A saved session, API key or second factor can belong to a
		// different identity. Never mix it into a newly selected login.
		for _, name := range onepassword.GroupBindableFields(group) {
			field, _ := config.ManagedField(name)
			if current, set := src.Lookup(field); set && current != "" && !hasSuggestion(match.Suggestions, name) {
				match.Problem = s.translateOrRaw(r, "Other credentials are saved. Review the login method in Accounts.")
				match.Suggestions = nil
				break
			}
		}
		if len(match.Suggestions) == 0 && match.Problem == "" {
			match.Problem = s.translateOrRaw(r, "Incomplete or ambiguous login. Review the fields in Accounts.")
		}
		result = append(result, match)
	}
	return result, nil
}

func hasSuggestion(suggestions []onePasswordDiscoverSuggestion, name string) bool {
	for _, s := range suggestions {
		if s.Field == name {
			return true
		}
	}
	return false
}

// Rebuild the reviewed selection at submit time and verify every field.
// The normal account save commits all changes together or none of them.
func (s *server) verifyPlatformLogins(r *http.Request, cfg config.OnePassword, req onePasswordBindBulkRequest, groups map[string]bool) bool {
	if len(groups) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), onePasswordVerifyTimeout)
	defer cancel()
	client, closeClient, err := s.onePasswordClientFor(ctx, cfg)
	if err != nil {
		return false
	}
	defer closeClient()
	items, err := client.ListItems(ctx, req.LoginVault)
	if err != nil {
		return false
	}
	matches, err := s.platformLoginMatches(ctx, r, client, req.LoginVault, items)
	if err != nil {
		return false
	}
	expected := make(map[string]string)
	var refs []string
	for _, m := range matches {
		if !groups[m.Group] {
			continue
		}
		for _, sg := range m.Suggestions {
			expected[sg.Field] = sg.OpRef
			refs = append(refs, sg.OpRef)
		}
	}
	if !maps.Equal(expected, req.Bindings) {
		return false
	}
	values, errs := onepassword.ResolveAll(ctx, client, refs)
	if len(errs) != 0 {
		return false
	}
	for name, ref := range expected {
		v := values[ref]
		if strings.TrimSpace(v) == "" || onepassword.IsReference(v) {
			return false
		}
		if !strings.HasSuffix(name, "_TOTP_SECRET") {
			continue
		}
		if onepassword.IsOTPReference(ref) {
			v = strings.TrimSpace(v)
			if len(v) != 6 || strings.Trim(v, "0123456789") != "" {
				return false
			}
		} else if _, err := totp.ParseInput(v); err != nil {
			return false
		}
	}
	return true
}
