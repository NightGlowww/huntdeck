package onepassword

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// SyncTag returns a deterministic 1Password tag used to idempotently locate
// and update items created or synced by HuntDeck without matching by mutable title.
func SyncTag(namespace, key string) string {
	ns := strings.ToLower(strings.TrimSpace(namespace))
	sum := sha256.Sum256([]byte(ns + ":" + strings.TrimSpace(key)))
	return "huntdeck:" + ns + ":" + hex.EncodeToString(sum[:8])
}

// UpsertItem creates a new item in params.VaultID, or updates the existing item
// carrying syncTag in its Tags (preserving user-added custom fields, Passkeys,
// extra websites, and unrelated sections).
func UpsertItem(ctx context.Context, client Client, params ItemWriteParams, syncTag string) (Item, bool, error) {
	if client == nil {
		return Item{}, false, errors.New("onepassword: client is not initialized")
	}
	w, ok := client.(Writer)
	if !ok {
		return Item{}, false, ErrWriteUnsupported
	}
	vaultID := strings.TrimSpace(params.VaultID)
	if vaultID == "" {
		return Item{}, false, errors.New("onepassword: vault ID is required")
	}
	params.VaultID = vaultID
	syncTag = strings.TrimSpace(syncTag)
	if syncTag != "" && !slices.Contains(params.Tags, syncTag) {
		params.Tags = append(slices.Clone(params.Tags), syncTag)
	}

	if syncTag != "" {
		items, err := client.ListItems(ctx, vaultID)
		if err != nil {
			return Item{}, false, err
		}
		for _, it := range items {
			if slices.Contains(it.Tags, syncTag) {
				updated, err := w.UpdateItem(ctx, vaultID, it.ID, params)
				return updated, false, err
			}
		}
	}

	created, err := w.CreateItem(ctx, params)
	return created, true, err
}

func writeFieldSecrets(fields []ItemWriteField) []string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f.Value != "" {
			out = append(out, f.Value)
		}
	}
	return out
}

func mergeUniqueStrings(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	seen := make(map[string]bool, len(base)+len(extra))
	for _, s := range base {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func looksLikeWriteDenied(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "403") ||
		strings.Contains(lower, "401") ||
		strings.Contains(lower, "forbidden") ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "permission") ||
		strings.Contains(lower, "insufficient") ||
		strings.Contains(lower, "read-only") ||
		strings.Contains(lower, "read only") ||
		strings.Contains(lower, "not allowed")
}

func slugFieldID(section, title string) string {
	raw := strings.ToLower(strings.TrimSpace(title))
	if section != "" {
		raw = strings.ToLower(strings.TrimSpace(section)) + "_" + raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastUnderscore := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		sum := sha256.Sum256([]byte(section + "\x00" + title))
		return "field_" + hex.EncodeToString(sum[:4])
	}
	return out
}
