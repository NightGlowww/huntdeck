package onepassword

import (
	"errors"
	"strings"
)

// Ref is a parsed 1Password secret reference URI:
// op://<vault>/<item>[/<section>]/<field>[?attribute=otp|totp].
type Ref struct {
	Vault     string
	Item      string
	Section   string
	Field     string
	Attribute string
}

// IsReference reports whether s begins with the op:// secret reference scheme.
func IsReference(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), "op://")
}

// IsOTPReference distinguishes a live code from a reusable field value.
func IsOTPReference(raw string) bool {
	ref, err := ParseReference(raw)
	return err == nil && ref.Attribute != ""
}

// ParseReference validates and parses an op:// secret reference.
// Error messages never echo raw reference values or secrets.
func ParseReference(raw string) (Ref, error) {
	if hasControlChar(raw) {
		return Ref{}, errors.New("onepassword: secret reference contains control characters")
	}
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "op://") {
		return Ref{}, errors.New("onepassword: secret reference must start with op://")
	}
	rest := strings.TrimPrefix(s, "op://")
	if strings.ContainsRune(rest, '#') {
		return Ref{}, errors.New("onepassword: secret reference must not contain a fragment")
	}

	pathPart, queryPart, hasQuery := strings.Cut(rest, "?")
	segs := strings.Split(pathPart, "/")
	if len(segs) < 3 || len(segs) > 4 {
		return Ref{}, errors.New("onepassword: secret reference must have 3 or 4 path segments (op://vault/item/[section/]field)")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return Ref{}, errors.New("onepassword: secret reference contains an invalid path segment")
		}
	}

	ref := Ref{
		Vault: segs[0],
		Item:  segs[1],
	}
	if len(segs) == 3 {
		ref.Field = segs[2]
	} else {
		ref.Section = segs[2]
		ref.Field = segs[3]
	}

	if hasQuery {
		if queryPart == "" {
			return Ref{}, errors.New("onepassword: secret reference has an empty query string")
		}
		pairs := strings.Split(queryPart, "&")
		seenAttr := false
		for _, pair := range pairs {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k != "attribute" || seenAttr {
				return Ref{}, errors.New("onepassword: secret reference has an unsupported query parameter")
			}
			attr := strings.ToLower(v)
			if attr != "otp" && attr != "totp" {
				return Ref{}, errors.New("onepassword: secret reference attribute must be otp or totp")
			}
			ref.Attribute = attr
			seenAttr = true
		}
	}

	return ref, nil
}

// BuildReference returns an immutable 3-segment op:// reference from IDs.
func BuildReference(vaultID, itemID, fieldID string) string {
	return "op://" + vaultID + "/" + itemID + "/" + fieldID
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
