package onepassword

import "strings"

// FieldSuggestion maps one HuntDeck credential field to an immutable op://
// reference inside a 1Password item. It carries no secret values.
type FieldSuggestion struct {
	FieldName   string `json:"field"`
	OpRef       string `json:"op_ref"`
	SourceLabel string `json:"source_label"`
	SourceType  string `json:"source_type"`
}

// PlatformKeyword returns lowercase keywords used to rank matching 1Password
// items first for a given platform.
func PlatformKeyword(platform string) []string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "hackerone", "h1":
		return []string{"hackerone", "h1"}
	case "bugcrowd", "bc":
		return []string{"bugcrowd", "bc"}
	case "intigriti", "it":
		return []string{"intigriti"}
	case "yeswehack", "ywh":
		return []string{"yeswehack", "ywh"}
	case "vulbox", "vb":
		return []string{"vulbox", "漏洞盒子"}
	case "issuehunt", "ih":
		return []string{"issuehunt"}
	case "gobugfree", "gbf":
		return []string{"gobugfree"}
	case "inspectiv", "ins":
		return []string{"inspectiv"}
	case "cyberbay", "cb":
		return []string{"cyberbay"}
	default:
		return nil
	}
}

type platformFieldMap struct {
	apiUsername string
	token       string
	session     string
	email       string
	password    string
	totp        string
}

var platformBindings = map[string]platformFieldMap{
	"hackerone": {
		apiUsername: "H1_USERNAME",
		token:       "H1_TOKEN",
		email:       "H1_EMAIL",
		password:    "H1_PASSWORD",
		totp:        "H1_TOTP_SECRET",
	},
	"bugcrowd": {
		email:    "BC_EMAIL",
		password: "BC_PASSWORD",
		totp:     "BC_TOTP_SECRET",
		session:  "BC_SESSION",
	},
	"intigriti": {
		token:    "IT_TOKEN",
		email:    "IT_EMAIL",
		password: "IT_PASSWORD",
		totp:     "IT_TOTP_SECRET",
	},
	"yeswehack": {
		email:    "YWH_EMAIL",
		password: "YWH_PASSWORD",
		totp:     "YWH_TOTP_SECRET",
		token:    "YWH_TOKEN",
	},
	"vulbox": {
		email:    "VB_ACCOUNT",
		password: "VB_PASSWORD",
		totp:     "VB_TOTP_SECRET",
		session:  "VB_SESSION",
	},
	"issuehunt": {
		token: "IH_API_KEY",
	},
	"gobugfree": {
		email:    "GBF_EMAIL",
		password: "GBF_PASSWORD",
		totp:     "GBF_TOTP_SECRET",
		token:    "GBF_TOKEN",
	},
	"inspectiv": {
		email:    "INS_EMAIL",
		password: "INS_PASSWORD",
		token:    "INS_TOKEN",
	},
	"cyberbay": {
		email:    "CB_EMAIL",
		password: "CB_PASSWORD",
		totp:     "CB_TOTP_SECRET",
		token:    "CB_TOKEN",
	},
}

// SuggestPlatformBindings inspects an item's fields and proposes immutable
// op:// bindings for the named platform without copying any secret values.
func SuggestPlatformBindings(vaultID string, item Item, platform string) []FieldSuggestion {
	spec, ok := platformBindings[strings.ToLower(strings.TrimSpace(platform))]
	if !ok || vaultID == "" || item.ID == "" {
		return nil
	}

	used := map[string]bool{}
	var out []FieldSuggestion
	assign := func(target string, f ItemField) {
		if target == "" || used[target] {
			return
		}
		used[target] = true
		label := f.Label
		if label == "" {
			label = f.Title
		}
		if label == "" {
			label = f.Purpose
		}
		if label == "" {
			label = f.ID
		}
		out = append(out, FieldSuggestion{
			FieldName:   target,
			OpRef:       BuildReference(vaultID, item.ID, f.ID),
			SourceLabel: label,
			SourceType:  f.Type,
		})
	}

	for _, f := range item.Fields {
		if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Value) == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(f.Label + " " + f.Title))
		purpose := strings.ToUpper(strings.TrimSpace(f.Purpose))
		ftype := strings.ToLower(strings.TrimSpace(f.Type))

		switch {
		case isTOTPField(ftype, name):
			assign(spec.totp, f)
		case isSessionField(name):
			if spec.session != "" {
				assign(spec.session, f)
			} else {
				assign(spec.token, f)
			}
		case isAPIUsernameField(name):
			if spec.apiUsername != "" {
				assign(spec.apiUsername, f)
			} else {
				assign(spec.email, f)
			}
		case isTokenField(name):
			if spec.token != "" {
				assign(spec.token, f)
			} else {
				assign(spec.session, f)
			}
		case purpose == "PASSWORD" || isPasswordField(name):
			assign(spec.password, f)
		case purpose == "USERNAME" || isAccountField(ftype, name):
			assign(spec.email, f)
		}
	}

	return out
}

func isTOTPField(ftype, name string) bool {
	if ftype == "totp" || ftype == "otp" {
		return true
	}
	return containsAny(name, "totp", "one-time", "onetime", "otp", "2fa", "mfa", "authenticator")
}

func isSessionField(name string) bool {
	return containsAny(name, "session", "cookie")
}

func isAPIUsernameField(name string) bool {
	return containsAny(name, "api username", "api user", "api_username", "token username", "token user")
}

func isTokenField(name string) bool {
	return containsAny(name, "api token", "api_token", "api key", "api_key", "apikey", "bearer", "access token", "personal access token", "drf token", "jwt", "token")
}

func isPasswordField(name string) bool {
	return containsAny(name, "password", "passwd", "pwd")
}

func isAccountField(ftype, name string) bool {
	if ftype == "email" {
		return true
	}
	return containsAny(name, "email", "e-mail", "username", "user name", "account", "login", "phone")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
