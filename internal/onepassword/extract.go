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
// items first for a given platform or integration group.
func PlatformKeyword(platform string) []string {
	return GroupKeywords(platform)
}

// GroupKeywords returns lowercase keywords used to rank matching 1Password
// items first for any platform, integration group, or notification channel kind.
func GroupKeywords(group string) []string {
	switch strings.ToLower(strings.TrimSpace(group)) {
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
	case "huntmail":
		return []string{"huntmail", "workers.dev", "cloudflare"}
	case "network":
		return []string{"proxy", "socks", "http proxy", "residential", "huntdeck proxy"}
	case "ai":
		return []string{"openai", "anthropic", "deepseek", "openrouter", "gemini", "llm", "ai"}
	case "pojia":
		return []string{"pojia", "cve.pojia"}
	case "scan":
		return []string{"scopesentry", "scanner", "mcp"}
	case "jev":
		return []string{"typesafe", "jev", "bailian", "dashscope", "cloudflare", "decision"}
	case "notify-discord":
		return []string{"discord", "webhook"}
	case "notify-telegram":
		return []string{"telegram", "botfather", "bot"}
	case "notify-webhook":
		return []string{"webhook", "hook", "notify"}
	case "notify-bark":
		return []string{"bark", "day.app"}
	case "notify-serverchan":
		return []string{"serverchan", "sct", "ftqq", "server酱"}
	default:
		return nil
	}
}

type groupFieldSpec struct {
	apiUsername string
	token       string
	session     string
	email       string
	password    string
	totp        string
	url         string
	proxy       string
	secret      string
	deviceKey   string
	sendKey     string
	ordered     []string
}

// Setting names shared by the field picker and its display order.
const (
	issueHuntAPIField = "IH_API_KEY"
	huntMailAPIField  = "HUNTMAIL_API_KEY"
	aiAPIField        = "HUNTDECK_AI_KEY"
	pojiaAPIField     = "HUNTDECK_POJIA_KEY"
	scanAPIField      = "HUNTDECK_SCAN_KEY"
	jevAPIField       = "HUNTDECK_JEV_KEY"
)

var groupBindings = map[string]groupFieldSpec{
	"hackerone": {
		apiUsername: "H1_USERNAME",
		token:       "H1_TOKEN",
		email:       "H1_EMAIL",
		password:    "H1_PASSWORD",
		totp:        "H1_TOTP_SECRET",
		ordered:     []string{"H1_USERNAME", "H1_TOKEN", "H1_EMAIL", "H1_PASSWORD", "H1_TOTP_SECRET"},
	},
	"bugcrowd": {
		email:    "BC_EMAIL",
		password: "BC_PASSWORD",
		totp:     "BC_TOTP_SECRET",
		session:  "BC_SESSION",
		ordered:  []string{"BC_EMAIL", "BC_PASSWORD", "BC_TOTP_SECRET", "BC_SESSION"},
	},
	"intigriti": {
		token:    "IT_TOKEN",
		email:    "IT_EMAIL",
		password: "IT_PASSWORD",
		totp:     "IT_TOTP_SECRET",
		ordered:  []string{"IT_TOKEN", "IT_EMAIL", "IT_PASSWORD", "IT_TOTP_SECRET"},
	},
	"yeswehack": {
		email:    "YWH_EMAIL",
		password: "YWH_PASSWORD",
		totp:     "YWH_TOTP_SECRET",
		token:    "YWH_TOKEN",
		ordered:  []string{"YWH_EMAIL", "YWH_PASSWORD", "YWH_TOTP_SECRET", "YWH_TOKEN"},
	},
	"vulbox": {
		email:    "VB_ACCOUNT",
		password: "VB_PASSWORD",
		totp:     "VB_TOTP_SECRET",
		session:  "VB_SESSION",
		ordered:  []string{"VB_ACCOUNT", "VB_PASSWORD", "VB_TOTP_SECRET", "VB_SESSION"},
	},
	"issuehunt": {
		token:   issueHuntAPIField,
		ordered: []string{issueHuntAPIField},
	},
	"gobugfree": {
		email:    "GBF_EMAIL",
		password: "GBF_PASSWORD",
		totp:     "GBF_TOTP_SECRET",
		token:    "GBF_TOKEN",
		ordered:  []string{"GBF_EMAIL", "GBF_PASSWORD", "GBF_TOTP_SECRET", "GBF_TOKEN"},
	},
	"inspectiv": {
		email:    "INS_EMAIL",
		password: "INS_PASSWORD",
		token:    "INS_TOKEN",
		ordered:  []string{"INS_EMAIL", "INS_PASSWORD", "INS_TOKEN"},
	},
	"cyberbay": {
		email:    "CB_EMAIL",
		password: "CB_PASSWORD",
		totp:     "CB_TOTP_SECRET",
		token:    "CB_TOKEN",
		ordered:  []string{"CB_EMAIL", "CB_PASSWORD", "CB_TOTP_SECRET", "CB_TOKEN"},
	},
	"huntmail": {
		url:     "HUNTMAIL_URL",
		token:   huntMailAPIField,
		ordered: []string{"HUNTMAIL_URL", huntMailAPIField},
	},
	"network": {
		proxy:   "HUNTDECK_PROXY",
		ordered: []string{"HUNTDECK_PROXY"},
	},
	"ai": {
		token:   aiAPIField,
		ordered: []string{aiAPIField},
	},
	"pojia": {
		token:   pojiaAPIField,
		ordered: []string{pojiaAPIField},
	},
	"scan": {
		token:   scanAPIField,
		ordered: []string{scanAPIField},
	},
	"jev": {
		token:   jevAPIField,
		proxy:   "HUNTDECK_JEV_PROXY",
		ordered: []string{jevAPIField, "HUNTDECK_JEV_PROXY"},
	},
	"notify-discord": {
		url:     "url",
		ordered: []string{"url"},
	},
	"notify-telegram": {
		token:   "token",
		ordered: []string{"token"},
	},
	"notify-webhook": {
		url:     "url",
		secret:  "secret",
		ordered: []string{"url", "secret"},
	},
	"notify-bark": {
		deviceKey: "device_key",
		ordered:   []string{"device_key"},
	},
	"notify-serverchan": {
		sendKey: "send_key",
		ordered: []string{"send_key"},
	},
}

// GroupBindableFields returns the ordered credential field names that accept
// op:// references for a platform, integration group, or notification kind.
func GroupBindableFields(group string) []string {
	spec, ok := groupBindings[strings.ToLower(strings.TrimSpace(group))]
	if !ok {
		return nil
	}
	out := make([]string, len(spec.ordered))
	copy(out, spec.ordered)
	return out
}

// SuggestPlatformBindings inspects an item's fields and proposes immutable
// op:// bindings for the named platform without copying any secret values.
func SuggestPlatformBindings(vaultID string, item Item, platform string) []FieldSuggestion {
	return SuggestGroupBindings(vaultID, item, platform)
}

// BindingReference keeps the picker and discovery in sync. Platforms can
// request a live code for a native OTP field. A text field labelled "2FA"
// still supplies a reusable setup key.
func BindingReference(vaultID, itemID, group string, f ItemField) string {
	ref := BuildReference(vaultID, itemID, f.ID)
	if spec := groupBindings[strings.ToLower(strings.TrimSpace(group))]; spec.totp != "" && f.nativeOTP() {
		return ref + "?attribute=otp"
	}
	return ref
}

func (f ItemField) nativeOTP() bool {
	kind := strings.TrimSpace(f.Type)
	return strings.EqualFold(kind, "otp") || strings.EqualFold(kind, "totp")
}

// SuggestGroupBindings inspects an item's fields and proposes immutable op://
// bindings for any platform, integration group, or notification channel kind
// without copying any secret values.
func SuggestGroupBindings(vaultID string, item Item, group string) []FieldSuggestion {
	spec, ok := groupBindings[strings.ToLower(strings.TrimSpace(group))]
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
			OpRef:       BindingReference(vaultID, item.ID, group, f),
			SourceLabel: label,
			SourceType:  f.Type,
		})
	}

	// Prefer a typed authenticator over loose matches such as "2FA backup
	// codes". Some Connect responses only carry the computed code.
	if spec.totp != "" {
		for _, f := range item.Fields {
			if f.nativeOTP() && strings.TrimSpace(f.ID) != "" && (strings.TrimSpace(f.Value) != "" || strings.TrimSpace(f.TOTP) != "") {
				assign(spec.totp, f)
				break
			}
		}
	}
	var firstConcealed *ItemField
	for i := range item.Fields {
		f := item.Fields[i]
		if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Value) == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(f.Label + " " + f.Title))
		purpose := strings.ToUpper(strings.TrimSpace(f.Purpose))
		ftype := strings.ToLower(strings.TrimSpace(f.Type))

		if firstConcealed == nil && (ftype == "concealed" || ftype == "password" || purpose == "PASSWORD") {
			cp := f
			firstConcealed = &cp
		}

		// Prefer explicit HuntDeck field names on exported or custom items.
		exact := ""
		for _, key := range spec.ordered {
			if strings.EqualFold(strings.TrimSpace(f.Label), key) || strings.EqualFold(strings.TrimSpace(f.Title), key) {
				exact = key
				break
			}
		}
		if exact != "" && !f.nativeOTP() {
			assign(exact, f)
			continue
		}

		switch {
		case isTOTPField(ftype, name):
			assign(spec.totp, f)
		case spec.deviceKey != "" && isDeviceKeyField(name):
			assign(spec.deviceKey, f)
		case spec.sendKey != "" && isSendKeyField(name):
			assign(spec.sendKey, f)
		case spec.proxy != "" && isProxyField(name):
			assign(spec.proxy, f)
		case spec.url != "" && isURLField(ftype, name):
			assign(spec.url, f)
		case spec.secret != "" && isSigningSecretField(name):
			assign(spec.secret, f)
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
			} else if spec.session != "" {
				assign(spec.session, f)
			} else if spec.deviceKey != "" {
				assign(spec.deviceKey, f)
			} else if spec.sendKey != "" {
				assign(spec.sendKey, f)
			}
		case purpose == "PASSWORD" || isPasswordField(name):
			if spec.password != "" {
				assign(spec.password, f)
			} else if spec.secret != "" {
				assign(spec.secret, f)
			}
		case purpose == "USERNAME" || isAccountField(ftype, name):
			assign(spec.email, f)
		}
	}

	// Single-secret fallback: if a group has only one bindable secret field
	// and nothing matched by label, suggest the first concealed/credential field.
	if len(out) == 0 && len(spec.ordered) == 1 && firstConcealed != nil {
		assign(spec.ordered[0], *firstConcealed)
	}

	return out
}

func isTOTPField(ftype, name string) bool {
	if ftype == "totp" || ftype == "otp" {
		return true
	}
	return containsAny(name, "totp", "one-time", "onetime", "otp", "2fa", "mfa", "authenticator", "验证码", "动态码")
}

func isDeviceKeyField(name string) bool {
	return containsAny(name, "device_key", "device key", "devicekey", "bark")
}

func isSendKeyField(name string) bool {
	return containsAny(name, "send_key", "send key", "sendkey", "serverchan", "sct")
}

func isProxyField(name string) bool {
	return containsAny(name, "proxy", "socks", "代理")
}

func isURLField(ftype, name string) bool {
	if ftype == "url" {
		return true
	}
	return containsAny(name, "webhook", "endpoint", "url", "address", "地址")
}

func isSigningSecretField(name string) bool {
	return containsAny(name, "signing secret", "hmac", "secret", "密钥")
}

func isSessionField(name string) bool {
	return containsAny(name, "session", "cookie", "会话")
}

func isAPIUsernameField(name string) bool {
	return containsAny(name, "api username", "api user", "api_username", "token username", "token user")
}

func isTokenField(name string) bool {
	return containsAny(name, "api token", "api_token", "api key", "api_key", "apikey", "bearer", "access token", "personal access token", "drf token", "jwt", "token", "credential", "令牌", "密钥", "钥匙")
}

func isPasswordField(name string) bool {
	return containsAny(name, "password", "passwd", "pwd", "密码")
}

func isAccountField(ftype, name string) bool {
	if ftype == "email" {
		return true
	}
	return containsAny(name, "email", "e-mail", "username", "user name", "account", "login", "phone", "账号", "邮箱", "用户名")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
