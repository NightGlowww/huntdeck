package config

// Kind is how an editable setting is entered.
type Kind string

// Kinds of editable settings.
const (
	KindText   Kind = "text"
	KindSecret Kind = "secret" // never shown again once saved
	KindBool   Kind = "bool"
	KindNumber Kind = "number"
)

// Field describes an application setting. Name is its stable configuration ID
// and one-time legacy import name, not a request to edit an environment file.
// Process/image locations stay in BootstrapSource rather than this UI catalog.
type Field struct {
	Name  string // stable identifier used by forms, storage and legacy import
	Group string // the platform's name, "huntmail" or "network"
	Label string
	Kind  Kind
	Help  string
	// Default is the value used when it's unset, shown as a hint.
	Default string
	// Aliases are other variables read for it when it isn't set
	// (H1_OTP for H1_TOTP_SECRET).
	Aliases []string
}

// Secret reports whether the field's value is never shown.
func (f Field) Secret() bool { return f.Kind == KindSecret }

// Groups of editable fields, in the order Settings shows them.
const (
	GroupHackerOne = "hackerone"
	GroupBugcrowd  = "bugcrowd"
	GroupIntigriti = "intigriti"
	GroupYesWeHack = "yeswehack"
	GroupVulBox    = "vulbox"
	GroupIssueHunt = "issuehunt"
	GroupGObugfree = "gobugfree"
	GroupInspectiv = "inspectiv"
	GroupCyberBay  = "cyberbay"
	GroupHuntMail  = "huntmail"
	GroupNetwork   = "network"
	// GroupAI is the optional model: an OpenAI-compatible endpoint that reads
	// a program's policy and states the rules it sets.
	GroupAI = "ai"
	// GroupPojia is the disclosed-report library: POJIA answers what a program
	// has historically paid for.
	GroupPojia = "pojia"
	// GroupScan is the scanner the handoff sends targets to.
	GroupScan = "scan"
	// GroupJev is the decision model: a typed, calibrated judgement asked
	// before a consequential action, never in place of the deterministic checks.
	GroupJev = "jev"
	// GroupOnePassword connects a 1Password Service Account or Connect server
	// so platform credentials can be stored as immutable op:// references.
	GroupOnePassword = "onepassword"
)

// credentialFields are the original account and integration fields.
var credentialFields = []Field{
	{Name: "H1_USERNAME", Group: GroupHackerOne, Label: "API username", Kind: KindText,
		Help: "From hackerone.com/settings/api_token/edit, with the token."},
	{Name: "H1_TOKEN", Group: GroupHackerOne, Label: "API token", Kind: KindSecret},
	{Name: "H1_EMAIL", Group: GroupHackerOne, Label: "Website email", Kind: KindText,
		Help: "Optional website login, for private programs' stats and invitations. It signs in in the login browser."},
	{Name: "H1_PASSWORD", Group: GroupHackerOne, Label: "Website password", Kind: KindSecret},
	{Name: "H1_TOTP_SECRET", Group: GroupHackerOne, Label: "2FA secret", Kind: KindSecret, Aliases: []string{"H1_OTP"},
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "H1_RATE", Group: GroupHackerOne, Label: "Requests per second", Kind: KindNumber, Default: "5", Help: "0.1 to 10."},
	{Name: "H1_CONCURRENCY", Group: GroupHackerOne, Label: "Parallel scope fetches", Kind: KindNumber, Default: "4", Help: "1 to 16."},
	{Name: "H1_AUTO_ACCEPT", Group: GroupHackerOne, Label: "Accept invitations as they come", Kind: KindBool,
		Help: "Accepts each new invitation by itself (a few minutes after a poll lists it), then reads the program and asks for its test credentials. Off: you accept them on the Board. Needs the website login."},

	{Name: "BC_EMAIL", Group: GroupBugcrowd, Label: "Email", Kind: KindText,
		Help: "Signs in in the login browser; HuntDeck signs in again by itself whenever the session ends."},
	{Name: "BC_PASSWORD", Group: GroupBugcrowd, Label: "Password", Kind: KindSecret},
	{Name: "BC_TOTP_SECRET", Group: GroupBugcrowd, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), shown when you add the app in Bugcrowd's 2FA settings."},
	{Name: "BC_SESSION", Group: GroupBugcrowd, Label: "Session cookie", Kind: KindSecret,
		Help: "Instead of a login: _bugcrowd_session from your browser. Lasts about 14 days."},
	{Name: "BC_PUBLIC_ONLY", Group: GroupBugcrowd, Label: "Public programs without an account", Kind: KindBool},
	{Name: "BC_RATE", Group: GroupBugcrowd, Label: "Requests per second", Kind: KindNumber, Default: "1",
		Help: "0.1 to 3. Bugcrowd's firewall blocks fast clients for hours."},
	{Name: "BC_CONCURRENCY", Group: GroupBugcrowd, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},
	{Name: "BC_AUTO_ACCEPT", Group: GroupBugcrowd, Label: "Accept invitations as they come", Kind: KindBool,
		Help: "Accepts each new invitation by itself (a few minutes after a poll lists it), then reads the program and asks for its test credentials. Off: you accept them on the Board."},

	{Name: "IT_TOKEN", Group: GroupIntigriti, Label: "API token", Kind: KindSecret,
		Help: "A personal access token, from your Intigriti profile > Personal access tokens."},
	{Name: "IT_EMAIL", Group: GroupIntigriti, Label: "Website email", Kind: KindText,
		Help: "Optional web login, for the program stats the API lacks. Its first login runs in the login browser, through the proxy."},
	{Name: "IT_PASSWORD", Group: GroupIntigriti, Label: "Website password", Kind: KindSecret},
	{Name: "IT_TOTP_SECRET", Group: GroupIntigriti, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "IT_RATE", Group: GroupIntigriti, Label: "Requests per second", Kind: KindNumber, Default: "2", Help: "0.1 to 10."},
	{Name: "IT_CONCURRENCY", Group: GroupIntigriti, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 8."},
	{Name: "IT_AUTO_ACCEPT", Group: GroupIntigriti, Label: "Accept invitations as they come", Kind: KindBool,
		Help: "Accepts each new invitation by itself (a few minutes after a poll lists it), then reads the program and asks for its test credentials. Off: you accept them on the Board. Needs the web login."},

	{Name: "YWH_EMAIL", Group: GroupYesWeHack, Label: "Email", Kind: KindText,
		Help: "For private invites. Signs in in the login browser; the token then renews itself."},
	{Name: "YWH_PASSWORD", Group: GroupYesWeHack, Label: "Password", Kind: KindSecret},
	{Name: "YWH_TOTP_SECRET", Group: GroupYesWeHack, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "YWH_TOKEN", Group: GroupYesWeHack, Label: "Bearer token", Kind: KindSecret,
		Help: "Instead of a login: a token from your browser. It expires within hours."},
	{Name: "YWH_PUBLIC_ONLY", Group: GroupYesWeHack, Label: "Public programs without an account", Kind: KindBool},
	{Name: "YWH_RATE", Group: GroupYesWeHack, Label: "Requests per second", Kind: KindNumber, Default: "2", Help: "0.1 to 5."},
	{Name: "YWH_CONCURRENCY", Group: GroupYesWeHack, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "VB_ACCOUNT", Group: GroupVulBox, Label: "Account", Kind: KindText,
		Help: "Username, phone number or email. Signs in in the login browser (open Settings › Browser to watch and finish any CAPTCHA live)."},
	{Name: "VB_PASSWORD", Group: GroupVulBox, Label: "Password", Kind: KindSecret},
	{Name: "VB_TOTP_SECRET", Group: GroupVulBox, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "VB_SESSION", Group: GroupVulBox, Label: "Session token", Kind: KindSecret,
		Help: "Instead of a login: vulbox_token or a Cookie header from your browser."},
	{Name: "VB_AUTO_JOIN", Group: GroupVulBox, Label: "Auto-join eligible projects", Kind: KindBool, Default: "true",
		Help: "Confirm and join projects or agreements that unlock scope, skipping any that require a deposit or ticket."},
	{Name: "VB_PUBLIC_ONLY", Group: GroupVulBox, Label: "Public programs without an account", Kind: KindBool},
	{Name: "VB_RATE", Group: GroupVulBox, Label: "Requests per second", Kind: KindNumber, Default: "1",
		Help: "0.1 to 5. Keep it polite for VulBox's firewall."},
	{Name: "VB_CONCURRENCY", Group: GroupVulBox, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "IH_API_KEY", Group: GroupIssueHunt, Label: "API key", Kind: KindSecret,
		Help: "A User API key from issuehunt.io > Preferences > API."},
	{Name: "IH_PUBLIC_ONLY", Group: GroupIssueHunt, Label: "Public programs without an account", Kind: KindBool},
	{Name: "IH_RATE", Group: GroupIssueHunt, Label: "Requests per second", Kind: KindNumber, Default: "1.5", Help: "0.1 to 5."},
	{Name: "IH_CONCURRENCY", Group: GroupIssueHunt, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "GBF_EMAIL", Group: GroupGObugfree, Label: "Email", Kind: KindText,
		Help: "Signs in to GObugfree's Keycloak login in the login browser."},
	{Name: "GBF_PASSWORD", Group: GroupGObugfree, Label: "Password", Kind: KindSecret},
	{Name: "GBF_TOTP_SECRET", Group: GroupGObugfree, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "GBF_TOKEN", Group: GroupGObugfree, Label: "API token", Kind: KindSecret,
		Help: "Instead of a login: a Bearer JWT, OAuth refresh token, or session cookie from your browser."},
	{Name: "GBF_PUBLIC_ONLY", Group: GroupGObugfree, Label: "Public programs without an account", Kind: KindBool},
	{Name: "GBF_RATE", Group: GroupGObugfree, Label: "Requests per second", Kind: KindNumber, Default: "1.5", Help: "0.1 to 5."},
	{Name: "GBF_CONCURRENCY", Group: GroupGObugfree, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "INS_EMAIL", Group: GroupInspectiv, Label: "Email", Kind: KindText,
		Help: "Signs in to app.inspectiv.com in the login browser (open Settings › Browser to watch and solve any reCAPTCHA live)."},
	{Name: "INS_PASSWORD", Group: GroupInspectiv, Label: "Password", Kind: KindSecret},
	{Name: "INS_TOKEN", Group: GroupInspectiv, Label: "API token", Kind: KindSecret,
		Help: "Instead of a login: the 40-character token from your browser, as 40 hex digits or Token <hex>."},
	{Name: "INS_RATE", Group: GroupInspectiv, Label: "Requests per second", Kind: KindNumber, Default: "1.5", Help: "0.1 to 5."},
	{Name: "INS_CONCURRENCY", Group: GroupInspectiv, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "CB_EMAIL", Group: GroupCyberBay, Label: "Email or phone", Kind: KindText,
		Help: "Email or +<country>-<phone>. Signs in via community.cyberbay.tech in the login browser (open Settings › Browser to solve any reCAPTCHA live)."},
	{Name: "CB_PASSWORD", Group: GroupCyberBay, Label: "Password", Kind: KindSecret},
	{Name: "CB_TOTP_SECRET", Group: GroupCyberBay, Label: "2FA secret", Kind: KindSecret,
		Help: "The authenticator app's secret (base32), if 2FA is on."},
	{Name: "CB_TOKEN", Group: GroupCyberBay, Label: "API token", Kind: KindSecret,
		Help: "Instead of a login: the accessToken or Cookie header from your browser."},
	{Name: "CB_RATE", Group: GroupCyberBay, Label: "Requests per second", Kind: KindNumber, Default: "1.5", Help: "0.1 to 5."},
	{Name: "CB_CONCURRENCY", Group: GroupCyberBay, Label: "Parallel scope fetches", Kind: KindNumber, Default: "2", Help: "1 to 4."},

	{Name: "HUNTMAIL_URL", Group: GroupHuntMail, Label: "Address", Kind: KindSecret,
		Help: "Your HuntMail's address with its base path, as its setup printed it: https://<worker>.<subdomain>.workers.dev/<base path>. Kept secret like the key."},
	{Name: "HUNTMAIL_API_KEY", Group: GroupHuntMail, Label: "API key", Kind: KindSecret},
	{Name: "HUNTMAIL_DOMAINS", Group: GroupHuntMail, Label: "Domains for new addresses", Kind: KindText,
		Help: "Comma-separated, such as example.com, example.net. Empty: the domains HuntMail was set up for."},

	{Name: "HUNTDECK_PROXY", Group: GroupNetwork, Label: "Proxy", Kind: KindSecret,
		Help: "For all platform traffic and the login browser, such as http://user:password@host:port (http:// for the login browser) or socks5://host:port."},
	{Name: "HUNTDECK_CHROME_TIMEZONE", Group: GroupNetwork, Label: "Login browser's time zone", Kind: KindText,
		Help: "Should match the proxy's country, such as America/New_York."},
	{Name: "HUNTDECK_AI_BASE_URL", Group: GroupAI, Label: "Endpoint", Kind: KindText,
		Help: "An OpenAI-compatible base URL, e.g. https://api.openai.com/v1 or a local server."},
	{Name: "HUNTDECK_AI_MODEL", Group: GroupAI, Label: "Model", Kind: KindText,
		Help: "The model name the endpoint knows, e.g. gpt-4o-mini."},
	{Name: "HUNTDECK_AI_KEY", Group: GroupAI, Label: "API key", Kind: KindSecret,
		Help: "Sent as a bearer token. Left empty for a local server that needs none."},

	{Name: "HUNTDECK_POJIA_KEY", Group: GroupPojia, Label: "API key", Kind: KindSecret,
		Help: "From cve.pojia.ai. Fuels the disclosed-history panel on a program page."},
	{Name: "HUNTDECK_POJIA_URL", Group: GroupPojia, Label: "Endpoint", Kind: KindText,
		Default: "https://cve.pojia.ai/mcp",
		Help:    "Its MCP endpoint; leave at the default unless you run your own."},

	{Name: "HUNTDECK_SCAN_URL", Group: GroupScan, Label: "Endpoint", Kind: KindText,
		Help: "A ScopeSentry instance, e.g. http://10.0.8.4:8082. The handoff calls its MCP endpoint."},
	{Name: "HUNTDECK_SCAN_KEY", Group: GroupScan, Label: "MCP key", Kind: KindSecret,
		Help: "An ssk_ key scoped to task:write, task:read, node:read, template:read, project:read and project:write."},
	{Name: "HUNTDECK_JEV_KEY", Group: GroupJev, Label: "API key", Kind: KindSecret,
		Help: "From typesafe.ai. Asked before a scan handoff; a block or confirm answer stands it down."},
	{Name: "HUNTDECK_JEV_MODEL", Group: GroupJev, Label: "Model", Kind: KindText,
		Default: "jev-latest",
		Help:    "jev-latest, or jev-preview for the next version."},
	{Name: "HUNTDECK_JEV_URL", Group: GroupJev, Label: "Endpoint", Kind: KindText,
		Default: "https://api.typesafe.ai",
		Help:    "Leave at the default unless you proxy it."},
	{Name: "HUNTDECK_DECISION_PROVIDER", Group: GroupJev, Label: "Provider", Kind: KindText,
		Default: "typesafe",
		Help:    "typesafe, bailian, cloudflare or openai. The first three speak the same protocol; only the address and credentials differ."},
	{Name: "HUNTDECK_CF_ACCOUNT_ID", Group: GroupJev, Label: "Cloudflare account", Kind: KindText,
		Help: "Only for the cloudflare provider: the account whose Workers AI runs clef-flash."},
	{Name: "HUNTDECK_BAILIAN_WORKSPACE_ID", Group: GroupJev, Label: "Bailian workspace", Kind: KindText,
		Help: "Only for the bailian provider: the workspace id sent with each request."},
	{Name: "HUNTDECK_JEV_PROXY", Group: GroupJev, Label: "Proxy", Kind: KindSecret,
		Help: "An HTTP proxy the call leaves through, for a host whose direct egress TypeSafe refuses by region."},

	{Name: "HUNTDECK_1PASSWORD_PROVIDER", Group: GroupOnePassword, Label: "Connection mode", Kind: KindText,
		Default: "service_account",
		Help:    "Use a 1Password Service Account token (works in one container with any plan) or a self-hosted 1Password Connect server."},
	{Name: "HUNTDECK_1PASSWORD_TOKEN", Group: GroupOnePassword, Label: "Access token", Kind: KindSecret,
		Help: "A read-only 1Password Service Account token (ops_…) scoped to your HuntDeck vault, or a 1Password Connect bearer token."},
	{Name: "HUNTDECK_1PASSWORD_URL", Group: GroupOnePassword, Label: "Connect server address", Kind: KindText,
		Help: "For 1Password Connect only, such as http://127.0.0.1:8081 or https://connect.example.com."},
	{Name: "HUNTDECK_1PASSWORD_VAULT", Group: GroupOnePassword, Label: "Default vault", Kind: KindText,
		Help: "Optional vault name or ID to pre-select when binding platform accounts."},
	{Name: "HUNTDECK_1PASSWORD_PROXY", Group: GroupOnePassword, Label: "Proxy", Kind: KindSecret,
		Help: "Optional HTTP(S) or SOCKS5 proxy for 1Password Connect requests."},
	{Name: "HUNTDECK_1PASSWORD_ENVIRONMENT", Group: GroupOnePassword, Label: "Environment", Kind: KindText,
		Help: "Optional 1Password Environment name or ID (Service Account mode). Unset platform and integration fields load automatically from this environment."},
	{Name: "HUNTDECK_1PASSWORD_CREDS_VAULT", Group: GroupOnePassword, Label: "Test credentials vault", Kind: KindText,
		Help: "Optional dedicated vault name or ID for synced program test credentials; falls back to the default vault."},
	{Name: "HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS", Group: GroupOnePassword, Label: "Auto-sync test credentials", Kind: KindBool, Default: "false",
		Help: "Automatically save newly claimed or rotated program test credentials to 1Password (needs write permission on the target vault)."},
}

// IsOnePasswordEnvironmentField reports whether name may be loaded from a
// 1Password Environment as a fallback for unset settings. It strictly
// allow-lists the 9 bug bounty platforms and 6 integration groups (huntmail,
// network, ai, pojia, scan, jev), refusing 1Password settings, access gates,
// and deployment/bootstrap fields.
func IsOnePasswordEnvironmentField(name string) bool {
	if name == "HUNTDECK_PASSWORD" || name == "HUNTDECK_ALLOWED_HOSTS" || name == "HUNTDECK_READ_ONLY" {
		return false
	}
	f, ok := EditableField(name)
	if !ok {
		return false
	}
	switch f.Group {
	case GroupHackerOne, GroupBugcrowd, GroupIntigriti, GroupYesWeHack,
		GroupVulBox, GroupIssueHunt, GroupGObugfree, GroupInspectiv, GroupCyberBay,
		GroupHuntMail, GroupNetwork, GroupAI, GroupPojia, GroupScan, GroupJev:
		return true
	default:
		return false
	}
}

// EditableField returns the editable field called name.
func EditableField(name string) (Field, bool) {
	for _, f := range Editable {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// Overlay returns a Source in which saved values (by variable name; "" for
// one cleared in Settings) take precedence over src. A saved value hides
// the variable's NAME_FILE and aliases, so they don't clash with it.
func (s Source) Overlay(saved map[string]string) Source {
	if len(saved) == 0 {
		return s
	}
	hidden := map[string]bool{}
	for name := range saved {
		hidden[name+"_FILE"] = true
		if f, ok := ManagedField(name); ok {
			for _, a := range f.Aliases {
				hidden[a], hidden[a+"_FILE"] = true, true
			}
		}
	}
	return Source{
		LookupEnv: func(name string) (string, bool) {
			if v, ok := saved[name]; ok {
				return v, true
			}
			if hidden[name] {
				return "", false
			}
			return s.LookupEnv(name)
		},
		ReadFile: s.ReadFile,
	}
}

// Fallback returns a Source that looks up s first and falls back to defaults
// when a variable is missing or empty in s (and its NAME_FILE is unset).
func (s Source) Fallback(defaults map[string]string) Source {
	if len(defaults) == 0 {
		return s
	}
	return Source{
		LookupEnv: func(name string) (string, bool) {
			if s.LookupEnv != nil {
				if v, ok := s.LookupEnv(name); ok && v != "" {
					return v, true
				}
				if _, hasFile := s.LookupEnv(name + "_FILE"); hasFile {
					return "", false
				}
			}
			if dv, ok := defaults[name]; ok && dv != "" {
				return dv, true
			}
			if s.LookupEnv != nil {
				return s.LookupEnv(name)
			}
			return "", false
		},
		ReadFile: s.ReadFile,
	}
}

// Lookup returns the field's value in src (from NAME, NAME_FILE or an
// alias) and whether it's set to anything. A file that can't be read
// counts as unset; Load reports it.
func (s Source) Lookup(f Field) (string, bool) {
	for _, name := range append([]string{f.Name}, f.Aliases...) {
		r := resolver{src: s}
		if v := r.get(name, ""); v != "" && len(r.errs) == 0 {
			return v, true
		}
	}
	return "", false
}
