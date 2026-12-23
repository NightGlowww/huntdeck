package web

import "github.com/mdpsec/huntdeck/internal/config"

type accountOption struct {
	Value, Label string
	Selected     bool
}

func (f *accountField) prepareControl() {
	value := f.Value
	if value == "" {
		value = f.Default
	}
	pairs := [][2]string{}
	switch f.Name {
	case "HUNTDECK_LANGUAGE":
		pairs = [][2]string{{"auto", "Follow browser language"}, {"zh", "Chinese"}, {"en", "English"}}
		f.HintKey = "Default interface language for new visits. You can still switch languages anytime from the sidebar."
	case "HUNTDECK_EXCHANGE_RATES":
		f.HintKey = "Fetch daily European Central Bank reference rates to convert non-USD earnings into US dollars."
	case "HUNTDECK_LOG_LEVEL":
		pairs = [][2]string{{"debug", "Debug"}, {"info", "Information"}, {"warn", "Warnings"}, {"error", "Errors"}}
	case "HUNTDECK_LOG_FORMAT":
		pairs = [][2]string{{"text", "Readable text"}, {"json", "Structured JSON"}}
	case "HUNTDECK_DECISION_PROVIDER":
		f.HintKey = "Choose the service that provides the decision model."
		pairs = [][2]string{{"typesafe", "TypeSafe"}, {"bailian", "Bailian"}, {"cloudflare", "Cloudflare"}, {"openai", "OpenAI compatible"}}
	case "HUNTDECK_CF_ACCOUNT_ID":
		f.Provider = "cloudflare"
	case "HUNTDECK_BAILIAN_WORKSPACE_ID":
		f.Provider = "bailian"
	case "HUNTDECK_JEV_URL", "HUNTDECK_JEV_MODEL":
		f.Default = ""
		f.PlaceholderKey = "Use the provider default"
		f.HintKey = "Leave blank to use the selected provider defaults."
	case "HUNTDECK_CHROME_HEADLESS":
		f.HintKey = "Run the login browser without a visible window. Keep off when using the live browser viewer."
	case "HUNTDECK_VNC":
		pairs = [][2]string{{"", "Open when needed"}, {"true", "Keep available"}, {"false", "Disabled"}}
		f.HintKey = "Controls the live browser viewer on Settings › Browser for inspecting or finishing website logins."
	case "HUNTDECK_CLIENT_IP_HEADER":
		f.HintKey = "Only choose a client IP header when your trusted reverse proxy supplies it."
	case "HUNTDECK_ALLOWED_HOSTS":
		f.HintKey = "Additional hostnames used to open HuntDeck, separated by commas. Local addresses remain available."
	case "HUNTDECK_SOURCES":
		f.Multiline = true
		f.HintKey = "One source per line, for example: acme=https://feeds.example.com/programs.json. Use a unique source name and a feed in HuntDeck format."
	case "HUNTDECK_SOURCES_INTERVAL":
		f.HintKey = "How often to refresh your sources, for example 1h or 6h."
	case "HUNTDECK_TURNSTILE_SITEKEY":
		f.HintKey = "Optional Cloudflare Turnstile site key for pre-clearance on a read-only copy behind a Cloudflare challenge."
	case "HUNTDECK_1PASSWORD_PROVIDER":
		pairs = [][2]string{{"service_account", "1Password Service Account"}, {"connect", "1Password Connect Server"}}
	case "HUNTDECK_1PASSWORD_URL":
		f.Provider = "connect"
		f.PlaceholderKey = "https://connect.example.com"
	case "HUNTDECK_1PASSWORD_PROXY":
		f.Provider = "connect"
	case "HUNTDECK_1PASSWORD_VAULT":
		f.PlaceholderKey = "All accessible vaults"
	case "HUNTDECK_CHROME_1PASSWORD_EXT":
		f.HintKey = "Enable the pre-installed 1Password Chrome extension in Settings › Browser for autofill and Passkey sign-ins."
	}
	matched := false
	for _, pair := range pairs {
		selected := pair[0] == value
		matched = matched || selected
		f.Options = append(f.Options, accountOption{Value: pair[0], Label: pair[1], Selected: selected})
	}
	if len(pairs) > 0 && !matched {
		f.Options = append(f.Options, accountOption{Value: value, Label: "Choose a value", Selected: true})
	}
	f.AdvancedControl = f.Name == "HUNTDECK_SEED_URL" || f.Name == "HUNTDECK_FEEDBACK_EMAIL" ||
		f.Name == "HUNTDECK_PUBLIC_URL" || f.Name == "HUNTDECK_REPO_URL" || f.Name == "HUNTDECK_X_ACCOUNT" ||
		f.Name == "HUNTDECK_ALLOWED_HOSTS" || f.Name == "HUNTDECK_CLIENT_IP_HEADER" ||
		f.Name == "HUNTDECK_CHROME_TIMEZONE" || f.Name == "HUNTDECK_TURNSTILE_SITEKEY" ||
		f.Name == "HUNTDECK_1PASSWORD_PROXY"
}

func groupCategory(group string) string {
	if isAccountPlatform(group) {
		return "Platform accounts"
	}
	switch group {
	case config.GroupAccess, config.GroupDisplay, config.GroupBrowser, config.GroupSources, config.GroupDeployment:
		return "Application settings"
	default:
		return "Feature connections"
	}
}
