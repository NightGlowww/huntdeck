package config

import (
	"errors"
	"fmt"
	"strings"
)

// These are product settings groups; environment names remain internal legacy
// identifiers so existing handlers and encrypted values retain their identity.
const (
	GroupAccess     = "access"
	GroupDisplay    = "display"
	GroupBrowser    = "browser"
	GroupSources    = "sources"
	GroupDeployment = "deployment"
)

var applicationFields = []Field{
	{Name: "HUNTDECK_PASSWORD", Group: GroupAccess, Label: "Access password", Kind: KindSecret},
	{Name: "HUNTDECK_ALLOWED_HOSTS", Group: GroupAccess, Label: "Allowed hosts", Kind: KindText},
	{Name: "HUNTDECK_CLIENT_IP_HEADER", Group: GroupAccess, Label: "Client IP header", Kind: KindText},
	{Name: "HUNTDECK_LANGUAGE", Group: GroupDisplay, Label: "Language", Kind: KindText, Default: "auto"},
	{Name: "HUNTDECK_EXCHANGE_RATES", Group: GroupDisplay, Label: "Convert earnings to USD", Kind: KindBool, Default: "true"},
	{Name: "HUNTDECK_CHROME_HEADLESS", Group: GroupBrowser, Label: "Headless login browser", Kind: KindBool},
	{Name: "HUNTDECK_CHROME_1PASSWORD_EXT", Group: GroupBrowser, Label: "1Password browser extension", Kind: KindBool, Help: "Enable the pre-installed 1Password Chrome extension in Settings › Browser for autofill and Passkey sign-ins."},
	{Name: "HUNTDECK_VNC", Group: GroupBrowser, Label: "Live browser viewer", Kind: KindText},
	{Name: "HUNTDECK_SOURCES", Group: GroupSources, Label: "Custom sources", Kind: KindText},
	{Name: "HUNTDECK_SOURCES_INTERVAL", Group: GroupSources, Label: "Source refresh interval", Kind: KindText, Default: "1h"},
	{Name: "HUNTDECK_SCAN_READ_BATCH", Group: GroupScan, Label: "Tasks read per scan update", Kind: KindNumber, Default: "8"},
	{Name: "HUNTDECK_LOG_LEVEL", Group: GroupDeployment, Label: "Log level", Kind: KindText, Default: "info"},
	{Name: "HUNTDECK_LOG_FORMAT", Group: GroupDeployment, Label: "Log format", Kind: KindText, Default: "text"},
	{Name: "HUNTDECK_SEED_URL", Group: GroupDeployment, Label: "Starter seed address", Kind: KindText, Default: DefaultSeedURL},
	{Name: "HUNTDECK_FEEDBACK_EMAIL", Group: GroupDeployment, Label: "Feedback email", Kind: KindText},
	{Name: "HUNTDECK_PUBLIC_URL", Group: GroupDeployment, Label: "Public address", Kind: KindText},
	{Name: "HUNTDECK_REPO_URL", Group: GroupDeployment, Label: "Source repository", Kind: KindText},
	{Name: "HUNTDECK_X_ACCOUNT", Group: GroupDeployment, Label: "X account", Kind: KindText},
	{Name: "HUNTDECK_TURNSTILE_SITEKEY", Group: GroupDeployment, Label: "Turnstile site key", Kind: KindText},
}

// Editable is the product's configurable field catalog. Preference-owned fields
// below retain their existing settings-page controls and storage owner.
var Editable = appendFields(credentialFields, applicationFields)

// Managed includes every functional value that must never fall back to the
// environment after Initialize. Timezone and polling use existing preferences.
var Managed = appendFields(Editable, preferenceFields())

func appendFields(groups ...[]Field) []Field {
	var out []Field
	for _, fields := range groups {
		out = append(out, fields...)
	}
	return out
}

func preferenceFields() []Field {
	fields := []Field{{Name: "HUNTDECK_TIMEZONE", Group: GroupDisplay, Label: "Time zone", Kind: KindText, Default: DefaultTimezone}}
	for _, p := range PollingFields {
		fields = append(fields, Field{Name: p.Prefix + "_QUICK_INTERVAL", Group: p.Platform, Label: "Quick poll interval", Kind: KindText}, Field{Name: p.Prefix + "_FULL_INTERVAL", Group: p.Platform, Label: "Full poll interval", Kind: KindText})
	}
	return fields
}

// PollingField identifies the legacy inputs owned by platform.* preferences.
type PollingField struct{ Platform, Prefix string }

var PollingFields = []PollingField{
	{GroupHackerOne, "H1"}, {GroupBugcrowd, "BC"}, {GroupIntigriti, "IT"}, {GroupYesWeHack, "YWH"},
	{GroupVulBox, "VB"}, {GroupIssueHunt, "IH"}, {GroupGObugfree, "GBF"}, {GroupInspectiv, "INS"}, {GroupCyberBay, "CB"},
}

func ManagedField(name string) (Field, bool) {
	for _, f := range Managed {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// BootstrapNames are process/image locations and the public read-only deployment
// boundary. Normal users configure application behavior in the product.
var BootstrapNames = []string{"HUNTDECK_DATA_DIR", "HUNTDECK_LISTEN", "HUNTDECK_READ_ONLY", "HUNTDECK_CHROME", "HUNTDECK_NOVNC_DIR"}

// BootstrapSource cannot be poisoned by stale functional variables before the
// database is opened. Only explicit deployment inputs (and their files) survive.
func BootstrapSource(src Source) Source {
	return Source{LookupEnv: func(name string) (string, bool) {
		canonical := strings.TrimSuffix(name, "_FILE")
		for _, allowed := range BootstrapNames {
			if canonical == allowed && src.LookupEnv != nil {
				return src.LookupEnv(name)
			}
		}
		return "", false
	}, ReadFile: src.ReadFile}
}

// LegacyValue resolves one legacy input without swallowing file errors. Presence
// is separate from value: an explicitly empty canonical value masks its alias.
// Errors name only the field, never a value, path, URL or secret file contents.
func LegacyValue(src Source, f Field) (string, bool, error) {
	if src.LookupEnv == nil {
		return "", false, nil
	}
	var selected string
	found := false
	for _, name := range append([]string{f.Name}, f.Aliases...) {
		value, hasValue := src.LookupEnv(name)
		path, hasFile := src.LookupEnv(name + "_FILE")
		if hasValue && hasFile {
			return "", false, fmt.Errorf("%s: both the legacy value and its file are configured", f.Name)
		}
		if hasFile {
			if src.ReadFile == nil {
				return "", false, fmt.Errorf("%s: legacy credential file cannot be read", f.Name)
			}
			data, err := src.ReadFile(path)
			if err != nil {
				return "", false, fmt.Errorf("%s: legacy credential file cannot be read", f.Name)
			}
			value = strings.TrimSpace(string(data))
		}
		if !found && (hasValue || hasFile) {
			selected, found = value, true
		}
	}
	return selected, found, nil
}

// ValidateManaged uses the same runtime parsing and cross-field rules while
// ensuring stored values can never be supplemented by functional environment.
func ValidateManaged(src Source, values map[string]string) error {
	cfg, err := Load(BootstrapSource(src).Overlay(values))
	if err != nil {
		return err
	}
	return Check(cfg)
}

// ErrUnmanagedField is an attempted write outside application configuration.
var ErrUnmanagedField = errors.New("not an application setting")

// ManagedValues removes unknown or bootstrap keys from application ciphertext.
// Old retired fields may be retained during migration, but never become inputs.
func ManagedValues(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for name, value := range values {
		if _, ok := ManagedField(name); ok {
			out[name] = value
		}
	}
	return out
}

// ReadOnlySetting identifies instance access/display metadata that does not
// enable private platform access or external integrations on a public copy.
func ReadOnlySetting(name string) bool {
	f, ok := ManagedField(name)
	if !ok {
		return false
	}
	return f.Group == GroupAccess || f.Group == GroupDisplay || f.Group == GroupDeployment
}
