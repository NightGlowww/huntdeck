package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestManagedRegistryCoversEveryRuntimeInput(t *testing.T) {
	code, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, name := range BootstrapNames {
		known[name] = true
	}
	for _, field := range Managed {
		if known[field.Name] {
			t.Fatalf("input classified twice: %s", field.Name)
		}
		known[field.Name] = true
		for _, alias := range field.Aliases {
			if known[alias] {
				t.Fatalf("alias classified twice: %s", alias)
			}
			known[alias] = true
		}
	}
	inputs := regexp.MustCompile(`r\.(?:get|duration|bool|float|int)\("([A-Z0-9_]+)"`).FindAllStringSubmatch(string(code), -1)
	if len(inputs) < 100 {
		t.Fatal("runtime configuration inventory is incomplete")
	}
	for _, input := range inputs {
		if !known[input[1]] {
			t.Errorf("unclassified runtime input: %s", input[1])
		}
	}
	for _, field := range Editable {
		if _, ok := ManagedField(field.Name); !ok {
			t.Errorf("editable field is not application-owned: %s", field.Name)
		}
	}
}

func TestBootstrapCannotReadFunctionalEnvironment(t *testing.T) {
	for _, field := range Managed {
		t.Run(field.Name, func(t *testing.T) {
			env := map[string]string{"HUNTDECK_LISTEN": "127.0.0.1:8181", "HUNTDECK_DATA_DIR": "/fixture", "HUNTDECK_READ_ONLY": "true", field.Name: "invalid-functional-value", field.Name + "_FILE": "/must-not-read"}
			for _, alias := range field.Aliases {
				env[alias] = "invalid"
				env[alias+"_FILE"] = "/must-not-read"
			}
			reads := 0
			src := source(env, nil)
			src.ReadFile = func(string) ([]byte, error) { reads++; return nil, os.ErrPermission }
			cfg, err := Load(BootstrapSource(src))
			if err != nil || cfg.Listen != "127.0.0.1:8181" || cfg.DataDir != "/fixture" || !cfg.ReadOnly || reads != 0 {
				t.Fatalf("functional environment reached bootstrap: error=%v file_reads=%d", err, reads)
			}
			if cfg.Password != "" || cfg.Proxy != nil || cfg.HackerOne.Enabled() {
				t.Fatal("functional credential survived bootstrap masking")
			}
		})
	}
}

func TestLegacyReadErrorsDoNotLeakInputs(t *testing.T) {
	f, _ := ManagedField("H1_TOKEN")
	const secretPath = "/fixture/secret-sensitive-location"
	for _, env := range []map[string]string{{"H1_TOKEN": "sensitive-inline-value", "H1_TOKEN_FILE": secretPath}, {"H1_TOKEN_FILE": secretPath}} {
		_, _, err := LegacyValue(source(env, nil), f)
		if err == nil || strings.Contains(err.Error(), secretPath) || strings.Contains(err.Error(), "sensitive-inline-value") {
			t.Fatal("legacy read did not fail safely")
		}
	}
	f, _ = ManagedField("H1_TOTP_SECRET")
	value, set, err := LegacyValue(source(map[string]string{"H1_TOTP_SECRET": "", "H1_OTP": "alias-value"}, nil), f)
	if err != nil || !set || value != "" {
		t.Fatal("an explicitly empty canonical value did not mask its alias")
	}
}

func TestEndpointValidationDoesNotRevealCredentials(t *testing.T) {
	for _, key := range []string{"HUNTDECK_AI_BASE_URL", "HUNTDECK_JEV_URL", "HUNTDECK_SCAN_URL", "HUNTDECK_POJIA_URL", "HUNTDECK_PUBLIC_URL", "HUNTDECK_REPO_URL"} {
		t.Run(key, func(t *testing.T) {
			env := map[string]string{key: "https://username:sensitive-url-password@example.com/v1", "HUNTDECK_AI_MODEL": "fixture"}
			_, err := Load(source(env, nil))
			if err == nil || strings.Contains(err.Error(), "sensitive-url-password") || strings.Contains(err.Error(), "username") {
				t.Fatal("embedded credentials were accepted or exposed")
			}
		})
	}
	field, ok := EditableField("HUNTDECK_JEV_PROXY")
	if !ok || !field.Secret() {
		t.Fatal("a proxy containing credentials would be echoed into the page")
	}
}

func TestLegacyAliasMatchesRuntimeResolver(t *testing.T) {
	field, _ := ManagedField("H1_TOTP_SECRET")
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"canonical", map[string]string{"H1_TOTP_SECRET": "canonical", "H1_OTP": "alias"}},
		{"explicit-empty-canonical", map[string]string{"H1_TOTP_SECRET": "", "H1_OTP": "alias"}},
		{"alias", map[string]string{"H1_OTP": "alias"}},
		{"canonical-with-unreadable-alias-file", map[string]string{"H1_TOTP_SECRET": "canonical", "H1_OTP_FILE": "/missing"}},
		{"alias-file-conflict", map[string]string{"H1_OTP": "alias", "H1_OTP_FILE": "/missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := source(tc.env, nil)
			runtime, runtimeErr := Load(src)
			migrated, _, migrationErr := LegacyValue(src, field)
			if (runtimeErr == nil) != (migrationErr == nil) {
				t.Fatalf("legacy import and actual runtime disagree about validity: runtime=%v migration=%v", runtimeErr, migrationErr)
			}
			if runtimeErr == nil && runtime.HackerOne.TOTPSecret.Reveal() != migrated {
				t.Fatal("legacy import changes the effective 2FA value")
			}
			t.Logf("actual loader accepted=%v; effective TOTP empty=%v; import agrees=%v", runtimeErr == nil, runtime.HackerOne.TOTPSecret == "", (runtimeErr == nil) == (migrationErr == nil) && (runtimeErr != nil || runtime.HackerOne.TOTPSecret.Reveal() == migrated))
		})
	}
}
