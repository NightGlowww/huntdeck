package config

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every parsed legacy name is classified and documented. Normal deployment
// examples contain only bootstrap inputs; application features belong in the
// product and their old variable names remain in the migration reference.
func TestEnvVarsAreDocumented(t *testing.T) {
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	env, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	keys := regexp.MustCompile(`r\.(?:get|bool|int|float|duration)\("([A-Z0-9_]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(keys) < 90 {
		t.Fatalf("only %d variables found: did the accessor change?", len(keys))
	}
	for _, m := range keys {
		key := m[1]
		if !strings.Contains(string(doc), key) {
			t.Errorf("%s is read but not in docs/configuration.md", key)
		}
		bootstrap := slices.Contains(BootstrapNames, key)
		managed := slices.ContainsFunc(Managed, func(f Field) bool { return f.Name == key || slices.Contains(f.Aliases, key) })
		if !bootstrap && !managed {
			t.Errorf("%s has no bootstrap/application ownership", key)
		}
		if bootstrap && !strings.Contains(string(env), key) {
			t.Errorf("bootstrap input %s is missing from the deployment reference", key)
		}
		if managed && strings.Contains(string(env), key+"=") {
			t.Errorf("application setting %s is still offered as deployment configuration", key)
		}
	}
}
