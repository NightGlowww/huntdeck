package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Five integration links shared one icon - every one drew the same </> glyph, so
// the rail said "these are all the same kind of thing", which is the opposite of
// what a rail is for. This reads the layout and requires each link's icon to
// differ from its neighbours'.
func TestIntegrationLinksHaveDistinctIcons(t *testing.T) {
	b, err := os.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	// Each <a href="/x"...><svg ...><use href="#i-y"/></svg>
	link := regexp.MustCompile(`<a href="(/(?:api|mcp|pojia|scan|llm))"[^>]*>\s*<svg[^>]*>\s*<use href="(#[a-z0-9-]+)"`)
	seen := map[string]string{}
	matches := link.FindAllStringSubmatch(body, -1)
	if len(matches) < 5 {
		t.Fatalf("found %d integration links, want 5: is the pattern looking?", len(matches))
	}
	for _, m := range matches {
		path, icon := m[1], m[2]
		if prev, ok := seen[icon]; ok {
			t.Errorf("%s and %s share the icon %s", prev, path, icon)
		}
		seen[icon] = path
	}
	// And the icon has to exist in the sprite, or the link renders blank.
	for icon := range seen {
		if !strings.Contains(body, `<symbol id="`+strings.TrimPrefix(icon, "#")+`"`) {
			t.Errorf("%s has no symbol in the sprite", icon)
		}
	}
}

// Every <use href="#..."/> across all templates must name a <symbol> defined in
// layout.html, and every main sidebar link must carry a distinct icon.
func TestAllTemplateSpriteIconsExistAndSidebarDistinct(t *testing.T) {
	layoutBytes, err := os.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	layout := string(layoutBytes)

	symRe := regexp.MustCompile(`<symbol id="([a-z0-9-]+)"`)
	symbols := map[string]bool{}
	for _, m := range symRe.FindAllStringSubmatch(layout, -1) {
		symbols[m[1]] = true
	}

	useRe := regexp.MustCompile(`<use href="#([a-z0-9-]+)"`)
	for _, dir := range []string{"templates", "templates/partials"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".html") {
				continue
			}
			b, err := os.ReadFile(dir + "/" + ent.Name())
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range useRe.FindAllStringSubmatch(string(b), -1) {
				if !symbols[m[1]] {
					t.Errorf("%s/%s references missing sprite symbol #%s", dir, ent.Name(), m[1])
				}
			}
		}
	}

	// Main sidebar nav links between <nav ... id="main-nav"> and </nav> use distinct icons.
	navStart := strings.Index(layout, `id="main-nav"`)
	navEnd := strings.Index(layout[navStart:], `</nav>`)
	navHTML := layout[navStart : navStart+navEnd]
	navLinkRe := regexp.MustCompile(`<a\b[^>]*href="([^"]+)"[^>]*>\s*<svg[^>]*>\s*<use href="#([a-z0-9-]+)"`)
	navSeen := map[string]string{}
	for _, m := range navLinkRe.FindAllStringSubmatch(navHTML, -1) {
		href, icon := m[1], m[2]
		if prev, ok := navSeen[icon]; ok {
			t.Errorf("sidebar links %s and %s share icon #%s", prev, href, icon)
		}
		navSeen[icon] = href
	}
	if len(navSeen) < 20 {
		t.Errorf("sidebar unique icons = %d, want >= 20", len(navSeen))
	}
}
