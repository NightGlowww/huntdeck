package scanhandoff

import (
	"context"
	"log/slog"
	"strings"

	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/store"
)

// MatchProject finds the ScopeSentry project belonging to a HuntDeck program.
// Matching checks exact case-insensitive label/handle first (preferring entries
// whose Tag matches platformName), then slug matches, and finally an unambiguous
// normalized-name match so minor punctuation differences still link reliably.
func MatchProject(projects []scopesentry.Project, platformName, handle, label string) (scopesentry.Project, bool) {
	if len(projects) == 0 {
		return scopesentry.Project{}, false
	}
	plat := strings.TrimSpace(platformName)
	lbl := strings.TrimSpace(label)
	hdl := strings.TrimSpace(handle)
	lblSlug := slug(lbl)
	hdlSlug := slug(hdl)

	pickBest := func(candidates []string) (scopesentry.Project, bool) {
		var ciMatch []scopesentry.Project
		for _, want := range candidates {
			if want == "" {
				continue
			}
			for _, p := range projects {
				if strings.EqualFold(strings.TrimSpace(p.Name), want) {
					ciMatch = append(ciMatch, p)
				}
			}
			if len(ciMatch) > 0 {
				break
			}
		}
		if len(ciMatch) == 0 {
			return scopesentry.Project{}, false
		}
		if plat != "" {
			var platMatched []scopesentry.Project
			for _, p := range ciMatch {
				if strings.EqualFold(strings.TrimSpace(p.Tag), plat) {
					platMatched = append(platMatched, p)
				}
			}
			if len(platMatched) == 1 {
				return platMatched[0], true
			}
			if len(platMatched) > 1 {
				return platMatched[0], true
			}
		}
		return ciMatch[0], true
	}

	if p, ok := pickBest([]string{lbl, hdl}); ok {
		return p, true
	}
	if p, ok := pickBest([]string{lblSlug, hdlSlug}); ok {
		return p, true
	}

	normWant := normalizeProjectKey(lbl)
	if normWant == "" {
		normWant = normalizeProjectKey(hdl)
	}
	if normWant == "" {
		return scopesentry.Project{}, false
	}
	var normHits []scopesentry.Project
	for _, p := range projects {
		if normalizeProjectKey(p.Name) == normWant {
			normHits = append(normHits, p)
		}
	}
	if len(normHits) == 1 {
		return normHits[0], true
	}
	if len(normHits) > 1 && plat != "" {
		var platHits []scopesentry.Project
		for _, p := range normHits {
			if strings.EqualFold(strings.TrimSpace(p.Tag), plat) {
				platHits = append(platHits, p)
			}
		}
		if len(platHits) == 1 {
			return platHits[0], true
		}
	}
	return scopesentry.Project{}, false
}

func normalizeProjectKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func findProjectName(projects []scopesentry.Project, id string) string {
	id = strings.TrimSpace(id)
	for _, p := range projects {
		if strings.TrimSpace(p.ID) == id {
			return p.Name
		}
	}
	return ""
}

func resolveProject(
	ctx context.Context,
	client *scopesentry.Client,
	cfg store.ScanConfig,
	node string,
	projects *[]scopesentry.Project,
	canResolve bool,
	overrideID string,
	group programGroup,
	inScope []string,
	outOfScope []string,
	fallbackTargets []string,
) (id, name string, created bool) {
	if overrideID = strings.TrimSpace(overrideID); overrideID != "" {
		return overrideID, findProjectName(*projects, overrideID), false
	}
	if !canResolve {
		return "", "", false
	}
	if matched, ok := MatchProject(*projects, group.platform, group.handle, group.label); ok {
		return matched.ID, matched.Name, false
	}

	projName := strings.TrimSpace(group.label)
	if projName == "" {
		projName = strings.TrimSpace(group.handle)
	}
	if projName == "" {
		return "", "", false
	}

	scopeTargets := inScope
	if len(scopeTargets) == 0 {
		scopeTargets = fallbackTargets
	}
	if len(scopeTargets) == 0 {
		return "", "", false
	}

	var nodes []string
	if n := strings.TrimSpace(node); n != "" {
		nodes = []string{n}
	}
	newID, err := client.CreateProject(ctx, scopesentry.CreateProjectRequest{
		Name:     projName,
		Tag:      group.platform,
		Target:   strings.Join(scopeTargets, "\n"),
		Ignore:   strings.Join(outOfScope, "\n"),
		Template: cfg.TemplateID,
		Node:     nodes,
	})
	if err != nil {
		if scopesentry.IsPermissionError(err) {
			slog.InfoContext(ctx, "scan: create_project skipped (insufficient scope)", "program", group.handle, "error", err)
		} else {
			slog.WarnContext(ctx, "scan: create_project failed; proceeding with task autobind", "program", group.handle, "error", err)
		}
		return "", "", false
	}
	*projects = append(*projects, scopesentry.Project{ID: newID, Name: projName, Tag: group.platform})
	return newID, projName, true
}
