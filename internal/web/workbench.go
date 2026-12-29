package web

import (
	"net/http"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
)

type workbenchCard struct {
	destination
	Description, Status string
	ToolCount           int
}

type workbenchGroup struct {
	Title string
	Cards []workbenchCard
}

type workbenchData struct {
	Title  string
	Groups []workbenchGroup
}

func (s *server) systemPage(w http.ResponseWriter, r *http.Request) {
	s.renderDirectory(w, r, "system", "System workbench")
}

func (s *server) integrationsPage(w http.ResponseWriter, r *http.Request) {
	s.renderDirectory(w, r, "integrations", "Integrations workbench")
}

func (s *server) renderDirectory(w http.ResponseWriter, r *http.Request, id, title string) {
	d := workbenchData{Title: title}
	for _, area := range s.management(id) {
		if area.ID != id {
			continue
		}
		for _, page := range area.Children {
			if len(d.Groups) == 0 || d.Groups[len(d.Groups)-1].Title != page.Category {
				d.Groups = append(d.Groups, workbenchGroup{Title: page.Category})
			}
			group := &d.Groups[len(d.Groups)-1]
			group.Cards = append(group.Cards, s.directoryCard(page))
		}
	}
	s.render(w, r, http.StatusOK, "workbench", pageData{Title: d.Title, Nav: id, Data: d})
}

// Enrich the directory only. A normal page's navigation never resolves a
// credential, calls a provider, or fetches operational data.
func (s *server) directoryCard(page destination) workbenchCard {
	c := workbenchCard{destination: page}
	switch page.ID {
	case "settings-application":
		c.Description = "Access protection, language, custom sources and diagnostics."
	case "notifications":
		c.Description = "Channels, events and deliveries."
	case "logs":
		c.Description, c.Status = "Runtime logs and error traces.", "Available"
		if s.Logs.Counts().Error > 0 {
			c.Status = "Review"
		}
	case "api":
		c.Description, c.Status = "REST endpoints, tokens and scope exports.", "Available"
	case "mcp":
		c.Description, c.ToolCount = "Agent connections over HTTP or stdio.", len(mcpserver.Catalog())
	case "pojia":
		c.Description, c.Status = "Disclosed reports and discovery paths.", "Not configured"
		if s.PojiaKey.Reveal() != "" {
			c.Status = "Configured"
		}
	case "scan":
		c.Description, c.Status = "ScopeSentry tasks and queue history.", "Not configured"
		if s.ScanKey.Reveal() != "" {
			c.Status = "Configured"
		}
	case "llm":
		c.Description, c.Status = "Cached rule summaries from policies.", "Optional"
		if s.AI != nil {
			c.Status = "Ready"
		}
	}
	return c
}
