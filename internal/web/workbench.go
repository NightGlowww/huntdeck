package web

import (
	"net/http"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
)

type workbenchCard struct {
	Title, Description, URL, Action, Status, Icon string
	ToolCount                                     int
}

type workbenchGroup struct {
	Title string
	Cards []workbenchCard
}

type workbenchData struct {
	Title   string
	Groups  []workbenchGroup
	Notices []workbenchNotice
}

type workbenchNotice struct{ Tone, Title, Description, URL, Action string }

func (s *server) systemPage(w http.ResponseWriter, r *http.Request) {
	d := workbenchData{Title: "System workbench"}
	sync := workbenchGroup{Title: "Sync & accounts"}
	preferences := workbenchGroup{Title: "Preferences & security"}
	operations := workbenchGroup{Title: "Notifications & logs"}
	for _, tab := range s.visibleSettingsTabs() {
		card := workbenchCard{Title: tab.Label, URL: tab.URL(), Icon: tab.Icon}
		switch tab.Key {
		case "polling":
			card.Description, card.Action = "Schedules, sign-in state and runs.", "Open polling"
			if len(s.Platforms) == 0 {
				card.Status = "Review"
			}
		case "accounts":
			card.Description, card.Action = "Platform credentials and connections.", "Manage accounts"
		case "browser":
			card.Description, card.Action = "Web sessions and login tabs.", "Open browser"
			card.Status = "Available"
			if !s.hasBrowser() {
				card.Status = "On demand"
			}
		case "display", "reports", "you":
			// Each preference is a destination, not an instruction to open
			// Display first and then find the right tab.
			preferences.Cards = append(preferences.Cards, card)
			continue
		case "application":
			card.Description, card.Action = "Access protection, language, custom sources and diagnostics.", "Open application settings"
			preferences.Cards = append(preferences.Cards, card)
			continue
		}
		sync.Cards = append(sync.Cards, card)
	}
	operations.Cards = append(operations.Cards, workbenchCard{
		Title: "Notifications", Description: "Channels, events and deliveries.",
		URL: "/settings/notifications", Action: "Manage notifications", Icon: "bell",
	})
	if !s.ReadOnly && s.Logs != nil {
		logsStatus := "Available"
		if s.Logs.Counts().Error > 0 {
			logsStatus = "Review"
		}
		operations.Cards = append(operations.Cards, workbenchCard{
			Title: "Logs", Description: "Runtime logs and error traces.",
			URL: "/logs", Action: "Open logs", Status: logsStatus, Icon: "terminal",
		})
	}
	d.Groups = []workbenchGroup{sync, preferences, operations}
	if len(s.Platforms) == 0 && s.Accounts != nil && !s.ReadOnly {
		d.Notices = append(d.Notices, workbenchNotice{Tone: "warn", Title: "No platform is configured", Description: "Add an account before scheduling polls.", URL: "/settings?tab=accounts", Action: "Open accounts"})
	}
	if !s.ReadOnly && len(s.OnePasswordErrors) > 0 {
		d.Notices = append(d.Notices, workbenchNotice{Tone: "warn", Title: "1Password references need review", Description: "Some op:// bindings failed to resolve at startup.", URL: "/1password", Action: "Open 1Password"})
	}
	s.render(w, r, http.StatusOK, "workbench", pageData{Title: d.Title, Nav: "system", Data: d})
}

func (s *server) integrationsPage(w http.ResponseWriter, r *http.Request) {
	pojiaStatus := "Not configured"
	if s.PojiaKey.Reveal() != "" {
		pojiaStatus = "Configured"
	}
	scanStatus := "Not configured"
	if s.ScanKey.Reveal() != "" {
		scanStatus = "Configured"
	}
	aiStatus := "Optional"
	if s.AI != nil {
		aiStatus = "Ready"
	}
	d := workbenchData{Title: "Integrations workbench"}
	clients := workbenchGroup{Title: "API & clients", Cards: []workbenchCard{
		{Title: "API", Description: "REST endpoints, tokens and scope exports.", URL: "/api", Action: "Open API", Status: "Available", Icon: "code"},
		{Title: "MCP", Description: "Agent connections over HTTP or stdio.", URL: "/mcp", Action: "Open MCP", ToolCount: len(mcpserver.Catalog()), Icon: "plug"},
	}}
	services := workbenchGroup{Title: "Tools & services", Cards: []workbenchCard{
		{Title: "POJIA", Description: "Disclosed reports and discovery paths.", URL: "/pojia", Action: "Open POJIA", Status: pojiaStatus, Icon: "bug"},
		{Title: "Scan handoff", Description: "ScopeSentry tasks and queue history.", URL: "/scan", Action: "Open scanner", Status: scanStatus, Icon: "radar"},
		{Title: "AI policy extraction", Description: "Cached rule summaries from policies.", URL: "/llm", Action: "Open model", Status: aiStatus, Icon: "spark"},
	}}
	if !s.ReadOnly {
		opStatus := "Not configured"
		if len(s.OnePasswordErrors) > 0 {
			opStatus = "Review"
		} else if s.onePasswordConfigured(r.Context()) {
			opStatus = "Ready"
		}
		services.Cards = append(services.Cards, workbenchCard{
			Title: "1Password", Description: "Vaults, Environments and op:// secret bindings.",
			URL: "/1password", Action: "Open 1Password", Status: opStatus, Icon: "key",
		})
		if len(s.OnePasswordErrors) > 0 {
			d.Notices = append(d.Notices, workbenchNotice{Tone: "warn", Title: "1Password references need review", Description: "Some op:// bindings failed to resolve at startup.", URL: "/1password", Action: "Open 1Password"})
		}
	}
	d.Groups = []workbenchGroup{clients, services}
	s.render(w, r, http.StatusOK, "workbench", pageData{Title: d.Title, Nav: "integrations", Data: d})
}
