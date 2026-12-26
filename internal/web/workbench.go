package web

import (
	"context"
	"net/http"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
)

type workbenchCard struct {
	Title, Description, URL, Action, Status, Icon string
}

type workbenchData struct {
	Title, Description string
	Cards              []workbenchCard
	Metrics            []workbenchMetric
	Notices            []workbenchNotice
}

type workbenchMetric struct{ Label, Value, Hint string }
type workbenchNotice struct{ Tone, Title, Description, URL, Action string }

func workbenchSummary(ctx context.Context, s *server) (open, programs int) {
	rows, err := s.Store.Summary(ctx)
	if err != nil {
		return 0, 0
	}
	for _, row := range rows {
		open += row.Open
		programs += row.Programs
	}
	return open, programs
}

func (s *server) systemPage(w http.ResponseWriter, r *http.Request) {
	open, programs := workbenchSummary(r.Context(), s)
	d := workbenchData{Title: "System workbench"}
	for _, tab := range s.visibleSettingsTabs() {
		card := workbenchCard{Title: tab.Label, URL: tab.URL(), Icon: tab.Icon, Status: "Ready"}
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
		case "display":
			card.Title, card.Icon = "Preferences", "sliders"
			card.Description, card.Action = "Appearance, time zone, report preferences and program scoring.", "Open preferences"
			if s.ReadOnly {
				card.Description = "Appearance, time zone and program scoring."
			}
		case "application":
			card.Description, card.Action = "Access protection, language, custom sources and diagnostics.", "Open application settings"
		default:
			continue // reports and scoring are reached through Preferences
		}
		d.Cards = append(d.Cards, card)
	}
	d.Cards = append(d.Cards, workbenchCard{
		Title: "Notifications", Description: "Channels, events and deliveries.",
		URL: "/settings/notifications", Action: "Manage notifications", Status: "Ready", Icon: "bell",
	})
	if !s.ReadOnly && s.Logs != nil {
		logsStatus := "Ready"
		if s.Logs.Counts().Error > 0 {
			logsStatus = "Review"
		}
		d.Cards = append(d.Cards, workbenchCard{
			Title: "Logs", Description: "Runtime logs and error traces.",
			URL: "/logs", Action: "Open logs", Status: logsStatus, Icon: "terminal",
		})
	}
	d.Metrics = []workbenchMetric{{Label: "Platforms", Value: strconv.Itoa(len(s.Platforms))}, {Label: "Programs", Value: strconv.Itoa(programs)}, {Label: "Open", Value: strconv.Itoa(open), Hint: "accepting reports"}}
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
	d := workbenchData{
		Title: "Integrations workbench",
		Cards: []workbenchCard{
			{Title: "API", Description: "REST endpoints, tokens and scope exports.", URL: "/api", Action: "Open API", Status: "Ready", Icon: "code"},
			{Title: "MCP", Description: "Agent connections over HTTP or stdio.", URL: "/mcp", Action: "Open MCP", Status: "Ready", Icon: "plug"},
			{Title: "POJIA", Description: "Disclosed reports and discovery paths.", URL: "/pojia", Action: "Open POJIA", Status: pojiaStatus, Icon: "bug"},
			{Title: "Scan handoff", Description: "ScopeSentry tasks and queue history.", URL: "/scan", Action: "Open scanner", Status: scanStatus, Icon: "radar"},
			{Title: "AI policy extraction", Description: "Cached rule summaries from policies.", URL: "/llm", Action: "Open model", Status: aiStatus, Icon: "spark"},
		},
	}
	d.Metrics = []workbenchMetric{{Label: "MCP tools", Value: strconv.Itoa(len(mcpserver.Catalog()))}, {Label: "POJIA", Value: pojiaStatus}, {Label: "Scanner", Value: scanStatus}}
	if !s.ReadOnly {
		opStatus := "Not configured"
		if len(s.OnePasswordErrors) > 0 {
			opStatus = "Review"
		} else if s.onePasswordConfigured(r.Context()) {
			opStatus = "Ready"
		}
		d.Cards = append(d.Cards, workbenchCard{
			Title: "1Password", Description: "Vaults, Environments and op:// secret bindings.",
			URL: "/1password", Action: "Open 1Password", Status: opStatus, Icon: "key",
		})
		d.Metrics = append(d.Metrics, workbenchMetric{Label: "1Password", Value: opStatus})
		if len(s.OnePasswordErrors) > 0 {
			d.Notices = append(d.Notices, workbenchNotice{Tone: "warn", Title: "1Password references need review", Description: "Some op:// bindings failed to resolve at startup.", URL: "/1password", Action: "Open 1Password"})
		}
	}
	s.render(w, r, http.StatusOK, "workbench", pageData{Title: d.Title, Nav: "integrations", Data: d})
}
