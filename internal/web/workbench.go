package web

import (
	"context"
	"net/http"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
)

type workbenchCard struct {
	Title, Description, URL, Action, ActionURL, Status, Icon string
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
	pollingStatus := "Ready"
	if len(s.Platforms) == 0 {
		pollingStatus = "Review"
	}
	accountsStatus := "Ready"
	if s.Accounts == nil {
		accountsStatus = "Not configured"
	}
	browserStatus := "On demand"
	if s.hasBrowser() {
		browserStatus = "Available"
	}
	d := workbenchData{
		Title: "System workbench",
		Cards: []workbenchCard{
			{Title: "Polling", Description: "Schedules, sign-in state and runs.", URL: "/settings", Action: "Open polling", ActionURL: "/settings", Status: pollingStatus, Icon: "refresh"},
			{Title: "Accounts", Description: "Platform credentials and connections.", URL: "/settings?tab=accounts", Action: "Manage accounts", ActionURL: "/settings?tab=accounts", Status: accountsStatus, Icon: "key"},
			{Title: "Browser", Description: "Web sessions and login tabs.", URL: "/settings?tab=browser", Action: "Open browser", ActionURL: "/settings?tab=browser", Status: browserStatus, Icon: "browser"},
			{Title: "Notifications", Description: "Channels, events and deliveries.", URL: "/settings/notifications", Action: "Manage notifications", ActionURL: "/settings/notifications", Status: "Ready", Icon: "bell"},
			{Title: "Interface", Description: "Time zone, text size and theme.", URL: "/settings?tab=display", Action: "Customize interface", ActionURL: "/settings?tab=display", Status: "Ready", Icon: "palette"},
			{Title: "Scoring", Description: "HuntScore weighting preset.", URL: "/settings?tab=you", Action: "Tune scoring", ActionURL: "/settings?tab=you", Status: "Ready", Icon: "gauge"},
		},
	}
	if !s.ReadOnly && s.Logs != nil {
		logsStatus := "Ready"
		if s.Logs.Counts().Error > 0 {
			logsStatus = "Review"
		}
		d.Cards = append(d.Cards, workbenchCard{
			Title: "Logs", Description: "Runtime logs and error traces.",
			URL: "/logs", Action: "Open logs", ActionURL: "/logs", Status: logsStatus, Icon: "terminal",
		})
	}
	d.Metrics = []workbenchMetric{{Label: "Platforms", Value: strconv.Itoa(len(s.Platforms))}, {Label: "Programs", Value: strconv.Itoa(programs)}, {Label: "Open", Value: strconv.Itoa(open), Hint: "accepting reports"}}
	if len(s.Platforms) == 0 {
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
			{Title: "API", Description: "REST endpoints, tokens and scope exports.", URL: "/api", Action: "Open API", ActionURL: "/api", Status: "Ready", Icon: "code"},
			{Title: "MCP", Description: "Agent connections over HTTP or stdio.", URL: "/mcp", Action: "Open MCP", ActionURL: "/mcp", Status: "Ready", Icon: "plug"},
			{Title: "POJIA", Description: "Disclosed reports and discovery paths.", URL: "/pojia", Action: "Open POJIA", ActionURL: "/pojia", Status: pojiaStatus, Icon: "bug"},
			{Title: "Scan handoff", Description: "ScopeSentry tasks and queue history.", URL: "/scan", Action: "Open scanner", ActionURL: "/scan", Status: scanStatus, Icon: "radar"},
			{Title: "AI policy extraction", Description: "Cached rule summaries from policies.", URL: "/llm", Action: "Open model", ActionURL: "/llm", Status: aiStatus, Icon: "spark"},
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
			URL: "/1password", Action: "Open 1Password", ActionURL: "/1password", Status: opStatus, Icon: "key",
		})
		d.Metrics = append(d.Metrics, workbenchMetric{Label: "1Password", Value: opStatus})
		if len(s.OnePasswordErrors) > 0 {
			d.Notices = append(d.Notices, workbenchNotice{Tone: "warn", Title: "1Password references need review", Description: "Some op:// bindings failed to resolve at startup.", URL: "/1password", Action: "Open 1Password"})
		}
	}
	s.render(w, r, http.StatusOK, "workbench", pageData{Title: d.Title, Nav: "integrations", Data: d})
}
