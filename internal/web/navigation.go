package web

// Page identifiers stay stable for links, PJAX and the status probes. The
// navigation groups them by the work people are doing, not by handler or URL.
type destination struct {
	ID, URL, Label, Icon string
	Shortcut, DockLabel  string
	Category             string // local directory group, also used by its flyout
	Current              bool
	Children             []destination
}

type navigationGroup struct {
	ID, Title string
	Pages     []destination
}

type navigation struct {
	Pinned      []destination
	Collections []navigationGroup
	Management  []destination
	Dock        []destination
	MoreCurrent bool
	Extra       []destination // local tabs reachable from quick navigation
}

type navSelection string

func (current navSelection) link(id, url, label, icon, shortcut string) destination {
	return destination{ID: id, URL: url, Label: label, Icon: icon, Shortcut: shortcut, Current: id == string(current)}
}

func (s *server) navigation(current, settingsKey string) navigation {
	switch current {
	case "settings":
		if settingsKey == "" || settingsKey == "polling" {
			current = "sync"
		} else {
			current = "settings-" + settingsKey
		}
	case "emailstats":
		current = "email"
	case "analytics":
		current = "reports"
	case "methodology":
		current = "queue"
	}
	link := navSelection(current).link

	board := link("dashboard", "/", "Hunt board", "grid", "h")
	queue := link("queue", "/queue", "Hunt queue", "compass", "q")
	programs := link("programs", "/programs", "Program library", "list", "p")
	reports := link("reports", "/reports", "Reports", "flag", "r")
	board.DockLabel, queue.DockLabel = "Dashboard", "Queue"
	programs.DockLabel, reports.DockLabel = "Programs", "Reports"

	n := navigation{
		Pinned: []destination{board, queue},
		Collections: []navigationGroup{
			{"projects", "Projects & scope", []destination{
				programs,
				link("invites", "/invites", "Invites", "mail", "i"),
				link("targets", "/targets", "Targets", "target", "t"),
				link("match", "/match", "Scope check", "search", "m"),
				link("changes", "/changes", "Program changes", "activity", "c"),
				link("email", "/email", "Project inbox", "inbox", "e"),
			}},
			{"reports", "Reports & performance", []destination{
				reports,
				link("standing", "/standing", "Standing", "gauge", "u"),
			}},
			{"platforms", "Platform data", []destination{
				link("disclosed", "/disclosed", "Disclosed reports", "archive", "d"),
				link("paid", "/paid", "Bounty payouts", "coin", "b"),
				link("stats", "/stats", "Stats", "chart", "s"),
			}},
		},
		Dock:        []destination{board, queue, programs, reports},
		MoreCurrent: !board.Current && !queue.Current && !programs.Current && !reports.Current,
	}

	n.Management = s.management(current)

	// The picker supplements the menu with local tabs. ID identifies the
	// owning page, so these never become competing destinations on the rail.
	n.Extra = []destination{link("queue", "/methodology", "Methodology", "book", "")}
	if !s.ReadOnly {
		n.Extra = append(n.Extra, link("reports", "/reports?status=needs_retest", "Retest desk", "refresh", ""))
	}
	n.Extra = append(n.Extra,
		link("reports", "/reports/analytics", "Analytics", "trend", ""),
		link("email", "/email/stats", "Mail activity", "chart", ""))
	if !s.ReadOnly && s.Accounts != nil {
		n.Extra = append(n.Extra, link("email", "/email/setup", "Set up HuntMail", "sliders", ""))
	}
	return n
}

// management is shared by the sidebar and the two directory pages. A
// hidden connection method cannot accidentally appear in one of them.
func (s *server) management(current string) []destination {
	link := navSelection(current).link
	// Each service has its own home. The parent link works by itself, including
	// on an icon-only rail. The adjacent arrow opens shortcuts to its pages.
	sync := link("sync", "/settings", "Sync & accounts", "refresh", ",")
	system := link("system", "/system", "System", "cog", "")
	for _, tab := range s.visibleSettingsTabs() {
		page := link("settings-"+tab.Key, tab.URL(), tab.Label, tab.Icon, "")
		switch {
		case tab.Key == "polling":
			continue // the schedule is the parent link
		case tab.Preference:
			page.Category = "Preferences"
			system.Children = append(system.Children, page)
		case tab.Key == "application":
			system.Children = append(system.Children, page)
		default:
			sync.Children = append(sync.Children, page)
		}
	}
	if !s.ReadOnly {
		sync.Children = append(sync.Children, link("onepassword", "/1password", "1Password", "lock", ""))
	}
	system.Children = append(system.Children, link("notifications", "/settings/notifications", "Notifications", "bell", ""))
	if !s.ReadOnly && s.Logs != nil {
		system.Children = append(system.Children, link("logs", "/logs", "Logs", "terminal", ""))
	}
	tools := link("integrations", "/integrations", "Integrations", "layers", "")
	tools.Children = []destination{
		link("api", "/api", "API", "code", "a"),
		link("mcp", "/mcp", "MCP", "plug", ""),
		link("pojia", "/pojia", "POJIA", "bug", ""),
		link("scan", "/scan", "Scan handoff", "radar", ""),
		link("llm", "/llm", "AI policy extraction", "spark", ""),
	}
	for i := range system.Children {
		if system.Children[i].Category == "" {
			system.Children[i].Category = "Access & operations"
		}
	}
	for i := range tools.Children {
		page := &tools.Children[i]
		page.Category = "Connected tools"
		if page.ID == "api" || page.ID == "mcp" {
			page.Category = "Development interfaces"
		}
	}
	return []destination{sync, tools, system}
}
