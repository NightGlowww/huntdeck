package web

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// A read-only install (Deps.ReadOnly, HUNTDECK_READ_ONLY) is for showing
// other people, such as a demo loaded from a seed. readOnly lets through
// only what reads: every request that could change something is refused,
// so a route added later is refused unless it only reads. The user's own
// pages (Settings, invites, notifications) are still shown, as a tour:
// NewHandler drops the account's credentials, browser and restart, so
// they show their layout with nothing in it, and every form on them is
// switched off (app.js; the server refuses them anyway). What can't be
// shown at all, the login browser's live display, isn't served.

// readOnlyHidden are path prefixes a read-only install doesn't serve: the
// user's own reports and mail are never shown there. Their main pages are
// a tour instead (ownTours): what they show in your own copy, as a picture
// of made-up data; nothing behind them is read.
var readOnlyHidden = []string{"/novnc", "/api/v1/invites", "/api/v2/invites", "/settings/restart", "/settings/totp", "/settings/totp/parse", "/settings/browser/clipboard", "/settings/account-notes", "/settings/1password", "/1password", "/api/v1/1password", "/api/v1/accounts", "/api/v1/scope/validate", "/reports", "/standing", "/reports.csv", "/api/v1/reports", "/email",
	"/api/v1/programs/*/credentials"}

// testCredentialsPath says whether path is a program's test credentials
// (/api/v1/programs/{platform}/{handle}/credentials, and below): a
// read-only copy never has any, and doesn't serve the endpoint.
func testCredentialsPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/api/v1/programs/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	return len(parts) >= 3 && parts[2] == "credentials"
}

// readOnlyPOST are POST routes that only read (a batch of lookups).
var readOnlyPOST = map[string]bool{"/api/v1/match": true}

func (s *server) readOnly(next http.Handler) http.Handler {
	if !s.ReadOnly {
		return next
	}
	visitors := newVisitorLimiter(s.ClientIPHeader, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := visitors.allow(r); !ok {
			s.tooMany(w, r, wait)
			return
		}
		if t, ok := ownTours[r.URL.Path]; ok && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.render(w, r, http.StatusOK, "owntour", pageData{Title: t.Title, Nav: t.Nav, Data: t})
			return
		}
		api := strings.HasPrefix(r.URL.Path, "/api/")
		for _, p := range readOnlyHidden {
			if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p+"/") || (p == "/api/v1/programs/*/credentials" && testCredentialsPath(r.URL.Path)) {
				if api {
					writeJSONError(w, http.StatusNotFound, "not available in this read-only copy")
				} else {
					s.renderError(w, r, http.StatusNotFound, "This page isn't part of this read-only copy of HuntDeck.")
				}
				return
			}
		}
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
		case r.Method == http.MethodPost && readOnlyPOST[r.URL.Path]:
		case api:
			writeJSONError(w, http.StatusForbidden, "this copy of HuntDeck is read-only")
			return
		default:
			s.renderError(w, r, http.StatusForbidden, "This copy of HuntDeck is read-only: nothing can be changed here.")
			return
		}
		// Shown to anyone: no request runs on for long, so a costly one
		// can't hold the server (the store's queries honour it).
		ctx, cancel := context.WithTimeout(r.Context(), readOnlyDeadline)
		defer cancel()
		if !strings.HasPrefix(r.URL.Path, "/static/") && r.URL.Path != "/healthz" {
			w = &cacheWriter{ResponseWriter: w}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// readOnlyDeadline is the longest a read-only copy works on one request.
const readOnlyDeadline = 20 * time.Second

// demoTour is what a read-only copy says at the top of a page it shows
// empty, the user's own pages and private programs' stats (by the page's
// nav key and its visibility filter); "" for other pages.
func demoTour(nav, visibility string) string {
	switch nav {
	case "stats":
		if visibility == "private" {
			return "Private platform statistics are available only on your own installation."
		}
	case "settings":
		return "Settings are read-only in the public demo. No account credentials are loaded."
	case "invites":
		return "These are made-up invites. Private invitations are only visible in your own installation."
	case "reports":
		return "These made-up reports show replies, status and earnings. HuntDeck Public holds no personal reports."
	case "analytics":
		return "These charts use made-up reports to show monthly results and earnings."
	case "standing":
		return "These made-up profiles show your standing on each platform."
	case "email":
		return "These are made-up messages. HuntDeck Public reads no personal mail."
	case "emailstats":
		return "HuntMail activity and storage are shown with made-up data."
	case "notifications":
		return "Notifications are disabled in the public demo."
	}
	return ""
}

// ownTour is a read-only copy's page for one of the user's own pages:
// a picture of it with made-up data (static/tour/), and demoTour's note.
type ownTour struct {
	Title, Nav, Shot, Alt string
}

// ownTours are the user's own pages a read-only copy shows as a tour.
var ownTours = map[string]ownTour{
	"/invites":           {"Invites", "invites", "tour/invites.webp", "Invitations with program status, platform, rewards and recent changes."},
	"/reports":           {"Reports", "reports", "tour/reports.webp", "Report list with replies due, status, severity and earnings."},
	"/reports/analytics": {"Analytics", "analytics", "tour/analytics.webp", "Report outcomes and earnings over time."},
	"/standing":          {"Standing", "standing", "tour/standing.webp", "Personal reputation, rank and report counts by platform."},
	"/reports/standing":  {"Standing", "standing", "tour/standing.webp", "Personal reputation, rank and report counts by platform."},
	"/email":             {"Project inbox", "email", "tour/email.webp", "Project inbox with the selected message open next to the list."},
	"/email/stats":       {"HuntMail", "emailstats", "tour/huntmail.webp", "HuntMail volume by day and domain, storage and block settings."},
}
