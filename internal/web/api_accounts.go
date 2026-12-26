package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// WebSync is optional and runs separately from normal polls. Its last
// recorded outcome can be much older than a newer disabled schedule.
type apiAccountWebSync struct {
	Enabled         bool  `json:"enabled"`
	IntervalSeconds int64 `json:"interval_seconds"`
}

type apiAccountJSON struct {
	WebSync          *apiAccountWebSync  `json:"web_sync"`
	StandingFailedAt *time.Time          `json:"standing_failed_at"`
	Platform         string              `json:"platform"`
	Configured       bool                `json:"configured"`
	State            string              `json:"state"`
	PollingEnabled   bool                `json:"polling_enabled"`
	QuickSeconds     int64               `json:"quick_seconds"`
	FullSeconds      int64               `json:"full_seconds"`
	Storage          string              `json:"storage"`
	Bindings         int                 `json:"bindings"`
	SignIns          []apiAccountSignIn  `json:"sign_ins"`
	Polls            []apiStatusRun      `json:"polls"`
	Reports          apiAccountReports   `json:"reports"`
	Standing         *apiAccountStanding `json:"standing"`
}

type apiAccountSignIn struct {
	Method     string     `json:"method"`
	State      string     `json:"state"`
	AcceptedAt *time.Time `json:"accepted_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

type apiAccountReports struct {
	Enabled        bool       `json:"enabled"`
	Configured     bool       `json:"configured"`
	Stored         int        `json:"stored"`
	Manual         int        `json:"manual"`
	Gone           int        `json:"gone"`
	LastResult     string     `json:"last_result"`
	LastReadAt     *time.Time `json:"last_read_at"`
	LastAttemptAt  *time.Time `json:"last_attempt_at"`
	LastCompleteAt *time.Time `json:"last_complete_at"`
}

type apiAccountStanding struct {
	CapturedAt       time.Time                      `json:"captured_at"`
	Points           *int                           `json:"points"`
	Rank             *int                           `json:"rank"`
	Impact           *float64                       `json:"impact"`
	AcceptanceRate   *float64                       `json:"acceptance_rate"`
	WeeklyCap        *int                           `json:"weekly_cap"`
	WeeklyRemaining  *int                           `json:"weekly_remaining"`
	RemainingReports *int                           `json:"remaining_reports"`
	ReportCount      *int                           `json:"report_count"`
	Last90Days       platform.ResearcherWindowStats `json:"last_90_days"`
	PastYear         platform.ResearcherWindowStats `json:"past_year"`
	AllTime          platform.ResearcherWindowStats `json:"all_time"`
}

// A malformed selector must never fall back to browsing every account or
// resolving every stored reference. An omitted selector keeps the old default.
func accountSelector(r *http.Request) (string, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false
	}
	if len(q) == 0 {
		return "", true
	}
	if len(q) != 1 || len(q["platform"]) != 1 {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(q.Get("platform")))
	return name, isAccountPlatform(name)
}

func accountStateCode(key string) string {
	switch key {
	case "Not configured":
		return "not_configured"
	case "Configuration unavailable":
		return "unavailable"
	case "Waiting to apply":
		return "waiting_to_apply"
	case "Waiting for verification":
		return "waiting_for_verification"
	case "Last sync OK":
		return "last_sync_ok"
	case "Signing in…":
		return "signing_in"
	case "Needs attention":
		return "needs_attention"
	case "Connected":
		return "connected"
	case "Public access":
		return "public"
	case "Ready":
		return "ready"
	case "Saved":
		return "saved"
	}
	return "unknown"
}

func accountSignIn(line signIn) apiAccountSignIn {
	// Only fixed method names and state codes cross the API boundary.
	x := apiAccountSignIn{Method: "other", State: "waiting_for_verification", AcceptedAt: line.AcceptedAt, ExpiresAt: line.ExpiresAt}
	switch line.NameKey {
	case "API token":
		x.Method = "api_token"
	case "API key":
		x.Method = "api_key"
	case "Website login":
		x.Method = "website"
	case "Login":
		x.Method = "login"
	case "Session cookie":
		x.Method = "session"
	case "Token":
		x.Method = "token"
	case "1Password":
		x.Method = "onepassword"
	case "No login":
		x.Method = "public"
		x.State = "public"
	}
	switch line.State {
	case "ok":
		x.State = "connected"
	case "failed":
		x.State = "needs_attention"
	case "running":
		x.State = "signing_in"
	}
	return x
}

func (s *server) apiAccounts(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	name, ok := accountSelector(r)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "expected one built-in platform")
		return
	}
	out, err := s.accountSnapshot(r.Context(), name)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// Read the same local status as Settings without opening a login, computing
// codes, loading notes or listing vaults. Include platforms with no programs.
func (s *server) accountSnapshot(ctx context.Context, name string) (apiAccountListJSON, error) {
	out := apiAccountListJSON{Accounts: []apiAccountJSON{}, OnePasswordState: "not_configured"}
	if s.Accounts != nil {
		fields, err := s.Accounts.Fields(ctx)
		if err != nil {
			return out, err
		}
		ctx = context.WithValue(ctx, accountFieldsKey{}, fields)
	}
	latest, err := s.Store.LatestRuns(ctx)
	if err != nil {
		return out, err
	}
	var rows []platformRow
	configured := map[string]PlatformInfo{}
	webSchedules := map[string]*apiAccountWebSync{}
	webs := s.webSyncRows(latest)
	for _, p := range s.Platforms {
		if !isAccountPlatform(p.Name) || (name != "" && p.Name != name) {
			continue
		}
		configured[p.Name] = p
		var web *webSyncRow
		if i := slices.IndexFunc(webs, func(w webSyncRow) bool { return w.Name == p.Name }); i >= 0 {
			web = &webs[i]
			webSchedules[p.Name] = &apiAccountWebSync{Enabled: web.Enabled, IntervalSeconds: int64(web.Interval / time.Second)}
		}
		rows = append(rows, platformRow{Name: p.Name, SignIn: s.signInsWithContext(ctx, p, latest, web)})
	}
	groups, err := s.accountData(ctx, rows, "accounts", false)
	if err != nil {
		return out, err
	}
	counts, err := s.Store.ReportCountsByPlatform(ctx)
	if err != nil {
		return out, err
	}
	failures, err := s.Store.StandingFailures(ctx, accountPlatforms)
	if err != nil {
		return out, err
	}
	for _, g := range groups.Groups {
		if g.Key == config.GroupOnePassword {
			out.OnePasswordState = accountStateCode(g.StateKey)
			continue
		}
		if !g.Platform || (name != "" && g.Key != name) {
			continue
		}
		p, loaded := configured[g.Key]
		schedule := s.platformSettings(g.Key)
		a := apiAccountJSON{Platform: g.Key, WebSync: webSchedules[g.Key], StandingFailedAt: failures[g.Key], Configured: g.Configured, State: accountStateCode(g.StateKey), PollingEnabled: loaded && schedule.Enabled,
			QuickSeconds: int64(schedule.Quick / time.Second), FullSeconds: int64(schedule.Full / time.Second), SignIns: []apiAccountSignIn{}, Polls: []apiStatusRun{}}
		local := 0
		bindable := onepassword.GroupBindableFields(g.Key)
		for _, f := range g.Fields {
			if !f.Set || !slices.Contains(bindable, f.Name) {
				continue
			}
			if f.FromOnePassword {
				a.Bindings++
			} else {
				local++
			}
		}
		a.Storage = onePasswordStorageKind(a.Bindings, local)
		for _, line := range g.SignIn {
			a.SignIns = append(a.SignIns, accountSignIn(line))
		}
		for _, run := range latest {
			if run.Platform != g.Key {
				continue
			}
			item := statusRun(run)
			item.Error = "" // An account summary never carries free-form provider text.
			a.Polls = append(a.Polls, item)
		}
		read, err := s.Store.ReportRead(ctx, g.Key)
		if err != nil {
			return out, err
		}
		count := counts[g.Key]
		a.Reports = apiAccountReports{Configured: p.Reports != nil && p.Reports(), Enabled: read.Enabled, LastResult: read.LastResult,
			LastReadAt: read.LastRead, LastAttemptAt: read.LastAttempt, LastCompleteAt: read.LastComplete,
			Stored: count.Stored, Manual: count.Manual, Gone: count.Gone}
		stats, err := s.Store.ResearcherStats(ctx, g.Key)
		if err != nil {
			return out, err
		}
		if stats != nil {
			a.Standing = accountStanding(*stats)
		}
		out.Accounts = append(out.Accounts, a)
	}
	return out, nil
}

// Select numeric fields only. Usernames, profile URLs, identity checks,
// free-form text and payout details are not part of this endpoint.
func accountStanding(st store.ResearcherStats) *apiAccountStanding {
	return &apiAccountStanding{CapturedAt: st.CapturedAt, Points: st.Points, Rank: st.Rank, AcceptanceRate: st.AcceptanceRate,
		Impact: st.Impact, WeeklyCap: st.WeeklyCap, WeeklyRemaining: st.WeeklyRemaining, RemainingReports: st.RemainingReports,
		ReportCount: st.ReportsCount, Last90Days: st.Last90Days, PastYear: st.PastYear, AllTime: st.AllTime}
}
