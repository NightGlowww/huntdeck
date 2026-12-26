package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Settings keeps platform connections and application features in the product.
// Secrets are write-only. Changed settings are applied after active polls finish;
// an explicit connection action also retries a previously rejected login.

// Restarter restarts the server to apply saved settings.
type Restarter interface {
	// Restart asks for a restart: once no poll is running, or now (a
	// running poll stops, as at shutdown).
	Restart(now bool)
	// Pending reports whether a restart is waiting, and for which polls.
	Pending(ctx context.Context) (bool, []store.Run)
}

// accountsData is the Accounts tab.
type accountsData struct {
	Groups                []accountGroup
	BackURL               string
	Restart               *restartState // a restart waiting to apply saved settings
	KeyUnavailable        bool
	Unreadable            bool   // saved values can't be decrypted
	OnePasswordConfigured bool   // 1Password broker is configured for op:// bindings
	Tab                   string // "accounts", or "email" for HuntMail's box on its Setup tab
	// The status strip: how many groups there are, how many are ready, and how many carry saved values.
	Configured, Saved, Total, Attention int
}

type accountGroup struct {
	Key, Label, Icon  string
	Category          string
	NewCategory       bool
	Platform          bool // a platform's, not the network's
	Fields            []accountField
	Saved             bool // the group has persisted settings
	Configured        bool
	Disconnectable    bool
	State, StateKey   string
	SavedMethod       string
	Modes             []accountMode
	TOTP              []accountField
	Website, Advanced []accountField
	WebsiteSet        bool
	AdvancedOpen      bool
	Polled            bool     // the platform is configured (has credentials or polls public programs)
	HasNotes          bool     // encrypted per-platform notes/backup codes are saved
	SignIn            []signIn // how its credentials did, from Polling's row
	// Aside is the box's heading note; MailStatus how HuntMail answered
	// (its box only).
	Aside               string
	ExampleJSON         string
	OnePasswordError    string
	OnePasswordBindable bool
	HasLocalSecrets     bool
	MailStatus          *mailStatus
}

// mailStatus is how HuntMail answered just now, for its Accounts box.
type mailStatus struct {
	OK       bool
	Messages int64
	Newest   *time.Time
	Version  string // HuntMail's, when it says
	Problem  string
}

type restartState struct {
	Waiting []store.Run // the polls it waits for
	Return  string      // safe path to return to after triggering restart
}

// accountGroups are the groups' keys in order, platforms first.
var accountGroups = []string{config.GroupHackerOne, config.GroupBugcrowd, config.GroupIntigriti, config.GroupYesWeHack, config.GroupVulBox, config.GroupIssueHunt, config.GroupGObugfree, config.GroupInspectiv, config.GroupCyberBay,
	config.GroupHuntMail, config.GroupOnePassword, config.GroupNetwork, config.GroupPojia, config.GroupScan, config.GroupJev}

// accountPlatforms are the groups that are platforms, polled once saved.
var accountPlatforms = []string{config.GroupHackerOne, config.GroupBugcrowd, config.GroupIntigriti, config.GroupYesWeHack, config.GroupVulBox, config.GroupIssueHunt, config.GroupGObugfree, config.GroupInspectiv, config.GroupCyberBay}

// settingsTabOf keeps application preferences easy to reach without moving
// established platform/service links out of the Accounts tab.
func settingsTabOf(group string) string {
	switch group {
	case config.GroupHuntMail:
		return "email"
	case config.GroupAccess, config.GroupDisplay, config.GroupBrowser, config.GroupSources, config.GroupDeployment:
		return "application"
	default:
		return "accounts"
	}
}

// accountsURL is the page a group's box is on, with msg to show there.
func accountsURL(group, msg string) string {
	if group == config.GroupAI {
		return "/llm?msg=" + msg
	}
	if settingsTabOf(group) == "email" {
		return "/email/setup?msg=" + msg + "#acct-" + group
	}
	return "/settings?tab=" + settingsTabOf(group) + "&msg=" + msg + "#acct-" + group
}

// accountsTab gathers the Accounts tab, or (tab "email") HuntMail's box
// for its Setup tab.
func (s *server) accountsTab(ctx context.Context, rows []platformRow, tab string) (*accountsData, error) {
	return s.accountData(ctx, rows, tab, true)
}

// accountData uses the same connection decisions for API and page reads.
// Only a form needs note flags, additional service panels or OTP widgets.
func (s *server) accountData(ctx context.Context, rows []platformRow, tab string, form bool) (*accountsData, error) {
	var fields []overrides.FieldState
	if s.Accounts == nil { // a read-only copy: every field, none set
		for _, f := range config.Editable {
			fields = append(fields, overrides.FieldState{Field: f, From: overrides.FromNone})
		}
	} else {
		var err error
		if fields, err = s.accountFields(ctx); err != nil {
			return nil, err
		}
	}
	locked := configurationStorageUnavailable(fields)
	if locked {
		for i := range fields {
			fields[i].KeyUnavailable = true
		}
	}
	d := &accountsData{Tab: tab, BackURL: accountReturnFromContext(ctx), KeyUnavailable: locked}
	if s.Restart != nil {
		if pending, runs := s.Restart.Pending(ctx); pending {
			d.Restart = &restartState{Waiting: runs, Return: restartReturnForTab(tab)}
		}
	}
	groups := append([]string(nil), accountGroups...)
	if tab == "application" {
		groups = []string{config.GroupAccess, config.GroupDisplay, config.GroupBrowser, config.GroupSources, config.GroupDeployment}
	}
	for _, f := range fields {
		if f.Group != config.GroupAI && !slices.Contains(groups, f.Group) {
			groups = append(groups, f.Group)
		}
	}
	var noteFlags map[string]bool
	if form && s.Accounts != nil {
		var err error
		noteFlags, err = s.Accounts.AccountNoteFlags(ctx)
		if err != nil && !errors.Is(err, overrides.ErrNotInitialized) && s.Log != nil {
			s.Log.Warn("accounts: cannot read account note flags", "err", err)
		}
	}
	lastCategory := ""
	for _, key := range groups {
		if (form && settingsTabOf(key) != tab) || (!form && !isAccountPlatform(key) && key != config.GroupOnePassword) {
			continue
		}
		g := accountGroup{Key: key, Label: accountGroupLabel(key), Icon: accountGroupIcon(key), Aside: "", Platform: slices.Contains(accountPlatforms, key), HasNotes: noteFlags[key], OnePasswordBindable: isOnePasswordBindableGroup(key)}
		switch {
		case g.Platform:
			g.Label, g.Aside = platformLabel(key), "not set up"
		case key == config.GroupHuntMail:
			g.Label, g.Aside = "HuntMail", "not set up"
			if s.Mail != nil {
				g.Aside, g.MailStatus = "for the Email page", s.mailStatus(ctx)
			}
		case key == config.GroupOnePassword:
			g.Label, g.Icon, g.Aside = "1Password", "key", "credential vault"
		case key == config.GroupPojia:
			g.Label, g.Aside = "POJIA reports", "disclosed history"
		case key == config.GroupScan:
			g.Label, g.Aside = "Scan handoff", "a ScopeSentry instance"
		case key == config.GroupJev:
			g.Label, g.Aside = "Decision model", "asked before a handoff"
		case key == config.GroupSources:
			g.ExampleJSON = customSourceExampleJSON
		}
		bindable := onepassword.GroupBindableFields(key)
		for _, f := range fields {
			if f.Group != key {
				continue
			}
			g.Fields = append(g.Fields, fieldView(f, accountDraftFrom(ctx)))
			g.Saved = g.Saved || f.From == overrides.FromSaved || f.Unreadable
			if f.Set && !f.Unreadable && !f.KeyUnavailable && !f.FromOnePassword && slices.Contains(bindable, f.Name) {
				g.HasLocalSecrets = true
			}
			d.Unreadable = d.Unreadable || f.Unreadable
			d.KeyUnavailable = d.KeyUnavailable || f.KeyUnavailable
		}
		if i := slices.IndexFunc(rows, func(r platformRow) bool { return r.Name == key }); i >= 0 {
			g.Polled, g.SignIn, g.Aside = true, rows[i].SignIn, "polled"
		}
		if opErr := strings.TrimSpace(s.OnePasswordErrors[key]); opErr != "" {
			g.OnePasswordError = opErr
			g.SignIn = append(g.SignIn, signIn{
				NameKey:    "1Password",
				State:      "failed",
				LabelKey:   "failed",
				ProblemKey: "Some 1Password secret references could not be resolved.",
				ActionKey:  "Review 1Password settings",
				ActionURL:  actionWithAccountReturn("/settings?tab=accounts#acct-onepassword", d.BackURL),
			})
		} else if key == config.GroupOnePassword && len(s.OnePasswordErrors) > 0 {
			g.SignIn = append(g.SignIn, signIn{
				NameKey:    "1Password",
				State:      "failed",
				LabelKey:   "failed",
				ProblemKey: "Some 1Password secret references could not be resolved.",
				ActionKey:  "Review 1Password settings",
				ActionURL:  actionWithAccountReturn("/settings?tab=accounts#acct-onepassword", d.BackURL),
			})
		}
		g.Category = groupCategory(key)
		g.NewCategory = g.Category != lastCategory
		lastCategory = g.Category
		g.prepareMethods(accountDraftFrom(ctx))
		g.Configured = connectionConfigured(key, g.Fields)
		if key == config.GroupOnePassword && g.Configured {
			d.OnePasswordConfigured = true
		}
		g.Disconnectable = g.Configured && (g.Platform || key == config.GroupHuntMail || key == config.GroupOnePassword || key == config.GroupPojia || key == config.GroupScan || key == config.GroupJev)
		g.connectionState(d.Restart != nil)
		if key == config.GroupOnePassword && g.StateKey == "Saved" {
			g.State, g.StateKey = s.onePasswordReadiness()
		}
		if g.State == "failed" {
			d.Attention++
		}
		d.Groups = append(d.Groups, g)
		d.Total++
		if g.Configured {
			d.Configured++
		}
		if g.Saved {
			d.Saved++
		}
	}
	if form {
		if s.onePasswordConfigured(ctx) {
			d.OnePasswordConfigured = true
		}
		s.populateAccountGroupOTPs(ctx, d.Groups)
	}
	return d, nil
}

// accountChanges reads a group's form: the fields whose value it changes.
// An empty secret keeps the saved one; its "clear_" box clears it. Text
// fields and switches change when they differ from the value in force, so
// untouched ones keep the currently saved values.
func accountChanges(r *http.Request, fields []overrides.FieldState, group string) map[string]*string {
	changes := map[string]*string{}
	for _, f := range fields {
		if f.Group != group {
			continue
		}
		// A field the form did not submit is unchanged, not emptied. The page always
		// sends every field, so this only bites a script - and it bit: a POST that
		// carried one field cleared a platform's email, because an absent value and
		// an empty one were the same thing here.
		_, sent := r.PostForm[f.Name]
		_, clearing := r.PostForm["clear_"+f.Name]
		if !sent && !clearing {
			continue
		}
		v := r.PostFormValue(f.Name)
		if !strings.HasSuffix(f.Name, "PASSWORD") {
			v = strings.TrimSpace(v)
		}
		switch f.Kind {
		case config.KindSecret:
			switch {
			case r.PostFormValue("clear_"+f.Name) != "":
				if f.Set || f.Unreadable {
					changes[f.Name] = new(string)
				}
			case v != "":
				changes[f.Name] = &v
			}
		case config.KindBool:
			if now := v != "" && !strings.EqualFold(v, "false") && v != "0"; now != f.On() {
				val := strconv.FormatBool(now)
				changes[f.Name] = &val
			}
		default:
			if v != f.Value || f.Unreadable {
				changes[f.Name] = &v
			}
		}
	}
	return changes
}

// formGroup is the group a form is for, from accountGroups.
func formGroup(r *http.Request) (string, bool) {
	group := r.PostFormValue("group")
	for _, field := range config.Editable {
		if field.Group == group {
			return group, true
		}
	}
	return "", false
}

// saveAccounts saves one group's form.
func (s *server) saveAccounts(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	group, ok := formGroup(r)
	if s.Accounts == nil || !ok {
		s.renderSettings(w, r, http.StatusNotFound, "Those settings can't be changed here.")
		return
	}
	fields, err := s.Accounts.Fields(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if r.PostFormValue("disconnect") == "1" || r.PostFormValue("disconnect_website") == "1" {
		changes := disconnectChanges(fields, group, r.PostFormValue("disconnect_website") == "1")
		if group == config.GroupOnePassword && r.PostFormValue("disconnect") == "1" {
			for _, f := range fields {
				if f.Group == config.GroupOnePassword && (f.Name == "HUNTDECK_1PASSWORD_TOKEN" || f.Name == "HUNTDECK_1PASSWORD_URL" || f.Name == "HUNTDECK_1PASSWORD_PROXY") {
					if f.Set || f.Unreadable {
						changes[f.Name] = new(string)
					}
				}
			}
		}
		s.applyAccounts(w, r, group, changes, "accounts-disconnected")
		return
	}
	if draft := connectionMethodProblem(r, fields, group); draft != nil {
		s.accountProblem(w, r, group, draft, http.StatusBadRequest, "validation")
		return
	}
	changes := accountChanges(r, fields, group)
	applyConnectionMethod(r, fields, group, changes)
	s.applyAccounts(w, r, group, changes, "accounts-saved")
}

// resetAccounts is the legacy route for restoring application defaults.
func (s *server) resetAccounts(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	group, ok := formGroup(r)
	if s.Accounts == nil || !ok {
		s.renderSettings(w, r, http.StatusNotFound, "Those settings can't be changed here.")
		return
	}
	changes := map[string]*string{}
	for _, f := range config.Editable {
		if f.Group == group {
			changes[f.Name] = nil
		}
	}
	s.applyAccounts(w, r, group, changes, "accounts-reset")
}

// applyAccounts saves changes, restarts to use them and asks for the
// group's platform to be polled after the restart, so its sign-in shows.
func (s *server) applyAccounts(w http.ResponseWriter, r *http.Request, group string, changes map[string]*string, msg string) {
	if len(changes) == 0 {
		if isAccountPlatform(group) && r.PostFormValue("connect") == "1" {
			fields, err := s.Accounts.Fields(r.Context())
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			var views []accountField
			for _, field := range fields {
				if field.Group == group {
					views = append(views, fieldView(field, nil))
				}
			}
			if !connectionConfigured(group, views) {
				s.accountProblem(w, r, group, validationDraft(r, fields, group, nil), http.StatusBadRequest, "validation")
				return
			}
			if err := s.Accounts.PollAfterRestart(r.Context(), group); err != nil {
				s.accountProblem(w, r, group, validationDraft(r, fields, group, nil), http.StatusServiceUnavailable, "verification")
				return
			}
			if s.Restart != nil {
				s.Restart.Restart(false)
			}
			s.accountRedirect(w, r, group, "accounts-reconnecting")
		} else {
			if group == config.GroupOnePassword && r.PostFormValue("next") == "/1password" {
				target := "/1password?msg=accounts-unchanged"
				if wantsAccountJSON(r) {
					writeJSON(w, http.StatusOK, accountSaveResponse{Redirect: target})
					return
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			s.accountRedirect(w, r, group, "accounts-unchanged")
		}
		return
	}
	if password, changed := changes["HUNTDECK_PASSWORD"]; changed && password != nil && *password != "" && r.PostFormValue("confirm_HUNTDECK_PASSWORD") != *password {
		fields, _ := s.Accounts.Fields(r.Context())
		draft := validationDraft(r, fields, group, nil)
		draft.Invalid["HUNTDECK_PASSWORD"] = "The access passwords do not match."
		s.accountProblem(w, r, group, draft, http.StatusBadRequest, "validation")
		return
	}
	err := s.Accounts.Save(r.Context(), changes)
	var invalid overrides.ValidationError
	switch {
	case errors.As(err, &invalid):
		fields, _ := s.Accounts.Fields(r.Context())
		draft := validationDraft(r, fields, group, invalid)
		s.accountProblem(w, r, group, draft, http.StatusBadRequest, "validation")
		return
	case err != nil:
		fields, _ := s.Accounts.Fields(r.Context())
		code := "save"
		if configurationStorageUnavailable(fields) || errors.Is(err, secretbox.ErrNoKey) {
			code = "storage"
		}
		s.accountProblem(w, r, group, validationDraft(r, fields, group, nil), http.StatusInternalServerError, code)
		return
	}
	pwVal, pwChanged := changes["HUNTDECK_PASSWORD"]
	onlyPassword := pwChanged && len(changes) == 1
	if pwChanged {
		newPassword := ""
		if cfg, err := s.Accounts.Config(r.Context()); err == nil {
			newPassword = cfg.Password.Reveal()
		} else if pwVal != nil {
			newPassword = *pwVal
		}
		s.setAuth(newPassword)
		clearSession(w, r)
	}
	if slices.Contains(accountPlatforms, group) && r.PostFormValue("disconnect") != "1" {
		if err := s.Accounts.PollAfterRestart(r.Context(), group); err != nil {
			s.Log.Warn("accounts: platform not marked to poll after the restart", "platform", group, "err", err)
			msg = "accounts-check-unavailable"
		}
	}
	if !onlyPassword && s.Restart != nil {
		s.Restart.Restart(false)
	}
	if group == config.GroupOnePassword && r.PostFormValue("next") == "/1password" {
		target := "/1password?msg=" + msg
		if wantsAccountJSON(r) {
			writeJSON(w, http.StatusOK, accountSaveResponse{Redirect: target})
			return
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	s.accountRedirect(w, r, group, msg)
}

func restartReturnForTab(tab string) string {
	switch tab {
	case "application":
		return "/settings?tab=application"
	case "email":
		return "/email/setup"
	default:
		return "/settings?tab=accounts"
	}
}

func safeRestartReturn(raw string) string {
	switch raw {
	case "/settings?tab=application", "/settings?tab=accounts", "/settings", "/email/setup", "/llm", "/1password":
		return raw
	default:
		return "/settings?tab=accounts"
	}
}

// restartNow restarts without waiting for running polls.
func (s *server) restartNow(w http.ResponseWriter, r *http.Request) {
	if s.Restart == nil {
		s.renderSettings(w, r, http.StatusServiceUnavailable, "HuntDeck can't restart itself in this process.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	ret := safeRestartReturn(r.PostFormValue("return"))
	s.Restart.Restart(true)
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// restartStatus tells the Accounts tab's script whether the restart is
// still waiting (it reloads the page once it isn't).
func (s *server) restartStatus(w http.ResponseWriter, r *http.Request) {
	pending, waiting := false, false
	if s.Restart != nil {
		var runs []store.Run
		pending, runs = s.Restart.Pending(r.Context())
		waiting = len(runs) > 0
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]bool{"pending": pending, "waiting": waiting})
}

// mailStatus asks HuntMail for its overview, briefly: Settings shows
// whether the address and key work.
func (s *server) mailStatus(ctx context.Context) *mailStatus {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	st, err := s.Mail.Stats(ctx, 0)
	if err != nil {
		return &mailStatus{Problem: mailProblem(err)}
	}
	return &mailStatus{OK: true, Messages: st.Messages, Newest: st.Newest, Version: st.Version}
}

// acctSection groups a credential field for the Accounts tab: the token a
// platform needs first, the optional website login, and the tuning nobody
// changes twice. The field names are the only signal there is.
func acctSection(name string) string {
	switch {
	case strings.HasSuffix(name, "_TOKEN"), strings.HasSuffix(name, "_USERNAME"), name == "IH_API_KEY":
		return "api"
	case strings.HasSuffix(name, "_EMAIL"), strings.HasSuffix(name, "_ACCOUNT"), strings.HasSuffix(name, "_PASSWORD"),
		strings.HasSuffix(name, "_TOTP_SECRET"), strings.HasSuffix(name, "_SESSION"):
		return "web"
	}
	return "advanced"
}

const customSourceExampleJSON = `{
  "version": 1,
  "complete": true,
  "programs": [
    {
      "handle": "acme",
      "name": "Acme Corp",
      "url": "https://platform.example.com/programs/acme",
      "offers_bounty": true,
      "currency": "USD",
      "bounty_min": 100,
      "bounty_max": 5000,
      "scope": [
        {"identifier": "*.acme.example.com", "type": "wildcard", "max_severity": "critical"},
        {"identifier": "admin.acme.example.com", "in_scope": false}
      ]
    }
  ]
}`
