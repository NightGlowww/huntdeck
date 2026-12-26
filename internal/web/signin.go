package web

import (
	"context"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Settings' Sign-in column: each credential a platform signs in with, and
// whether the platform accepted it when it was last used.

// signIn is one credential's line.
type signIn struct {
	AcceptedAt, ExpiresAt *time.Time // live credential evidence for the private account API
	Platform              string     // owning platform key, for website-login actions
	NameKey               string     // a translation key: "API token", "Website login", "No login"
	RecentSync            bool       // the listing finished successfully, but this credential is still unverified
	State                 string     // the chip's class: "ok", "failed", or "" not known yet
	LabelKey              string     // the chip's text, as a translation key
	Parts                 []signPart // what's known, after the name
	Problem               string     // optional redacted details
	ProblemKey            string
	ActionKey, ActionURL  string
	// Watch links Settings' Browser tab, for website logins when VNC is
	// on: to see a login, or finish one by hand.
	Watch     string
	CanSignIn bool // true when immediate browser sign-in is available
	SigningIn bool // true while an immediate sign-in is running right now
}

// signPart is "verified 4m ago": text, then how long ago When, how long
// until In, or the date and time At.
type signPart struct {
	TextKey      string
	When, In, At *time.Time
}

// A completed listing can explain a pending check after restart. Only the
// credential reporter or the website session can report a live connection.
func (s *server) signIns(p PlatformInfo, latest []store.Run, web *webSyncRow) []signIn {
	return s.signInsWithContext(context.Background(), p, latest, web)
}

func (s *server) signInsWithContext(ctx context.Context, p PlatformInfo, latest []store.Run, web *webSyncRow) []signIn {
	if s.Restart != nil {
		if pending, _ := s.Restart.Pending(ctx); pending {
			return []signIn{{NameKey: "Connection", LabelKey: "Waiting to apply"}}
		}
	}
	var changed time.Time
	historyAvailable := true
	if s.Accounts != nil {
		fields, err := s.accountFields(ctx)
		historyAvailable = err == nil
		var vaultChanged time.Time
		bound := false
		for _, f := range fields {
			if f.Group == config.GroupOnePassword && f.UpdatedAt.After(vaultChanged) {
				vaultChanged = f.UpdatedAt
			}
			if f.Group != p.Name {
				continue
			}
			bound = bound || f.FromOnePassword
			if f.Unreadable || f.KeyUnavailable {
				historyAvailable = false
			}
			credential := f.Secret() || strings.HasSuffix(f.Name, "_EMAIL") || strings.HasSuffix(f.Name, "_ACCOUNT") ||
				strings.HasSuffix(f.Name, "_USERNAME") || strings.HasSuffix(f.Name, "_PUBLIC_ONLY")
			if credential && f.UpdatedAt.After(changed) {
				changed = f.UpdatedAt
			}
		}
		if bound && vaultChanged.After(changed) {
			changed = vaultChanged
		}
	}
	var poll *time.Time
	if historyAvailable {
		poll = recentListing(p.Name, latest, changed, time.Now())
	}
	var out []signIn
	if p.Credentials != nil {
		creds := p.Credentials()
		if len(creds) == 0 {
			out = append(out, signIn{NameKey: "No login", LabelKey: "public", Parts: []signPart{{TextKey: "public programs only"}}})
		}
		for _, c := range creds {
			if c.LastOK != nil && c.LastOK.Before(changed) {
				c.LastOK, c.SignedIn, c.Expires = nil, nil, nil
			}
			if c.LastFail != nil && c.LastFail.Before(changed) {
				c.Failure, c.Stuck, c.LastFail = "", false, nil
			}
			history := poll
			// Listings on these two platforms use the API, independently of
			// their optional website login.
			if c.Name == "Website login" && (p.Name == config.GroupHackerOne || p.Name == config.GroupIntigriti) {
				history = nil
			}
			line := credentialLine(c, history)
			connectionProblem(&line, p.Name)
			line.ActionURL = actionWithAccountReturn(line.ActionURL, accountReturnFromContext(ctx))
			out = append(out, line)
		}
	}
	if web != nil {
		line := websiteLine(web.Session)
		connectionProblem(&line, p.Name)
		line.ActionURL = actionWithAccountReturn(line.ActionURL, accountReturnFromContext(ctx))
		out = append(out, line)
	}
	if s.hasBrowser() {
		signing := s.isSigningIn(p.Name)
		for i := range out {
			if out[i].NameKey == "Website login" {
				out[i].Platform = p.Name
				out[i].CanSignIn = s.SignIn != nil
				out[i].SigningIn = signing
				if signing {
					out[i].State = "running"
					out[i].LabelKey = "Signing in…"
					out[i].Problem, out[i].ProblemKey, out[i].ActionKey, out[i].ActionURL = "", "", "", ""
				}
				if s.VNC != nil {
					out[i].Watch = actionWithAccountReturn("/settings?tab=browser", accountReturnFromContext(ctx))
				}
			}
		}
	}
	return out
}

// Choose the latest run first so an older success cannot mask a more
// recent failure, partial result or unfinished check. Compare the start
// against configuration changes, and the actual finish against freshness.
func recentListing(name string, runs []store.Run, changed, now time.Time) *time.Time {
	var last *store.Run
	for i := range runs {
		r := &runs[i]
		if r.Platform != name || (r.Mode != "quick" && r.Mode != "full") {
			continue
		}
		if last == nil || r.StartedAt.After(last.StartedAt) || (r.StartedAt.Equal(last.StartedAt) && r.ID > last.ID) {
			last = r
		}
	}
	if last == nil || last.Status != store.RunOK || last.FinishedAt == nil ||
		last.Trigger == store.TriggerProgram || last.Trigger == store.TriggerEdit || !last.StartedAt.After(changed) {
		return nil
	}
	finished := last.FinishedAt
	if finished.Before(last.StartedAt) || finished.After(now) || now.Sub(*finished) > 24*time.Hour {
		return nil
	}
	return finished
}

func credentialLine(c platform.Credential, poll *time.Time) signIn {
	line := signIn{NameKey: c.Name}
	switch {
	case c.Failure != "" && c.Stuck:
		line.State, line.LabelKey, line.Problem = "failed", "rejected", c.Failure
		line.Parts = []signPart{{TextKey: "refused", When: c.LastFail}, {TextKey: "save the connection settings to retry"}}
	case c.Failure != "":
		line.State, line.LabelKey, line.Problem = "failed", "failed", c.Failure
		line.Parts = []signPart{{TextKey: "failed", When: c.LastFail}}
	case c.LastOK != nil:
		line.AcceptedAt, line.ExpiresAt = c.LastOK, c.Expires
		line.State, line.LabelKey, line.Parts = "ok", "ok", []signPart{{TextKey: "verified", When: c.LastOK}}
		if c.SignedIn != nil {
			line.Parts = append(line.Parts, signPart{TextKey: "signed in", When: c.SignedIn})
		}
		if c.Expires != nil && c.Expires.Before(time.Now()) {
			break // a pasted session's last known expiry, gone by
		}
		if c.Expires != nil {
			line.Parts = append(line.Parts, signPart{TextKey: "expires", In: c.Expires})
		}
	case poll != nil && !c.Stuck && c.LastFail == nil && (c.Expires == nil || c.Expires.After(time.Now())):
		line.RecentSync = true
		line.LabelKey, line.Parts = "Waiting for verification", []signPart{{TextKey: "Last synced", When: poll}}
	default:
		line.LabelKey, line.Parts = "Waiting for verification", []signPart{{TextKey: "The connection will be checked when the next sync starts."}}
	}
	return line
}

func websiteLine(ws platform.WebSession) signIn {
	line := signIn{NameKey: "Website login"}
	switch {
	case ws.Stuck:
		line.State, line.LabelKey, line.Problem = "failed", "rejected", ws.Failure
		line.Parts = []signPart{{TextKey: "refused", When: ws.LastFailure}}
	case ws.SignedIn:
		line.AcceptedAt = ws.LastBrowserLogin
		if ws.LastRenewal != nil && (line.AcceptedAt == nil || ws.LastRenewal.After(*line.AcceptedAt)) {
			line.AcceptedAt = ws.LastRenewal
		}
		line.State, line.LabelKey = "ok", "ok"
		line.Parts = []signPart{{TextKey: "signed in"}}
	case ws.Failure != "":
		line.State, line.LabelKey, line.Problem = "failed", "failed", ws.Failure
		line.Parts = []signPart{{TextKey: "failed", When: ws.LastFailure}}
		if ws.RetryAfter != nil {
			line.Parts = append(line.Parts, signPart{TextKey: "tries again after", At: ws.RetryAfter})
		}
	default:
		line.LabelKey, line.Parts = "Waiting for verification", []signPart{{TextKey: "The connection will be checked when the next sync starts."}}
	}
	if ws.LastRenewal != nil && ws.SignedIn {
		line.Parts = append(line.Parts, signPart{TextKey: "renewed", When: ws.LastRenewal})
	}
	if ws.LastBrowserLogin != nil && ws.SignedIn {
		line.Parts = append(line.Parts, signPart{TextKey: "browser login", When: ws.LastBrowserLogin})
	}
	return line
}

// A provider error becomes an actionable, translated problem. Internal variable
// names and provider response bodies do not become account-page copy.
func connectionProblem(line *signIn, platformName string) {
	if line.Problem == "" {
		return
	}
	problem := strings.ToLower(line.Problem)
	line.ProblemKey = "The connection could not be verified. Review its settings and try again."
	line.ActionKey = "Review connection"
	line.ActionURL = "/settings?tab=accounts#acct-" + platformName
	switch {
	case strings.Contains(problem, "1password") && strings.Contains(problem, "totp"):
		line.ProblemKey = "Could not get a current code from 1Password. Check the one-time password binding."
		line.ActionKey, line.ActionURL = "Open 1Password", "/1password"
	case strings.Contains(problem, "1password could not provide the sign-in password"):
		line.ProblemKey = "Could not get the login password from 1Password. Check the account binding."
		line.ActionKey, line.ActionURL = "Open 1Password", "/1password"
	case platformName == config.GroupBugcrowd && strings.Contains(problem, "no authenticator-app option"):
		line.ProblemKey = "Bugcrowd did not offer Google Authenticator. Finish verification in the login browser."
		line.ActionKey, line.ActionURL = "Open login browser", "/settings?tab=browser"
	case strings.Contains(problem, "captcha") || strings.Contains(problem, "challenge"):
		line.ProblemKey = "Complete the verification in the login browser, then try again."
		line.ActionKey, line.ActionURL = "Open login browser", "/settings?tab=browser"
	case strings.Contains(problem, "didn't move on") || strings.Contains(problem, "still at "):
		line.ProblemKey = "The login page did not advance. Open the login browser to check or finish signing in, then try again."
		line.ActionKey, line.ActionURL = "Open login browser", "/settings?tab=browser"
	case strings.Contains(problem, "2fa") || strings.Contains(problem, "totp") || strings.Contains(problem, "two-factor"):
		line.ProblemKey = "This account needs two-step verification. Enter the authenticator setup key and save the connection to retry."
		if platformName == config.GroupBugcrowd {
			line.ProblemKey = "Enter the Bugcrowd authenticator setup key or bind the one-time password from 1Password."
		}
		line.ActionKey = "Set up two-step verification"
		for _, field := range config.Editable {
			if field.Group == platformName && strings.HasSuffix(field.Name, "_TOTP_SECRET") {
				line.ActionURL = "/settings?tab=accounts#acct-" + field.Name
				break
			}
		}
	case strings.Contains(problem, "password") || strings.Contains(problem, "credential") || strings.Contains(problem, "401") || strings.Contains(problem, "403"):
		line.ProblemKey = "The service did not accept these credentials. Check the account details and save to retry."
	case strings.Contains(problem, "timeout") || strings.Contains(problem, "connection") || strings.Contains(problem, "network"):
		line.ProblemKey = "The service could not be reached. Check the network or proxy settings and try again."
	}
	line.Problem = ""
}
