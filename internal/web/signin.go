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
	Platform             string     // owning platform key, for website-login actions
	NameKey              string     // a translation key: "API token", "Website login", "No login"
	State                string     // the chip's class: "ok", "failed", or "" not known yet
	LabelKey             string     // the chip's text, as a translation key
	Parts                []signPart // what's known, after the name
	Problem              string     // optional redacted details
	ProblemKey           string
	ActionKey, ActionURL string
	// Watch links Settings' Browser tab, for website logins when VNC is
	// on: to see a login, or finish one by hand.
	Watch     string
	CanSignIn bool // true when immediate browser sign-in is available
	SigningIn bool // true while an immediate sign-in is running right now
}

// signPart is "accepted 4m ago": text, then how long ago When, how long
// until In, or the date and time At.
type signPart struct {
	TextKey      string
	When, In, At *time.Time
}

// signIns are a platform's credentials' lines. Credentials not used since
// a restart count as accepted by the last poll that worked, which had to
// sign in; the website login, if any, reports its own session.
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
	if s.Accounts != nil {
		if fields, err := s.accountFields(ctx); err == nil {
			for _, f := range fields {
				if f.Group == p.Name && (f.Secret() || strings.HasSuffix(f.Name, "_EMAIL") || strings.HasSuffix(f.Name, "_ACCOUNT") || strings.HasSuffix(f.Name, "_USERNAME")) && f.UpdatedAt.After(changed) {
					changed = f.UpdatedAt
				}
			}
		}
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
			line := credentialLine(c, nil)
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
		line.State, line.LabelKey, line.Parts = "ok", "ok", []signPart{{TextKey: "accepted", When: c.LastOK}}
		if c.SignedIn != nil {
			line.Parts = append(line.Parts, signPart{TextKey: "signed in", When: c.SignedIn})
		}
		if c.Expires != nil && c.Expires.Before(time.Now()) {
			break // a pasted session's last known expiry, gone by
		}
		if c.Expires != nil {
			line.Parts = append(line.Parts, signPart{TextKey: "expires", In: c.Expires})
		}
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
