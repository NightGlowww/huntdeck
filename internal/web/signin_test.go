package web

import (
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestSignInLines(t *testing.T) {
	ago := func(d time.Duration) *time.Time { v := time.Now().Add(-d); return &v }
	runs := []store.Run{{Platform: "p", Mode: "quick", Status: store.RunOK, StartedAt: time.Now().Add(-time.Hour)},
		{Platform: "p", Mode: "full", Status: store.RunFailed, StartedAt: time.Now()}}
	tests := []struct {
		name  string
		creds []platform.Credential
		web   *platform.WebSession
		runs  []store.Run
		want  []string // "state label name: parts | problem"
	}{
		{"accepted", []platform.Credential{{Name: "API token", LastOK: ago(time.Minute)}}, nil, nil,
			[]string{"ok ok API token: accepted"}},
		{"a login's session", []platform.Credential{{Name: "Login", LastOK: ago(time.Minute), SignedIn: ago(3 * time.Hour), Expires: ago(-time.Hour)}}, nil, nil,
			[]string{"ok ok Login: accepted, signed in, expires"}},
		{"refused since", []platform.Credential{{Name: "Login", LastOK: ago(time.Hour), LastFail: ago(time.Minute), Failure: "password not accepted", Stuck: true}}, nil, nil,
			[]string{"failed rejected Login: refused, save the connection settings to retry | The service did not accept these credentials. Check the account details and save to retry."}},
		{"old polls do not verify current credentials", []platform.Credential{{Name: "API token"}}, nil, runs,
			[]string{" Waiting for verification API token: The connection will be checked when the next sync starts."}},
		{"not used yet", []platform.Credential{{Name: "API token"}}, nil, nil,
			[]string{" Waiting for verification API token: The connection will be checked when the next sync starts."}},
		{"public only", []platform.Credential{}, nil, nil, []string{" public No login: public programs only"}},
		{"website signed in", []platform.Credential{{Name: "API token", LastOK: ago(time.Minute)}},
			&platform.WebSession{SignedIn: true, LastRenewal: ago(time.Hour)}, nil,
			[]string{"ok ok API token: accepted", "ok ok Website login: signed in, renewed"}},
		{"website rejected", nil, &platform.WebSession{Stuck: true, Failure: "bad password.", LastFailure: ago(time.Hour)}, nil,
			[]string{"failed rejected Website login: refused | The service did not accept these credentials. Check the account details and save to retry."}},
		{"website login stalled", []platform.Credential{{Name: "Website login", LastFail: ago(time.Minute), Failure: `hackerone: website login: the page didn't move on from login (still at "login" after 1m30s)`}}, nil, nil,
			[]string{"failed failed Website login: failed | The login page did not advance. Open the login browser to check or finish signing in, then try again."}},
		{"website login captcha", []platform.Credential{{Name: "Website login", LastFail: ago(time.Minute), Failure: `hackerone: website login: the page didn't move on from login (still at "login" after 1m30s; captcha challenge visible)`}}, nil, nil,
			[]string{"failed failed Website login: failed | Complete the verification in the login browser, then try again."}},
		{"website login stalled on 2FA page", []platform.Credential{{Name: "Website login", LastFail: ago(time.Minute), Failure: `hackerone: website login: the page didn't move on from login (still at "login" after 1m30s; path /users/sign_in, title "Two-factor authentication | HackerOne")`}}, nil, nil,
			[]string{"failed failed Website login: failed | The login page did not advance. Open the login browser to check or finish signing in, then try again."}},
		{"website login missing TOTP secret", nil, &platform.WebSession{Stuck: true, LastFailure: ago(time.Minute), Failure: `hackerone: website login: the account asks for a 2FA code; set H1_TOTP_SECRET`}, nil,
			[]string{"failed rejected Website login: refused | This account needs two-step verification. Enter the authenticator setup key and save the connection to retry."}},
	}
	s := &server{}
	for _, tt := range tests {
		p := PlatformInfo{Name: "p"}
		if tt.creds != nil {
			p.Credentials = func() []platform.Credential { return tt.creds }
		}
		var web *webSyncRow
		if tt.web != nil {
			web = &webSyncRow{Session: *tt.web}
		}
		var got []string
		for _, l := range s.signIns(p, tt.runs, web) {
			var parts []string
			for _, pt := range l.Parts {
				parts = append(parts, pt.TextKey)
			}
			line := l.State + " " + l.LabelKey + " " + l.NameKey + ": " + strings.Join(parts, ", ")
			if l.ProblemKey != "" {
				line += " | " + l.ProblemKey
			}
			got = append(got, line)
		}
		if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
			t.Errorf("%s:\n got %q\nwant %q", tt.name, got, tt.want)
		}
	}
}
