package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// Settings' Browser tab: the one Chrome website logins share
// (weblogin.Host), shown live on the page when VNC is on, with a tab per
// platform to bring forward and see its session, or finish a login by
// hand.

// LoginBrowser is the shared login browser.
type LoginBrowser interface {
	// Show brings a platform's tab to the front, starting the browser and
	// opening the tab at its page if need be, with the session HuntDeck
	// uses.
	Show(ctx context.Context, tab string) error
	// Close ends the browser; it starts again when next needed. While a
	// login runs it returns weblogin.ErrLoginRunning.
	Close() error
	Running() bool
	// Tabs are the platforms that log in in it.
	Tabs() []string
}

// browserData is the Browser tab.
type browserData struct {
	Live    bool // VNC is on: the screen shows on the page
	Running bool
	Tabs    []browserTabRow
}

type browserTabRow struct {
	Name      string
	Login     *signIn // the website login's line, from Polling's
	SigningIn bool
}

// browserTab gathers the Browser tab from the platforms' rows.
func (s *server) browserTab(rows []platformRow) *browserData {
	var d *browserData
	var tabs []string
	switch {
	case s.hasBrowser():
		d, tabs = &browserData{Live: s.VNC != nil, Running: s.Browser.Running()}, s.Browser.Tabs()
	case s.ReadOnly: // a tour: every platform has its tab there, none running
		d = &browserData{}
		for _, r := range rows {
			tabs = append(tabs, r.Name)
		}
	default:
		return nil
	}
	for _, name := range tabs {
		row := browserTabRow{Name: name, SigningIn: s.isSigningIn(name)}
		if i := slices.IndexFunc(rows, func(r platformRow) bool { return r.Name == name }); i >= 0 {
			for j := range rows[i].SignIn {
				if l := rows[i].SignIn[j]; l.NameKey == "Website login" {
					l.Watch = "" // the link here
					l.CanSignIn = false
					row.Login = &l
				}
			}
		}
		d.Tabs = append(d.Tabs, row)
	}
	return d
}

func (s *server) isSigningIn(name string) bool {
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	return s.signingIn[name]
}

// hasBrowser reports whether there's a login browser with a platform
// logging in in it.
func (s *server) hasBrowser() bool { return s.Browser != nil && len(s.Browser.Tabs()) > 0 }

// browserStatus returns whether the shared login browser is running right now.
func (s *server) browserStatus(w http.ResponseWriter, _ *http.Request) {
	if s.ReadOnly || s.Browser == nil {
		writeJSON(w, http.StatusNotFound, browserReply{})
		return
	}
	writeJSON(w, http.StatusOK, browserReply{Running: s.Browser.Running(), SigningIn: s.activeSignIns()})
}

func (s *server) activeSignIns() []string {
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	if len(s.signingIn) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.signingIn))
	for k, v := range s.signingIn {
		if v {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// browserShow brings a platform's tab to the front.
func (s *server) browserShow(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("platform")
	switch {
	case s.Browser == nil:
		s.browserDone(w, r, http.StatusNotFound, "browser-none")
	case !slices.Contains(s.Browser.Tabs(), name):
		s.browserDone(w, r, http.StatusNotFound, "browser-unknown")
	default:
		err := s.Browser.Show(r.Context(), name)
		if err != nil {
			s.Log.Error("login browser: show tab", "platform", name, "err", err)
			s.browserDone(w, r, http.StatusInternalServerError, "browser-failed")
			return
		}
		s.browserDone(w, r, http.StatusOK, "")
	}
}

// browserClose ends the browser.
func (s *server) browserClose(w http.ResponseWriter, r *http.Request) {
	if s.Browser == nil {
		s.browserDone(w, r, http.StatusNotFound, "browser-none")
		return
	}
	if err := s.Browser.Close(); err != nil {
		if errors.Is(err, weblogin.ErrLoginRunning) {
			s.browserDone(w, r, http.StatusConflict, "browser-busy")
			return
		}
		s.Log.Error("login browser: close", "err", err)
		s.browserDone(w, r, http.StatusInternalServerError, "browser-failed")
		return
	}
	s.browserDone(w, r, http.StatusOK, "")
}

// browserSignIn clears any failed-login backoff and starts an immediate sign-in.
func (s *server) browserSignIn(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("platform")
	ret := browserReturnTarget(r.FormValue("return"))
	switch {
	case s.Browser == nil:
		s.browserDoneReturn(w, r, http.StatusNotFound, "browser-none", ret)
		return
	case !slices.Contains(s.Browser.Tabs(), name):
		s.browserDoneReturn(w, r, http.StatusNotFound, "browser-unknown", ret)
		return
	case s.SignIn == nil:
		s.browserDoneReturn(w, r, http.StatusServiceUnavailable, "browser-signin-unavailable", ret)
		return
	}
	s.signInMu.Lock()
	if s.signingIn == nil {
		s.signingIn = map[string]bool{}
	}
	if s.signingIn[name] {
		s.signInMu.Unlock()
		s.browserDoneReturn(w, r, http.StatusConflict, "browser-signin-busy", ret)
		return
	}
	s.signingIn[name] = true
	s.signInMu.Unlock()

	signInFn := s.SignIn
	log := s.Log
	go func() {
		defer func() {
			s.signInMu.Lock()
			delete(s.signingIn, name)
			s.signInMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), weblogin.LoginBudget)
		defer cancel()
		if err := signInFn(ctx, name); err != nil {
			if log != nil {
				log.Warn("login browser: immediate sign-in failed", "platform", name, "err", err)
			}
			return
		}
		if log != nil {
			log.Info("login browser: immediate sign-in succeeded", "platform", name)
		}
	}()

	const msgKey = "browser-signin-started"
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		reply := browserReply{
			Started:   true,
			Message:   s.translateFlash(r, flashMessages[msgKey]),
			Running:   s.Browser.Running(),
			SigningIn: s.activeSignIns(),
		}
		writeJSON(w, http.StatusAccepted, reply)
		return
	}
	sep := "?"
	if strings.Contains(ret, "?") {
		sep = "&"
	}
	http.Redirect(w, r, ret+sep+"msg="+msgKey, http.StatusSeeOther)
}

func browserReturnTarget(raw string) string {
	switch raw {
	case "/settings", "/settings?tab=accounts", "/settings?tab=browser":
		return raw
	default:
		return "/settings?tab=browser"
	}
}

func (s *server) translateFlash(r *http.Request, msg string) string {
	if msg == "" || s.messages == nil {
		return msg
	}
	return s.messages.T(s.langOf(r), msg)
}

// browserReply is the answer to the Browser tab's script.
type browserReply struct {
	Running   bool     `json:"running"`
	Started   bool     `json:"started,omitempty"`
	SigningIn []string `json:"signing_in,omitempty"`
	Message   string   `json:"message,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// browserDone answers the tab's script with JSON, or a form post (no
// script) by going back to the tab, with errKey's message if it failed.
func (s *server) browserDone(w http.ResponseWriter, r *http.Request, status int, errKey string) {
	s.browserDoneReturn(w, r, status, errKey, "/settings?tab=browser")
}

func (s *server) browserDoneReturn(w http.ResponseWriter, r *http.Request, status int, errKey, ret string) {
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		reply := browserReply{Error: s.translateFlash(r, flashErrors[errKey])}
		if s.Browser != nil {
			reply.Running = s.Browser.Running()
		}
		writeJSON(w, status, reply)
		return
	}
	if errKey != "" {
		sep := "?"
		if strings.Contains(ret, "?") {
			sep = "&"
		}
		ret += sep + "err=" + errKey
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}
