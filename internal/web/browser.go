package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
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

// ClipboardBrowser is an optional LoginBrowser capability supporting
// bidirectional text paste and selection copy in the active tab.
type ClipboardBrowser interface {
	PasteText(ctx context.Context, text string) error
	CopySelection(ctx context.Context) (string, error)
}

// browserData is the Browser tab.
type browserData struct {
	Live           bool // VNC is on: the screen shows on the page
	Running        bool
	OnePasswordExt bool // HUNTDECK_CHROME_1PASSWORD_EXT is enabled
	Tabs           []browserTabRow
	OTPs           []browserOTPRow
}

type browserOTPRow struct {
	Name         string
	OTPField     string
	OTPCode      string
	OTPRemaining int
}

type browserTabRow struct {
	Name         string
	Login        *signIn // the website login's line, from Polling's
	SigningIn    bool
	HasOTP       bool
	OTPField     string
	OTPCode      string
	OTPRemaining int
}

// browserTab gathers the Browser tab from the platforms' rows.
func (s *server) browserTab(rows []platformRow) *browserData {
	var d *browserData
	var tabs []string
	switch {
	case s.hasBrowser():
		d, tabs = &browserData{Live: s.VNC != nil, Running: s.Browser.Running(), OnePasswordExt: s.Chrome1PasswordExt}, s.Browser.Tabs()
	case s.ReadOnly: // a tour: every platform has its tab there, none running
		d = &browserData{}
		for _, r := range rows {
			tabs = append(tabs, r.Name)
		}
	default:
		return nil
	}
	var snaps []overrides.TOTPSnapshot
	var otpByPlatform map[string]overrides.TOTPSnapshot
	if !s.ReadOnly && s.Accounts != nil {
		if got, err := s.Accounts.TOTPWidgets(context.Background(), time.Now()); err == nil && len(got) > 0 {
			snaps = got
			otpByPlatform = make(map[string]overrides.TOTPSnapshot, len(snaps))
			for _, snap := range snaps {
				if mf, ok := config.ManagedField(snap.Field); ok {
					otpByPlatform[mf.Group] = snap
				}
			}
		}
	}
	seenOTP := make(map[string]bool, len(otpByPlatform))
	for _, name := range tabs {
		row := browserTabRow{Name: name, SigningIn: s.isSigningIn(name)}
		if snap, ok := otpByPlatform[name]; ok {
			row.HasOTP = true
			row.OTPField = snap.Field
			row.OTPCode = snap.Formatted
			row.OTPRemaining = snap.Remaining
			d.OTPs = append(d.OTPs, browserOTPRow{
				Name:         name,
				OTPField:     snap.Field,
				OTPCode:      snap.Formatted,
				OTPRemaining: snap.Remaining,
			})
			seenOTP[name] = true
		}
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
	for _, snap := range snaps {
		mf, ok := config.ManagedField(snap.Field)
		if !ok || seenOTP[mf.Group] {
			continue
		}
		d.OTPs = append(d.OTPs, browserOTPRow{
			Name:         mf.Group,
			OTPField:     snap.Field,
			OTPCode:      snap.Formatted,
			OTPRemaining: snap.Remaining,
		})
		seenOTP[mf.Group] = true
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

type browserClipboardReply struct {
	Text    string `json:"text"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
}

func (s *server) clipboardBrowser(w http.ResponseWriter) (ClipboardBrowser, bool) {
	if s.ReadOnly || s.Browser == nil {
		writeJSON(w, http.StatusNotFound, browserClipboardReply{Error: "not available"})
		return nil, false
	}
	cb, ok := s.Browser.(ClipboardBrowser)
	if !ok {
		writeJSON(w, http.StatusNotFound, browserClipboardReply{Error: "clipboard is not available for this browser"})
		return nil, false
	}
	if !s.Browser.Running() {
		writeJSON(w, http.StatusConflict, browserClipboardReply{Running: false, Error: "The login browser is not running."})
		return nil, false
	}
	return cb, true
}

// browserClipboardGet copies selected non-password text from the active tab.
func (s *server) browserClipboardGet(w http.ResponseWriter, r *http.Request) {
	cb, ok := s.clipboardBrowser(w)
	if !ok {
		return
	}
	text, err := cb.CopySelection(r.Context())
	if errors.Is(err, weblogin.ErrNotRunning) {
		writeJSON(w, http.StatusConflict, browserClipboardReply{Running: false, Error: "The login browser is not running."})
		return
	}
	if err != nil {
		if s.Log != nil {
			s.Log.Error("login browser: copy selection", "err", err)
		}
		writeJSON(w, http.StatusInternalServerError, browserClipboardReply{Running: s.Browser.Running(), Error: "Could not read selection from the login browser."})
		return
	}
	writeJSON(w, http.StatusOK, browserClipboardReply{Text: text, Running: s.Browser.Running()})
}

// browserClipboardPost pastes text into the focused element of the active tab.
func (s *server) browserClipboardPost(w http.ResponseWriter, r *http.Request) {
	cb, ok := s.clipboardBrowser(w)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		status := http.StatusBadRequest
		msg := "Invalid clipboard payload."
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
			msg = "Clipboard text is too large."
		}
		writeJSON(w, status, browserReply{Running: s.Browser.Running(), Error: msg})
		return
	}
	if err := cb.PasteText(r.Context(), req.Text); err != nil {
		if errors.Is(err, weblogin.ErrNotRunning) {
			writeJSON(w, http.StatusConflict, browserReply{Running: false, Error: "The login browser is not running."})
			return
		}
		if s.Log != nil {
			s.Log.Error("login browser: paste text", "err", err)
		}
		writeJSON(w, http.StatusInternalServerError, browserReply{Running: s.Browser.Running(), Error: "Could not paste into the login browser."})
		return
	}
	writeJSON(w, http.StatusOK, browserReply{Running: s.Browser.Running()})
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
