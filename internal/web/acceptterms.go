package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/store"
)

// acceptTerms accepts a program's rules of engagement / terms on its platform
// from the program page, then redirects back with a flash outcome.
func (s *server) acceptTerms(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	platformName := canonicalPlatform(r.PathValue("platform"))
	handle := r.PathValue("handle")
	def := "/programs/" + platformName + "/" + handle
	back := localPath(r.PostFormValue("back"), def)
	sep := "?"
	if strings.Contains(back, "?") {
		sep = "&"
	}
	//nolint:gosec // localPath keeps back to a path on this site
	http.Redirect(w, r, back+sep+s.startAcceptTerms(platformName, handle), http.StatusSeeOther)
}

func (s *server) startAcceptTerms(platformName, handle string) string {
	if s.Poller == nil {
		return "err=poll-disabled"
	}
	err := s.Poller.AcceptTerms(platformName, handle)
	switch {
	case err == nil:
		return "msg=terms-accepted"
	case errors.Is(err, ErrStillAccepting):
		return "msg=terms-accepting"
	case errors.Is(err, store.ErrNotFound):
		return "err=terms-not-found"
	case errors.Is(err, ErrCannotAcceptTerms), errors.Is(err, ErrUnknownPlatform):
		return "err=terms-cannot"
	case errors.Is(err, ErrPlatformDisabled):
		return "err=terms-off"
	}
	s.Log.Warn("accept terms", "platform", platformName, "err", err)
	return "err=terms-failed"
}

func (s *server) apiAcceptTerms(w http.ResponseWriter, r *http.Request) {
	switch s.startAcceptTerms(canonicalPlatform(r.PathValue("platform")), r.PathValue("handle")) {
	case "msg=terms-accepted":
		writeJSON(w, http.StatusOK, apiOKJSON{Status: "accepted"})
	case "msg=terms-accepting":
		writeJSON(w, http.StatusAccepted, apiOKJSON{Status: "accepting"})
	case "err=terms-not-found":
		writeJSONError(w, http.StatusNotFound, "no such program")
	case "err=terms-cannot":
		writeJSONError(w, http.StatusNotFound, "this platform's rules of engagement can't be accepted from HuntDeck")
	case "err=terms-off":
		writeJSONError(w, http.StatusConflict, "platform disabled in Settings")
	case "err=terms-failed":
		writeJSONError(w, http.StatusBadGateway, "the platform didn't accept the rules of engagement; the details are in the server log")
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "accepting rules of engagement is unavailable")
	}
}

func (s *server) acceptsTerms(platformName string) bool {
	for _, p := range s.Platforms {
		if p.Name == platformName {
			return p.AcceptsTerms
		}
	}
	return false
}
