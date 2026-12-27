package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

const maxReviewInputs = 5000

type scopeReviewRequest struct {
	Program       string   `json:"program"`
	Hosts         []string `json:"hosts"`
	MaxAgeSeconds *int     `json:"max_age_seconds"`
}

// apiScopeValidate checks an inventory against its original program. Another
// program's permission is never a substitute for a missing or expired grant.
func (s *server) apiScopeValidate(w http.ResponseWriter, r *http.Request) {
	var req scopeReviewRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, matchManyBytes))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
		if trailing := dec.Decode(&struct{}{}); trailing != io.EOF {
			err = trailing
			if err == nil {
				err = errors.New("trailing data")
			}
		}
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) || len(req.Hosts) > maxReviewInputs {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "send at most 5000 inputs and 4 MiB")
		return
	}
	plat, handle, ok := strings.Cut(strings.TrimSpace(req.Program), "/")
	key := store.ProgramKey{Platform: canonicalPlatform(plat), Handle: strings.TrimSpace(handle)}
	if err != nil || !ok || key.Platform == "" || key.Handle == "" || strings.Contains(key.Handle, "/") || len(req.Hosts) == 0 {
		writeJSONError(w, http.StatusBadRequest, "expected program (platform/handle) and a non-empty hosts array")
		return
	}
	if req.MaxAgeSeconds != nil && (*req.MaxAgeSeconds <= 0 || *req.MaxAgeSeconds > 31536000) {
		writeJSONError(w, http.StatusBadRequest, "max_age_seconds must be between 1 and 31536000")
		return
	}
	snap, err := s.Store.ScopeForValidation(r.Context(), key)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "no such program")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if snap.Blocked == "" && req.MaxAgeSeconds != nil && s.Store.Now().Sub(*snap.CheckedAt) > time.Duration(*req.MaxAgeSeconds)*time.Second {
		snap.Blocked = "stale"
	}
	out := apiScopeValidationJSON{AllInScope: true, Results: make([]apiScopeReview, len(req.Hosts))}
	for i, raw := range req.Hosts {
		if r.Context().Err() != nil {
			return
		}
		row := apiScopeReview{Index: i, Program: key.Platform + "/" + key.Handle, ScopeCheckedAt: snap.CheckedAt, Status: "invalid"}
		if input, valid := reviewInput(raw); valid {
			row.Input = input
			row.Status, row.Via, row.RemovedAt = snap.Review(input)
			if j := strings.IndexAny(row.Via, "?#"); j >= 0 {
				row.Via = row.Via[:j]
				if row.Status == "in_scope" {
					row.Status = "review"
				}
			}
			row.InScope = row.Status == "in_scope"
		}
		out.Results[i] = row
		out.AllInScope = out.AllInScope && row.InScope
	}
	writeJSON(w, http.StatusOK, out)
}

// Never echo credentials or a URL's query or fragment. Reject ambiguous paths
// instead of letting a permissive host parser turn malformed data into a grant.
func reviewInput(raw string) (string, bool) {
	input := strings.TrimSpace(raw)
	if i := strings.IndexAny(input, "?#"); i >= 0 {
		input = input[:i]
	}
	if input == "" || len(input) > 4096 || strings.ContainsAny(input, "\\ \r\n\t*") {
		return "", false
	}
	if ip, err := netip.ParseAddr(input); err == nil {
		return ip.String(), ip.Zone() == ""
	}
	probe := input
	if !strings.Contains(probe, "://") {
		probe = "//" + input
	}
	u, err := url.Parse(probe)
	if err != nil || u.User != nil || u.Host == "" || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", false
		}
	}
	if strings.ContainsAny(u.Path, "\\%") || strings.Contains(u.Path, "//") || strings.Contains(u.Path+"/", "/../") || strings.Contains(u.Path+"/", "/./") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return "", false
	}
	hosts, _, ok := scope.Candidates(input)
	// Candidates drops intermediate parents on very deep names. A skipped
	// exclusion must not be mistaken for permission from a wider wildcard.
	return input, ok && strings.Count(hosts[0], ".") < scope.MaxCandidates
}
