package web

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/store"
)

// syncReport clears the cached sync marker on a single platform report and
// triggers a report sync for its platform so updated timeline events and
// replies appear immediately.
func (s *server) syncReport(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	rep, err := s.Store.MyReportByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	reportPath := "/reports/" + strconv.FormatInt(id, 10)
	if rep.Source != store.ReportFromPlatform || s.SyncPlatformReports == nil {
		http.Redirect(w, r, reportPath+"?err=report-sync-unavailable", http.StatusSeeOther)
		return
	}
	if err := s.Store.ClearReportMarker(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Redirect(w, r, reportPath+"?err=report-sync-unavailable", http.StatusSeeOther)
			return
		}
		s.serverError(w, r, err)
		return
	}
	if err := s.SyncPlatformReports(r.Context(), rep.Platform); err != nil {
		s.Log.Warn("sync report failed", "platform", rep.Platform, "report_id", id, "err", err)
		http.Redirect(w, r, reportPath+"?err=report-sync-failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, reportPath+"?msg=report-synced", http.StatusSeeOther)
}
