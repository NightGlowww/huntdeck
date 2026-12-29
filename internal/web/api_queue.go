package web

import (
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

// apiQueue exposes relative target priorities and their evidence, rebuilt every half hour.
func (s *server) apiQueue(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clampInt(q.Get("limit"), 20, 1, 100)
	// The page's chips are filters here too: an endpoint that silently ignored
	// them answered a different question than the one asked.
	filter, err := queueFilterFromQuery(q)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	offset := clampInt(q.Get("offset"), 0, 0, 1000000)
	view, err := s.Store.HuntQueueSnapshot(r.Context(), filter, limit, offset, 20)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	rows, computed, total := view.Rows, view.ComputedAt, view.Facets.Total
	explain := q.Get("explain") == "1"
	evidence, evidenceErr := s.rankingEvidence(r.Context(), s.now(r.Context()))
	out := apiQueueJSON{ComputedAt: computed.UTC().Format("2006-01-02T15:04:05Z"), Rows: make([]apiQueueRow, 0, len(rows)),
		Total: total, Limit: limit, Offset: offset, HasMore: offset+len(rows) < total, Evaluation: rankingEvidenceJSON(evidence, evidenceErr)}
	if view.CoverageError == nil && view.Coverage.Known {
		out.Coverage, out.CoverageAvailable = &view.Coverage, true
	}
	for _, row := range rows {
		item := apiQueueRow{
			Platform: row.Platform, Handle: row.Handle, Name: row.Name, Kind: row.Kind, Value: row.Value,
			Apex: row.Apex, Score: row.Score, Ready: row.Ready, MetadataReady: row.Ready, ArtexReady: row.ArtexReady, Reasons: huntqueue.English(row.Reasons),
		}
		if explain {
			for _, f := range row.Factors {
				item.Factors = append(item.Factors, apiQueueFactor{Name: f.Name, Value: f.Value, Weight: f.Weight, Effect: f.Effect, Known: f.Known, Samples: f.Samples})
			}
		}
		out.Rows = append(out.Rows, item)
	}
	if view.GatedError != nil {
		s.Log.WarnContext(r.Context(), "api: cannot read the gated queue rows", "error", view.GatedError)
	} else {
		out.GatedAvailable, out.GatedTotal = true, &view.Facets.GatedTotal
		for _, row := range view.Gated {
			out.Gated = append(out.Gated, apiQueueRow{
				Platform: row.Platform, Handle: row.Handle, Name: row.Name, Kind: row.Kind, Value: row.Value,
				Apex: row.Apex, Score: row.Score, Ready: row.Ready, MetadataReady: row.Ready, ArtexReady: row.ArtexReady, Reasons: huntqueue.English(row.Reasons), Gate: row.Gate,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// truthy reads a boolean query parameter the ways people write them: the page's
// chips send 1, a script may send true or yes, and anything else is off.
func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
