package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The program page's own entry to the handoff: scan this program's waiting
// targets in ScopeSentry without leaving the page. It is the same guarded
// path as /scan/now (handOffSelection → scanhandoff.RunWith), narrowed to one
// program's exact, reviewed targets. docs/pipeline.md lists its guards.

// programScanFlashKeys are the query parameters a scan POST sends back to the
// program page. They are outcome messages, never part of a link or a form.
var programScanFlashKeys = []string{"scan_created", "scan_targets", "scan_busy", "scan_error"}

// programScanView is what the program head shows about scanning. Building it
// reads only HuntDeck's own database: the page makes no call to the scanner,
// so opening a program never waits on (or wakes) ScopeSentry.
type programScanView struct {
	// Show says the program can be handed to a scanner at all: open, listed,
	// not ignored, no pending invite, scope visible and at least one in-scope entry.
	Show bool
	// ManualOnly: the program's rules forbid automated testing. The button is
	// disabled and the handoff refuses it too.
	ManualOnly bool
	// ConfigReady: a scanner key, a template and a node are configured.
	ConfigReady bool
	// Ready: there are waiting targets and a return token, so the form can post.
	Ready bool
	// Program is platform/handle; PreviewURL the /scan page narrowed to it.
	Program    string
	PreviewURL string
	// BackURL is where the handoff comes back to; ReturnContext binds the
	// form's reviewed targets to it.
	BackURL       string
	ReturnContext string
	Targets       []string
	Waiting       int
	// HandedOff is how many of the program's current in-scope targets already
	// went to a scanner.
	HandedOff int
}

// programScanFlash is the outcome a scan POST carried back in the query.
type programScanFlash struct {
	Created, Targets int
	// Zero: the handoff came back saying it created nothing.
	Zero bool
	// BusyKey is a fixed phrase to translate, Busy a scanner's own words.
	BusyKey, Busy string
	Error         string
}

// dropScanFlash removes the outcome parameters from the request's own URL.
func dropScanFlash(r *http.Request) {
	q := r.URL.Query()
	had := false
	for _, k := range programScanFlashKeys {
		had = had || q.Has(k)
		q.Del(k)
	}
	if had {
		r.URL.RawQuery = q.Encode()
	}
}

func parseScanFlash(q url.Values) programScanFlash {
	var f programScanFlash
	if q.Has("scan_created") {
		f.Created, _ = strconv.Atoi(q.Get("scan_created"))
		if f.Created < 0 {
			f.Created = 0
		}
		f.Targets, _ = strconv.Atoi(q.Get("scan_targets"))
		if f.Targets < 0 {
			f.Targets = 0
		}
		f.Zero = f.Created == 0
	}
	if busy := q.Get("scan_busy"); busy != "" {
		f.BusyKey, f.Busy = decodeScanBusy(clipScanText(busy))
	}
	f.Error = clipScanText(q.Get("scan_error"))
	return f
}

// clipScanText keeps a message to maxScanResultText bytes of valid UTF-8.
func clipScanText(s string) string {
	if len(s) <= maxScanResultText {
		return s
	}
	return strings.ToValidUTF8(s[:maxScanResultText-3], "") + "..."
}

// programScanBackURL is the program page as the scan comes back to it: the
// current filters, no outcome messages. It must survive safeDecisionReturn,
// because the same string travels in the form as `from`.
func programScanBackURL(r *http.Request, p *store.ProgramDetail) string {
	back := programPath(p)
	if u, err := url.Parse(cleanBackURL(r)); err == nil && u.RawQuery != "" {
		back += "?" + u.RawQuery
	}
	if len(back) > 1024 || safeDecisionReturn(back) != back {
		return programPath(p)
	}
	return back
}

func (s *server) programScanView(ctx context.Context, r *http.Request, d *programData) (*programScanView, programScanFlash) {
	if s.ReadOnly {
		return nil, programScanFlash{}
	}
	p := d.P
	flash := parseScanFlash(r.URL.Query())
	progKey := p.Platform + "/" + p.Handle
	backURL := programScanBackURL(r, p)
	preview := scanContext{Selection: store.ScanSelection{Program: progKey}, BackURL: backURL}
	previewURL := "/scan?" + preview.values().Encode()
	eligible := p.State == "open" && p.RemovedAt == nil && !p.Ignored && !p.InvitePending &&
		p.ScopeUnavailableAt == nil && len(d.InScope) > 0
	if !eligible {
		return &programScanView{Show: false}, flash
	}
	if (p.Testing != nil && p.Testing.NoAutomation) || p.Testability.AuthTestingBanned || p.Testability.AIAgentsBanned || p.Testability.PolicyNoAutomation {
		return &programScanView{Show: true, ManualOnly: true, Program: progKey, PreviewURL: previewURL}, flash
	}
	v := &programScanView{Show: true, Program: progKey, PreviewURL: previewURL, BackURL: backURL}
	cfg, err := s.Store.ScanConfigRow(ctx)
	if err != nil {
		s.Log.WarnContext(ctx, "program: cannot read the scan settings", "program", progKey, "error", err)
		return v, flash
	}
	configured := s.ScanKey.Reveal() != ""
	v.ConfigReady = configured && strings.TrimSpace(cfg.TemplateID) != "" && strings.TrimSpace(cfg.NodeName) != ""
	if n, err := s.Store.ProgramScanHandoffCount(ctx, p.ID); err == nil {
		v.HandedOff = n
	} else {
		s.Log.WarnContext(ctx, "program: cannot count the handed-off targets", "program", progKey, "error", err)
	}
	if !v.ConfigReady {
		return v, flash
	}
	sel := store.ScanSelection{Program: progKey}
	cands, err := s.Store.ScanSelectedCandidates(ctx, cfg.Kinds, scanhandoff.CandidateLimit(cfg, sel), sel)
	if err != nil {
		s.Log.WarnContext(ctx, "program: cannot read the waiting targets", "program", progKey, "error", err)
		return v, flash
	}
	var targets []string
	for _, c := range firstPerTarget(cands) {
		targets = append(targets, c.Target)
	}
	original := scanContext{Selection: sel, BackURL: backURL}
	reviewed := scanContext{Selection: store.ScanSelection{Program: progKey, ExactTargets: true, Targets: targets}, BackURL: backURL}
	tok, err := s.scanReturnToken(original, reviewed, "handoff")
	if err == nil && len(targets) > 0 {
		v.Ready, v.ReturnContext, v.Targets, v.Waiting = true, tok, targets, len(targets)
	}
	return v, flash
}

// programScanNow hands one program's reviewed targets to the scanner, once.
// Whatever the form says, nothing but that program's exact, named targets can
// go: a missing or widened selection is refused, never turned into the global
// backlog.
func (s *server) programScanNow(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "This copy of HuntDeck is read-only: nothing can be changed here.")
		return
	}
	ctx := r.Context()
	p, err := s.Store.Program(ctx, canonicalPlatform(r.PathValue("platform")), r.PathValue("handle"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such program.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	selection, returnTo, err := s.readScanPostContext(r.PostForm, "handoff")
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	progKey := p.Platform + "/" + p.Handle
	if selection.Selection.Program != progKey || !selection.Selection.ExactTargets || len(selection.Selection.Targets) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	dest := programPath(p)
	if b := returnTo.BackURL; b == dest || strings.HasPrefix(b, dest+"?") {
		dest = b
	}
	if (p.Testing != nil && p.Testing.NoAutomation) || p.Testability.AuthTestingBanned || p.Testability.AIAgentsBanned || p.Testability.PolicyNoAutomation {
		programScanRedirect(w, r, dest, "scan_error", "this program's rules forbid automated testing")
		return
	}
	sum, err := s.handOffSelection(ctx, true, selection.Selection, r.PostFormValue("project_id"))
	s.scanCache.InvalidateRuntime(s.scanClient())
	notify.ReportHandoff(ctx, s.Store, s.Log, sum, err)
	switch {
	case errors.Is(err, scanhandoff.ErrBusy):
		s.Log.InfoContext(ctx, "scan: scanner busy", "program", progKey, "error", err)
		programScanRedirect(w, r, dest, "scan_busy", scanBusyReason(err))
	case err != nil:
		s.Log.WarnContext(ctx, "scan: program handoff failed", "program", progKey, "error", err)
		programScanRedirect(w, r, dest, "scan_error", err.Error())
	default:
		programScanRedirect(w, r, dest, "scan_created", strconv.Itoa(sum.Tasks), "scan_targets", strconv.Itoa(sum.Targets))
	}
}

// programScanRedirect sends the browser back to the program page with the
// outcome; earlier outcomes are dropped so a message never stacks on another.
func programScanRedirect(w http.ResponseWriter, r *http.Request, dest string, kv ...string) {
	u, err := url.Parse(dest)
	if err != nil {
		u = &url.URL{Path: "/programs"}
	}
	q := u.Query()
	for _, k := range programScanFlashKeys {
		q.Del(k)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], clipScanText(kv[i+1]))
	}
	u.RawQuery = q.Encode()
	//nolint:gosec // dest is the program's own page, checked against its path by the caller
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
