package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/jev"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The handoff: targets HuntDeck finds, scanned by a ScopeSentry instance over
// its MCP endpoint. Off unless the operator turns it on and picks a template
// and a node — a scanner that starts scanning by itself is not a default.
const scanTaskTimeout = 30 * time.Second

func (s *server) scanClient() *scopesentry.Client {
	return &scopesentry.Client{BaseURL: s.ScanURL, Key: s.ScanKey.Reveal()}
}

// scanPage shows the handoff: whether the scanner answers, what it offers, and
// how many targets are waiting.
func (s *server) scanPage(w http.ResponseWriter, r *http.Request) {
	selection, err := readScanPageContext(r.URL.Query())
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	d := scanPageData{Selection: selection.Selection, SelectionActive: selection.Selection.Active(), BackURL: selection.BackURL, ConnectionSettingsURL: accountsURLWithReturn("scan", "", r.URL.RequestURI())}
	cfg, err := s.Store.ScanConfigRow(r.Context())
	if err == nil {
		d.Config = cfg
	}
	if s.ScanKey.Reveal() == "" {
		d.Off = true
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		client := s.scanClient()
		now := s.now(r.Context())
		if tpl, err := s.scanCache.Templates(ctx, client, now); err != nil {
			d.Error = err.Error()
			d.Templates = tpl
		} else {
			d.Templates = tpl
		}
		if nodes, err := s.scanCache.Nodes(ctx, client, now); err != nil {
			if d.Error == "" {
				d.Error = err.Error()
			}
			d.Nodes = nodes
		} else {
			d.Nodes = nodes
		}
		if projs, err := s.scanCache.Projects(ctx, client, now); err != nil {
			if scopesentry.IsPermissionError(err) {
				d.ProjectScopeMissing = true
			} else if d.Error == "" {
				d.Error = err.Error()
			}
			d.Projects = projs
		} else {
			d.Projects = projs
		}
		// The same number the handoff checks before creating anything: shown
		// so a refusal is expected rather than a surprise.
		if pct, ok, err := s.scanCache.MemAvailablePercent(ctx, client, now); err == nil && ok {
			d.ScannerFree = pct
			d.ScannerFreeKnown = true
			d.BelowFloor = pct < scanhandoff.MinFreePercent
		}
	}
	// The POSTs redirect back here with what happened; without reading
	// their query a failed action looked like a page that did nothing at all.
	q := r.URL.Query()
	d.StateFilter = normalizeScanStateFilter(q.Get("state"))
	d.EffectiveMaxQueue = scanhandoff.EffectiveMaxQueue(d.Config.MaxQueue)
	d.Saved = q.Get("saved") != ""
	d.Created = q.Get("created")
	d.Failure = q.Get("error")
	if busy := q.Get("busy"); busy != "" {
		d.BusyKey, d.Busy = decodeScanBusy(busy)
	}
	d.Retried, _ = strconv.Atoi(q.Get("retried"))
	d.Stopped, _ = strconv.Atoi(q.Get("stopped"))
	d.StopFailed, _ = strconv.Atoi(q.Get("stop_failed"))
	d.Started, _ = strconv.Atoi(q.Get("started"))
	d.StartFailed, _ = strconv.Atoi(q.Get("start_failed"))
	d.Dismissed, _ = strconv.Atoi(q.Get("dismissed"))
	d.Cleared, _ = strconv.Atoi(q.Get("cleared"))
	d.Restored, _ = strconv.Atoi(q.Get("restored"))
	if q.Get("read") != "" {
		d.Read, _ = strconv.Atoi(q.Get("read"))
		d.ReadDone, _ = strconv.Atoi(q.Get("done"))
		d.ReadFailed, _ = strconv.Atoi(q.Get("failed"))
		d.ReadLimited = q.Get("limited") == "1"
		d.ReadTried = true
	} else if q.Get("limited") == "1" {
		d.ReadLimited = true
	}
	// A failed read is not an empty queue: the page used to show "nothing
	// waiting" over a database error, which reads as a quiet day.
	if d.Waiting, err = s.Store.ScanSelectedCandidates(r.Context(), d.Config.Kinds, scanhandoff.CandidateLimit(d.Config, d.Selection), d.Selection); err != nil {
		d.WaitingErrorKey = "could not read the candidates"
		d.WaitingError = err.Error()
	} else {
		// A host in two programs is one row to a reader, as it is one task to the
		// handoff: the same name twice reads as a bug in the list.
		d.Waiting = firstPerTarget(d.Waiting)
	}
	d.WaitingProjects = map[string]scopesentry.Project{}
	if len(d.Projects) > 0 {
		for _, c := range d.Waiting {
			key := c.Platform + "/" + c.Handle
			if _, seen := d.WaitingProjects[key]; seen {
				continue
			}
			if p, ok := scanhandoff.MatchProject(d.Projects, c.Platform, c.Handle, c.Name); ok {
				d.WaitingProjects[key] = p
			}
		}
	}
	if d.Config.TemplateID != "" {
		found := false
		for _, tpl := range d.Templates {
			if tpl.ID == d.Config.TemplateID {
				found = true
				break
			}
		}
		d.TemplateMissing = !found
	}
	if d.Config.NodeName != "" {
		found := false
		for _, n := range d.Nodes {
			if n.Name == d.Config.NodeName {
				found = true
				break
			}
		}
		d.NodeMissing = !found
	}
	if skipped, serr := s.Store.SkippedHandoffCount(r.Context()); serr == nil {
		d.SkippedCount = skipped
	}
	if d.HandedOff, d.LastHandoff, err = s.Store.ScanHandoffCount(r.Context()); err != nil && d.WaitingError == "" {
		d.WaitingErrorKey = "could not read the handoff count"
		d.WaitingError = err.Error()
	}
	// A backlog that has not moved for hours is the state that took an evening to
	// notice by hand: say it on the page, with the scanner's own reason if the
	// last attempt gave one.
	if stalled := scanhandoff.StalledFor(d.LastHandoff, s.now(r.Context()), len(d.Waiting)); stalled > 0 {
		d.WaitingSince = humanize.Duration(stalled)
	}
	// What went out, and under which task id: the scanner names a task however it
	// likes, so this is how a task in its list is traced back to a program.
	d.ReadBatch = s.ScanReadBatch
	if counts, cerr := s.Store.HandoffStates(r.Context()); cerr == nil {
		d.ScanCounts = counts
		for _, n := range counts {
			d.TotalCount += n
		}
	}
	if at, ok, cerr := s.Store.LastHandoffRead(r.Context()); cerr == nil {
		d.LastRead, d.ReadKnown = at, ok
	}
	if d.Recent, d.RecentOrder, err = s.Store.RecentHandoffsFiltered(r.Context(), d.StateFilter, 30); err != nil && d.WaitingError == "" {
		d.WaitingErrorKey = "could not read the recent handoffs"
		d.WaitingError = err.Error()
	}
	if len(d.RecentOrder) > 0 {
		if tasks, terr := s.Store.HandoffTasksByID(r.Context(), d.RecentOrder); terr == nil {
			d.RecentState = tasks
		}
	}
	if !d.Off {
		d.SettingsReturnContext, err = s.scanReturnToken(selection, selection, "settings")
		if err == nil && len(d.Waiting) > 0 {
			reviewed := scanContext{BackURL: selection.BackURL, Selection: store.ScanSelection{
				Program: selection.Selection.Program, ExactTargets: true,
			}}
			for _, candidate := range d.Waiting {
				reviewed.Selection.Targets = append(reviewed.Selection.Targets, candidate.Target)
			}
			d.HandoffReturnContext, err = s.scanReturnToken(selection, reviewed, "handoff")
		}
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
			return
		}
	}
	s.render(w, r, http.StatusOK, "scan", pageData{Title: "Scan handoff", Nav: "scan", Data: d})
}

// scanSave stores the choices (and mints nothing): template, node, size, kinds.
func (s *server) scanSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	_, returnTo, err := s.readScanPostContext(r.PostForm, "settings")
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	perTask, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("per_task")))
	maxQueue, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_queue")))
	if maxQueue < 0 {
		maxQueue = 0
	} else if maxQueue > 500 {
		maxQueue = 500
	}
	scanProfile := strings.TrimSpace(r.PostFormValue("scan_profile"))
	if scanProfile != "" && scanProfile != "recon" {
		scanProfile = ""
	}
	var kinds []string
	for _, k := range strings.Split(r.PostFormValue("kinds"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			kinds = append(kinds, k)
		}
	}
	cfg := store.ScanConfig{
		Enabled:     r.PostFormValue("enabled") != "",
		TemplateID:  strings.TrimSpace(r.PostFormValue("template_id")),
		NodeName:    strings.TrimSpace(r.PostFormValue("node_name")),
		PerTask:     perTask,
		MaxQueue:    maxQueue,
		ScanProfile: scanProfile,
		Kinds:       kinds,
	}
	if err := s.Store.SaveScanConfig(r.Context(), cfg); err != nil {
		s.serverError(w, r, err)
		return
	}
	returnTo.redirect(w, r, "saved", "1")
}

// scanNow hands the waiting targets over, once, on demand.
func (s *server) scanNow(w http.ResponseWriter, r *http.Request) {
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
	sum, err := s.handOffSelection(r.Context(), true, selection.Selection, r.PostFormValue("project_id"))
	s.scanCache.InvalidateRuntime(s.scanClient())
	notify.ReportHandoff(r.Context(), s.Store, s.Log, sum, err)
	if err != nil {
		// A queued scanner is capacity, not a fault: the page says "wait",
		// in the warning colour, and does not call it a failure.
		if errors.Is(err, scanhandoff.ErrBusy) {
			s.Log.InfoContext(r.Context(), "scan: scanner busy", "error", err)
			returnTo.redirect(w, r, "busy", scanBusyReason(err))
			return
		}
		s.Log.WarnContext(r.Context(), "scan: handoff failed", "error", err)
		returnTo.redirect(w, r, "error", err.Error())
		return
	}
	returnTo.redirect(w, r, "created", strconv.Itoa(sum.Tasks))
}

// scanReadNow reads the scanner's answer right now, instead of waiting for the
// minute tick: a reader who just started a task wants to see it running, and the
// pass is the same one serve runs.
func (s *server) scanReadNow(w http.ResponseWriter, r *http.Request) {
	if s.ScanKey.Reveal() == "" {
		http.Redirect(w, r, "/scan?error="+urlQuery("no scanner is configured"), http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	client := s.scanClient()
	sum, err := scanhandoff.Reconcile(ctx, s.Store, client, s.ScanReadBatch, s.Store.Now())
	s.scanCache.InvalidateRuntime(client)
	if err != nil {
		s.Log.WarnContext(ctx, "scan: read back failed", "error", err)
		http.Redirect(w, r, "/scan?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	q := url.Values{}
	q.Set("read", strconv.Itoa(sum.Read))
	q.Set("done", strconv.Itoa(sum.Done))
	q.Set("failed", strconv.Itoa(sum.Failed))
	if sum.RateLimited {
		q.Set("limited", "1")
	}
	http.Redirect(w, r, "/scan?"+q.Encode(), http.StatusSeeOther)
}

// scanRetry puts targets back in the queue: a task that failed, paused, or that
// the scanner no longer has is cleared from the handoffs so the next run picks
// its targets up again.
//
// Only tasks whose last read says failed, paused, or gone are accepted: clearing
// a queued, running, or finished task would hand the same targets out twice.
func (s *server) scanRetry(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/scan?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	backState := normalizeScanStateFilter(r.PostFormValue("state"))
	ids := r.PostForm["task"]
	if len(ids) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no task was chosen"}), http.StatusSeeOther)
		return
	}
	states, err := s.Store.HandoffTasksByID(r.Context(), ids)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: cannot read the tasks", "error", err)
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": err.Error()}), http.StatusSeeOther)
		return
	}
	var clear []string
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		t, ok := states[id]
		if !ok {
			continue
		}
		if t.State == "failed" || t.State == "gone" || t.State == "paused" {
			clear = append(clear, id)
		}
	}
	if len(clear) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "only a failed, paused, or missing task can be handed over again"}), http.StatusSeeOther)
		return
	}
	n, err := s.Store.ClearHandoffs(r.Context(), clear)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: cannot clear the handoffs", "error", err)
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": err.Error()}), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"retried": strconv.Itoa(n)}), http.StatusSeeOther)
}

// scanStop asks ScopeSentry to stop queued, running, or unread tasks and records
// stopped tasks as paused locally so they can be retried or cleaned up cleanly.
func (s *server) scanStop(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/scan?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	backState := normalizeScanStateFilter(r.PostFormValue("state"))
	if s.ScanKey.Reveal() == "" {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no scanner is configured"}), http.StatusSeeOther)
		return
	}
	ids := r.PostForm["task"]
	if len(ids) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no task was chosen"}), http.StatusSeeOther)
		return
	}
	states, err := s.Store.HandoffTasksByID(r.Context(), ids)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: cannot read the tasks", "error", err)
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": err.Error()}), http.StatusSeeOther)
		return
	}
	var stoppable []string
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		t, ok := states[id]
		if !ok {
			continue
		}
		if t.State == "queued" || t.State == "running" || t.State == "" {
			stoppable = append(stoppable, id)
		}
	}
	if len(stoppable) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "only a queued, running, or unread task can be stopped"}), http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	client := s.scanClient()
	now := s.Store.Now()
	stopped, failed := 0, 0
	for _, id := range stoppable {
		err := client.StopTask(ctx, id)
		if errors.Is(err, scopesentry.ErrUnknownTask) {
			if serr := s.Store.SetHandoffState(ctx, id, "gone", -1, now); serr != nil {
				s.Log.WarnContext(ctx, "scan: mark unknown stopped task gone failed", "task", id, "error", serr)
				failed++
			}
			continue
		}
		if err != nil {
			s.Log.WarnContext(ctx, "scan: stop task failed", "task", id, "error", err)
			failed++
			continue
		}
		if serr := s.Store.SetHandoffState(ctx, id, "paused", 2, now); serr != nil {
			s.Log.WarnContext(ctx, "scan: record paused state failed", "task", id, "error", serr)
			failed++
			continue
		}
		stopped++
	}
	s.scanCache.InvalidateRuntime(client)
	params := map[string]string{}
	if stopped > 0 {
		params["stopped"] = strconv.Itoa(stopped)
	}
	if failed > 0 {
		params["stop_failed"] = strconv.Itoa(failed)
	}
	http.Redirect(w, r, scanRedirectURL(backState, params), http.StatusSeeOther)
}

// scanStart resumes selected paused tasks on ScopeSentry.
func (s *server) scanStart(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/scan?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	backState := normalizeScanStateFilter(r.PostFormValue("state"))
	if s.ScanKey.Reveal() == "" {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no scanner is configured"}), http.StatusSeeOther)
		return
	}
	ids := r.PostForm["task"]
	if len(ids) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no task was chosen"}), http.StatusSeeOther)
		return
	}
	states, err := s.Store.HandoffTasksByID(r.Context(), ids)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: cannot read the tasks", "error", err)
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": err.Error()}), http.StatusSeeOther)
		return
	}
	var startable []string
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if t, ok := states[id]; ok && t.State == "paused" {
			startable = append(startable, id)
		}
	}
	if len(startable) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "only a paused task can be started"}), http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	client := s.scanClient()
	now := s.Store.Now()
	started, failed := 0, 0
	for _, id := range startable {
		err := client.StartTask(ctx, id)
		if errors.Is(err, scopesentry.ErrUnknownTask) {
			_ = s.Store.SetHandoffState(ctx, id, "gone", -1, now)
			failed++
			continue
		}
		if err != nil {
			s.Log.WarnContext(ctx, "scan: start task failed", "task", id, "error", err)
			failed++
			continue
		}
		if serr := s.Store.SetHandoffState(ctx, id, "queued", 0, now); serr != nil {
			s.Log.WarnContext(ctx, "scan: record queued state failed", "task", id, "error", serr)
			failed++
			continue
		}
		started++
	}
	s.scanCache.InvalidateRuntime(client)
	params := map[string]string{}
	if started > 0 {
		params["started"] = strconv.Itoa(started)
	}
	if failed > 0 {
		params["start_failed"] = strconv.Itoa(failed)
	}
	http.Redirect(w, r, scanRedirectURL(backState, params), http.StatusSeeOther)
}

// scanClearQueued stops locally tracked queued tasks on ScopeSentry so a backed-up
// queue can be drained cleanly without deleting completed task history.
func (s *server) scanClearQueued(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/scan?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	backState := normalizeScanStateFilter(r.PostFormValue("state"))
	if s.ScanKey.Reveal() == "" {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no scanner is configured"}), http.StatusSeeOther)
		return
	}
	ids, err := s.Store.QueuedTaskIDs(r.Context(), 20)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: cannot list queued tasks", "error", err)
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": err.Error()}), http.StatusSeeOther)
		return
	}
	if len(ids) == 0 {
		http.Redirect(w, r, scanRedirectURL(backState, map[string]string{"error": "no queued tasks to clear"}), http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	client := s.scanClient()
	now := s.Store.Now()
	stopped, failed := 0, 0
	limited := false
	for _, id := range ids {
		err := client.StopTask(ctx, id)
		if errors.Is(err, scopesentry.ErrRateLimited) {
			limited = true
			break
		}
		if errors.Is(err, scopesentry.ErrUnknownTask) {
			_ = s.Store.SetHandoffState(ctx, id, "gone", -1, now)
			continue
		}
		if err != nil {
			s.Log.WarnContext(ctx, "scan: stop queued task failed", "task", id, "error", err)
			failed++
			continue
		}
		if serr := s.Store.SetHandoffState(ctx, id, "paused", 2, now); serr != nil {
			s.Log.WarnContext(ctx, "scan: record paused state failed", "task", id, "error", serr)
			failed++
			continue
		}
		stopped++
	}
	s.scanCache.InvalidateRuntime(client)
	params := map[string]string{}
	if stopped > 0 {
		params["stopped"] = strconv.Itoa(stopped)
	}
	if failed > 0 {
		params["stop_failed"] = strconv.Itoa(failed)
	}
	if limited {
		params["limited"] = "1"
	}
	http.Redirect(w, r, scanRedirectURL(backState, params), http.StatusSeeOther)
}

func scanNavContext(values url.Values) scanContext {
	q := url.Values{}
	if p := values.Get("program"); p != "" {
		q.Set("program", p)
	}
	if from := values.Get("from"); from != "" {
		q.Set("from", from)
	}
	nav, err := readScanContext(q)
	if err != nil {
		return scanContext{BackURL: "/queue"}
	}
	return nav
}

// scanDismiss marks chosen waiting targets as skipped so they leave the backlog.
func (s *server) scanDismiss(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	nav := scanNavContext(r.PostForm)
	targets := r.PostForm["target"]
	if len(targets) == 0 {
		nav.redirect(w, r, "error", "no target was chosen")
		return
	}
	cfg, err := s.Store.ScanConfigRow(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cands, err := s.Store.ScanSelectedCandidates(r.Context(), cfg.Kinds, len(targets)+10, store.ScanSelection{
		Program:      nav.Selection.Program,
		Targets:      targets,
		ExactTargets: true,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cands = firstPerTarget(cands)
	if len(cands) == 0 {
		nav.redirect(w, r, "error", "no waiting targets to dismiss")
		return
	}
	n, err := s.Store.DismissHandoffs(r.Context(), cands)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: dismiss targets failed", "error", err)
		nav.redirect(w, r, "error", err.Error())
		return
	}
	nav.redirect(w, r, "dismissed", strconv.Itoa(n))
}

// scanClearQueue marks waiting backlog targets (within the active selection if
// any, otherwise globally) as skipped so the operator can clear the waiting queue.
func (s *server) scanClearQueue(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	nav := scanNavContext(r.PostForm)
	cfg, err := s.Store.ScanConfigRow(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sel := store.ScanSelection{Program: nav.Selection.Program}
	if len(r.PostForm["target"]) > 0 && r.PostFormValue("selected") == "1" {
		sel.Targets = r.PostForm["target"]
		sel.ExactTargets = true
	}
	cands, err := s.Store.ScanSelectedCandidates(r.Context(), cfg.Kinds, 5000, sel)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cands = firstPerTarget(cands)
	if len(cands) == 0 {
		nav.redirect(w, r, "error", "no waiting targets to dismiss")
		return
	}
	n, err := s.Store.DismissHandoffs(r.Context(), cands)
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: clear waiting queue failed", "error", err)
		nav.redirect(w, r, "error", err.Error())
		return
	}
	nav.redirect(w, r, "cleared", strconv.Itoa(n))
}

// scanRestoreSkipped deletes local skipped markers so dismissed targets return
// to the waiting queue.
func (s *server) scanRestoreSkipped(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid scan selection.")
		return
	}
	nav := scanNavContext(r.PostForm)
	n, err := s.Store.ClearSkippedHandoffs(r.Context())
	if err != nil {
		s.Log.WarnContext(r.Context(), "scan: restore skipped failed", "error", err)
		nav.redirect(w, r, "error", err.Error())
		return
	}
	nav.redirect(w, r, "restored", strconv.Itoa(n))
}

func scanRedirectURL(state string, extra map[string]string) string {
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	for k, v := range extra {
		if v != "" {
			q.Set(k, v)
		}
	}
	if len(q) == 0 {
		return "/scan"
	}
	return "/scan?" + q.Encode()
}

func normalizeScanStateFilter(raw string) string {
	switch strings.TrimSpace(raw) {
	case "queued", "running", "paused", "failed", "done", "gone", "unread":
		return strings.TrimSpace(raw)
	default:
		return ""
	}
}

// handOffSelection uses the same guarded execution path as scheduled and CLI work.
func (s *server) handOffSelection(ctx context.Context, manual bool, selection store.ScanSelection, projectID string) (scanhandoff.Summary, error) {
	if s.ScanKey.Reveal() == "" {
		return scanhandoff.Summary{}, fmt.Errorf("no scanner key configured")
	}
	ctx, cancel := context.WithTimeout(ctx, scanTaskTimeout)
	defer cancel()
	opt := scanhandoff.Options{
		Program:      selection.Program,
		Targets:      selection.Targets,
		ExactTargets: selection.ExactTargets,
		ProjectID:    strings.TrimSpace(projectID),
	}
	// Keep confirm_first conservative: a selection is not a bypass of the
	// configured opinion's confirmation or block decision.
	if s.JevKey.Reveal() != "" {
		opt.Opinion = scanhandoff.NewJevOpinion(&jev.Client{BaseURL: s.JevURL, Key: s.JevKey.Reveal(), Model: s.JevModel, Proxy: s.JevProxy, Provider: s.JevProvider, AccountID: s.JevAccountID, WorkspaceID: s.JevWorkspaceID})
	}
	return scanhandoff.RunWith(ctx, s.Store, s.scanClient(), manual, opt)
}

func urlQuery(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "&", "%26"), "#", "%23")
	return strings.ReplaceAll(s, " ", "%20")
}

type scanPageData struct {
	ConnectionSettingsURL string
	Selection             store.ScanSelection
	SelectionActive       bool
	BackURL               string
	HandoffReturnContext  string
	SettingsReturnContext string
	Config                store.ScanConfig
	EffectiveMaxQueue     int
	Templates             []scopesentry.Template
	Nodes                 []scopesentry.Node
	Projects              []scopesentry.Project
	TemplateMissing       bool
	NodeMissing           bool
	ProjectScopeMissing   bool
	Waiting               []store.ScanCandidate
	WaitingProjects       map[string]scopesentry.Project
	SkippedCount          int
	HandedOff             int
	LastHandoff           time.Time
	Off                   bool
	// ScannerFree is the scanner host's free memory, and BelowFloor
	// says the handoff would be refused right now.
	ScannerFree      float64
	ScannerFreeKnown bool
	BelowFloor       bool
	Error            string
	// Saved, Created and Failure are what the POSTs report when they come back.
	Saved   bool
	Created string
	Failure string
	// WaitingSince is how long the oldest candidate has been waiting, and why
	// nothing moved: a backlog with no handoff for hours is the state that took
	// an evening to notice by hand.
	WaitingSince string
	// Recent are the tasks handed over lately, by the id the scanner gave back.
	StateFilter string
	TotalCount  int
	Recent      map[string]store.HandoffBatch
	RecentOrder []string
	// ScanCounts is how many targets sit in each state, and LastRead when the
	// column was last refreshed: the histogram on the page rather than in a CLI.
	// ReadBatch is how many tasks one read-back pass asks about: the button says
	// it, so a configured batch cannot leave the tooltip lying.
	ReadBatch  int
	ScanCounts map[string]int
	LastRead   time.Time
	ReadKnown  bool
	// RecentState is what the scanner said about each of them last, by task id:
	// the pipeline's last link, shown where the handoffs are.
	RecentState map[string]store.HandoffTask
	// WaitingError is this side failing to read its own tables: shown whether or
	// not a scanner is configured, because it says nothing about the scanner.
	WaitingErrorKey string
	WaitingError    string
	// Read is what a "read now" pass did: how many tasks it asked about, what came
	// back finished or failed, and whether the scanner asked it to slow down.
	Read        int
	ReadDone    int
	ReadFailed  int
	ReadLimited bool
	ReadTried   bool
	// Retried is how many handoff rows a retry cleared: those targets are back in
	// the queue for the next run. Stopped/StopFailed/Started/StartFailed report
	// scanner task actions; Dismissed/Cleared/Restored report waiting-queue actions.
	Retried     int
	Stopped     int
	StopFailed  int
	Started     int
	StartFailed int
	Dismissed   int
	Cleared     int
	Restored    int
	// Busy / BusyKey is the scanner refusing for capacity: nothing failed, it is full.
	BusyKey string
	Busy    string
}

func scanBusyReason(err error) string {
	msg := stripBusyPrefixes(err.Error())
	if msg == "every online node is at its queue limit" {
		return "queue-limit"
	}
	if msg == "" {
		return "busy"
	}
	return msg
}

func decodeScanBusy(raw string) (key, detail string) {
	reason := stripBusyPrefixes(raw)
	switch reason {
	case "queue-limit", "every online node is at its queue limit":
		return "Every online node is at its queue limit.", ""
	case "", "busy":
		return "Try again when it has caught up.", ""
	default:
		return "", reason
	}
}

func stripBusyPrefixes(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{scanhandoff.ErrBusy.Error(), scopesentry.ErrBusy.Error()} {
		s = strings.TrimPrefix(s, p)
		s = strings.TrimPrefix(s, ": ")
		s = strings.TrimSpace(s)
	}
	return s
}

// firstPerTarget keeps one candidate per target, first appearance first: the
// handoff does the same, and the list should not disagree with it.
func firstPerTarget(cands []store.ScanCandidate) []store.ScanCandidate {
	seen := make(map[string]bool, len(cands))
	out := cands[:0]
	for _, c := range cands {
		if seen[c.Target] {
			continue
		}
		seen[c.Target] = true
		out = append(out, c)
	}
	return out
}
