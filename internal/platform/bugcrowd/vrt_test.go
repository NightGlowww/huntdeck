package bugcrowd

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestVRTPriority(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "vrt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vrt vrtTaxonomy
	if err := json.Unmarshal(b, &vrt); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		lineage string
		want    int // 0: not known
	}{
		{"Broken Authentication and Session Management > Weak Login Function > Over HTTP", 3},
		{"  broken authentication and session management >  Weak Login Function > over http ", 3},
		{"Broken Authentication and Session Management > Authentication Bypass", 1},
		{"Broken Authentication and Session Management > Weak Login Function > Other", 0}, // varies
		{"Broken Authentication and Session Management > Weak Login Function", 0},         // no priority of its own
		{"Broken Authentication and Session Management", 0},
		{"Broken Authentication and Session Management > Weak Login Function > Over HTTPS", 0},
		{"Over HTTP", 0},
		{"Other", 0},
		{"", 0},
	} {
		got, ok := vrt.priority(tt.lineage)
		if got != tt.want || ok != (tt.want != 0) {
			t.Errorf("%q: %d %v, want %d", tt.lineage, got, ok, tt.want)
		}
	}
}

// The submitted severity comes from the VRT only while the report's VRT is
// the one submitted: the whole feed read and no VRT change in it. The VRT
// is read once a run, only when a report needs it; when it can't be read,
// the reports go on without it.
func TestSubmittedFromVRT(t *testing.T) {
	t.Parallel()
	const (
		created  = `{"key": "submission.created", "created_at": "2026-03-10T10:00:00.000Z", "params": {}}`
		setP2    = `{"key": "submission.priority_set", "created_at": "2026-03-10T15:00:00.000Z", "created_by_staff": true, "params": {"priority": 2}}`
		vrtP1    = `{"key": "submission.vrt_updated", "created_at": "2026-03-10T14:00:00.000Z", "created_by_staff": true, "params": {"priority": 1}}`
		vrtNoP   = `{"key": "submission.vrt_updated", "created_at": "2026-03-10T14:00:00.000Z", "created_by_staff": true, "params": {}}`
		overHTTP = "Broken Authentication and Session Management > Weak Login Function > Over HTTP"
	)
	// The other report is a duplicate, whose original's severity needs the
	// VRT too: it's read once a run whatever this one needs.
	for _, tt := range []struct {
		name     string
		feed     []string // the activities, newest first
		lineage  string
		vrtFails bool
		want     string
		vrtReads int
		errWant  string
		revision string // the submitted entry's ID path the revisions show
		wantVRT  string // the submitted entry, when it isn't the lineage
	}{
		{"priority set, VRT as submitted", []string{setP2, created}, overHTTP, false, platform.SeverityMedium, 1, "", "", ""},
		{"VRT changed by triage", []string{setP2, vrtP1, created}, overHTTP, false, "", 1, "", "", ""},
		{"VRT changed without a priority", []string{setP2, vrtNoP, created}, overHTTP, false, "", 1, "", "", ""},
		{"feed doesn't reach the start", []string{setP2}, overHTTP, false, "", 1, "", "", ""},
		{"no lineage", []string{setP2, created}, "", false, "", 1, "", "", ""},
		{"lineage not in the VRT", []string{setP2, created}, "Something Else > Entirely", false, "", 1, "", "", ""},
		{"VRT entry whose priority varies", []string{setP2, created},
			"Broken Authentication and Session Management > Weak Login Function > Other", false, "", 1, "", "", ""},
		{"VRT changed, the revisions show the entry submitted", []string{setP2, vrtP1, created}, overHTTP, false, platform.SeverityCritical, 1, "",
			"broken_authentication_and_session_management.authentication_bypass", "Broken Authentication and Session Management > Authentication Bypass"},
		{"VRT changed, the entry submitted since gone", []string{setP2, vrtP1, created}, overHTTP, false, "", 1, "",
			"broken_authentication_and_session_management.gone_now", "broken_authentication_and_session_management.gone_now"},
		{"VRT unreadable", []string{setP2, created}, overHTTP, true, "", 2, "read the VRT", "", ""}, // once, retried once by the client
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.extra = func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/acme/submissions/r3/activities":
					_, _ = w.Write([]byte(`{"activities": [` + strings.Join(tt.feed, ",") + `]}`))
				case "/submissions/aaaaaaaa-0000-4000-8000-000000000003":
					b, _ := json.Marshal(map[string]any{"submissionHeader": map[string]any{}, "submissionData": map[string]any{
						"activityFeedUrl": "/acme/submissions/r3/activities", "submissionDetailProps": map[string]any{
							"submission": map[string]any{"vrt_lineage": tt.lineage, "priority": 2,
								"revision_url": "/submissions/rev3/submission_revisions"}}}})
					_, _ = w.Write(b)
				case "/submissions/rev3/submission_revisions":
					diff := `<div class="diff"><ul><li class="diff-comment"><span>--- a</span></li>` +
						`<li class="del"><del>` + strings.Replace(tt.revision, "_", "_<strong>", 1) + `</strong></del></li></ul></div>`
					b, _ := json.Marshal(map[string]any{"revisions": map[string]any{"VRT": map[string]any{"original": diff, "current": "<ins>x</ins>"}}})
					_, _ = w.Write(b)
				case vrtPath:
					if !tt.vrtFails {
						return false
					}
					w.WriteHeader(http.StatusInternalServerError)
				default:
					return false
				}
				return true
			}
			got, complete, err := fetchReports(t, f.client(t, Options{Session: goodSession}), nil, 10)
			if !complete || len(got) != 3 {
				t.Fatalf("complete=%v reports=%d err=%v", complete, len(got), err)
			}
			r, dup := got[0], got[1]
			if !r.Detailed || !r.SeverityChanged || r.SubmittedSeverity != tt.want {
				t.Errorf("detailed %v changed %v submitted %q, want %q", r.Detailed, r.SeverityChanged, r.SubmittedSeverity, tt.want)
			}
			moved := strings.Contains(strings.Join(tt.feed, ""), "vrt_updated")
			wantVRT := tt.wantVRT
			if !moved && slices.Contains(tt.feed, created) {
				wantVRT = tt.lineage // never changed: the one submitted
			}
			if tt.lineage != "" && (r.VRT == nil || r.VRT.Submitted != wantVRT || r.VRT.SubmittedSeverity != tt.want ||
				r.VRT.Now != tt.lineage || r.VRT.NowSeverity != platform.SeverityHigh) {
				t.Errorf("VRT %+v, want submitted %q (%q), now %q P2", r.VRT, wantVRT, tt.want, tt.lineage)
			}
			if wantHits := map[bool]int{true: 1}[moved]; f.hit("/submissions/rev3/submission_revisions") != wantHits {
				t.Errorf("revisions read %d times, want %d", f.hit("/submissions/rev3/submission_revisions"), wantHits)
			}
			if !dup.Detailed || dup.SubmittedSeverity != platform.SeverityLow {
				t.Errorf("the other report: detailed %v submitted %q", dup.Detailed, dup.SubmittedSeverity)
			}
			if f.hit(vrtPath) != tt.vrtReads {
				t.Errorf("VRT read %d times, want %d", f.hit(vrtPath), tt.vrtReads)
			}
			if tt.errWant != "" && (err == nil || !strings.Contains(err.Error(), tt.errWant)) {
				t.Errorf("err %v, want %q", err, tt.errWant)
			}
		})
	}
}

// A duplicate's activity names its original's VRT entry by its last part
// (or ID): its default priority, unless the name is missing, ambiguous or
// has none.
func TestVRTEntryPriority(t *testing.T) {
	t.Parallel()
	tax := readFixtureVRT(t)
	for _, tc := range []struct {
		name string
		want int
		ok   bool
	}{
		{"Over HTTP", 3, true},
		{"  over   http ", 3, true},
		{"authentication_bypass", 1, true},
		{"Other", 0, false},               // two entries, neither with a priority
		{"Weak Login Function", 0, false}, // a category: no priority of its own
		{"Not in the taxonomy", 0, false},
		{"", 0, false},
	} {
		if got, ok := tax.entryPriority(tc.name); got != tc.want || ok != tc.ok {
			t.Errorf("entryPriority(%q) = %d, %v; want %d, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func readFixtureVRT(t *testing.T) vrtTaxonomy {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "vrt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vrt vrtTaxonomy
	if err := json.Unmarshal(b, &vrt); err != nil {
		t.Fatal(err)
	}
	return vrt
}

// A duplicate's original's severity is its VRT entry's default priority;
// where that entry has none (its priority varies, or the name is
// ambiguous), the priority triage set on the duplicate as it marked it.
func TestBCOriginalPriority(t *testing.T) {
	t.Parallel()
	tax := readFixtureVRT(t)
	dupAt := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	near := []bcPrioritySet{{dupAt.Add(-time.Hour), 4}, {dupAt.Add(time.Second), 2}}
	far := []bcPrioritySet{{dupAt.Add(-time.Hour), 4}, {dupAt.Add(10 * time.Minute), 2}}
	for _, tc := range []struct {
		name     string
		vrtID    string
		set      []bcPrioritySet
		want     string
		wantFrom string
	}{
		{"entry with a default", "Over HTTP", near, platform.SeverityMedium, platform.OriginalFromBugType},
		{"entry whose priority varies", "Other", near, platform.SeverityHigh, platform.OriginalFromTriage},
		{"entry not in the VRT", "Something Gone", near, platform.SeverityHigh, platform.OriginalFromTriage},
		{"no priority set with the mark", "Other", far, "", ""},
		{"none set at all", "Other", nil, "", ""},
	} {
		r := &platform.Report{}
		vrt := &vrtReader{read: func(context.Context) (vrtTaxonomy, error) { return tax, nil }}
		addBCOriginal(context.Background(), r, bcOriginalJSON{VRTID: tc.vrtID}, dupPriority(&dupAt, tc.set), vrt)
		if o := r.Original; o == nil || o.Severity != tc.want || o.SeverityFrom != tc.wantFrom {
			t.Errorf("%s: %+v, want %q from %q", tc.name, r.Original, tc.want, tc.wantFrom)
		}
	}
	if p := dupPriority(nil, near); p != 0 {
		t.Errorf("never marked: %d", p)
	}
}
