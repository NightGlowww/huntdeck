package platform

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// Normalised report states (Report.State). Each platform maps its own onto
// these; the platform's words are kept in Report.RawState.
const (
	ReportNew           = "new"            // nobody has decided yet
	ReportTriaged       = "triaged"        // the platform's triage passed it to the program
	ReportAccepted      = "accepted"       // valid, not fixed yet
	ReportResolved      = "resolved"       // valid and fixed
	ReportAcceptedRisk  = "accepted_risk"  // valid, the program won't fix it
	ReportDuplicate     = "duplicate"      // someone reported it first
	ReportInformative   = "informative"    // true but no security impact
	ReportNotApplicable = "not_applicable" // not a vulnerability, or not reproduced
	ReportOutOfScope    = "out_of_scope"
	ReportSpam          = "spam"
)

// Severities (Report.Severity and SubmittedSeverity): "" is unrated.
const (
	SeverityNone     = "none"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Report is one of the account's own reports, as a platform shows it to its
// author. Replies/comments on the timeline are synced by default; submitted
// write-up fields (Body, PoC, Impact) are populated only when opted in via
// ReportSyncOptions.
type Report struct {
	Key           string // the platform's ID for it
	ProgramHandle string // as HuntDeck stores the program's handle, when it can be told
	ProgramName   string
	Title         string
	URL           string

	State    string // a Report* constant
	RawState string // the platform's own state

	Severity      string // a Severity* constant, or ""
	SeverityLabel string // the platform's word when it says more (P2, Exceptional)
	// SubmittedSeverity is what the report was submitted as ("" when the
	// platform doesn't say). SeverityChanged is true when triage changed
	// it, which a platform may say without saying from what.
	SubmittedSeverity string
	SeverityChanged   bool
	CVSS              *float64

	SubmittedAt           time.Time
	FirstResponseAt       *time.Time
	TriagedAt             *time.Time
	FirstBountyAt         *time.Time
	ClosedAt              *time.Time
	LastActivityAt        *time.Time
	LastProgramActivityAt *time.Time
	LastHunterActivityAt  *time.Time

	WaitingOn string // "program", "you" or ""
	Comments  int
	Unread    bool
	// DuplicateOf is the platform's ID for the report this one duplicates,
	// when it says; Original what it says about that report, read with the
	// details (nil when it says nothing).
	DuplicateOf string
	Original    *ReportOriginal
	// VRT is the report's bug type as submitted and now (Bugcrowd's VRT),
	// nil when the platform has none or it wasn't read this time.
	VRT *ReportVRT

	// Marker changes whenever anything on the report does; details are
	// read again only when it moved since the last read.
	Marker string
	// Detailed means the details were read this time: Events (and, unless
	// PaymentsKnown says so from elsewhere, Payments) are the whole set.
	Detailed bool
	// PaymentsKnown means Payments is the report's whole set, from its
	// details or from an account-wide earnings list.
	PaymentsKnown bool
	Payments      []ReportPayment
	Events        []ReportEvent

	// Raw is an allow-list of the platform's fields, never a write-up.
	Raw json.RawMessage

	// Opt-in submitted report content (populated only when ReportSyncOptions.IncludeBody
	// is true, so default syncs never read or store write-ups/PoCs).
	Body       string
	PoC        string
	Impact     string
	BodySynced bool
}

// ReportOriginal is what a platform shows a duplicate's author about the
// report it duplicates: never its text.
type ReportOriginal struct {
	// Severity is the original's (a Severity* constant), "" when it has
	// none or it isn't known; SeverityFrom says where it came from, ""
	// when it isn't known (so "" with a source is an original rated N/A).
	Severity     string
	SeverityFrom string
	CVSS         *float64
	SubmittedAt  *time.Time
	State        string // a Report* constant, or "" when not shown
	// Bounty is what the original earned, in BountyCurrency; nil when it
	// isn't known (no platform shows another hunter's bounty, so it's
	// known only for an original of the user's own).
	Bounty         *float64
	BountyCurrency string
	// Title, VRT and Target are what Bugcrowd shows of it: its title, its
	// VRT entry's last part and the target it was filed against.
	Title  string
	VRT    string
	Target string
}

// ReportVRT is a report's Bugcrowd VRT entry ("Category > Subcategory >
// Variant") when submitted and now, with the severity each gives: the
// submitted entry's default priority, and the priority triage set now
// (or the entry's default while it has none). "" where it isn't known.
type ReportVRT struct {
	Submitted, SubmittedSeverity string
	Now, NowSeverity             string
}

// Where an original's severity came from (ReportOriginal.SeverityFrom).
const (
	OriginalFromPlatform = "platform"   // the platform shows it
	OriginalFromBugType  = "bug_type"   // the default priority of its bug type (Bugcrowd's VRT)
	OriginalFromImport   = "screenshot" // entered from a reading of the platform's page
	OriginalFromOwn      = "own_report" // the original is one of the user's own reports
	OriginalFromTriage   = "triage"     // the priority triage set on the duplicate as it marked it (Bugcrowd, where the VRT entry's varies)
)

// ReportPayment is money a report earned, in the currency awarded.
type ReportPayment struct {
	Ref       string // the platform's ID for it, when it has one
	Kind      string // bounty, bonus, retest, other
	Amount    float64
	Currency  string
	AwardedAt time.Time
	PaidAt    *time.Time
	Status    string
}

// ReportEvent is one step of a report's timeline. For comment events, Body
// holds the reply text (never internal notes or write-ups/PoCs).
type ReportEvent struct {
	At            time.Time
	Kind          string // state, severity, bounty, comment_program, comment_you
	From          string // CommentAutomated for an automated program comment
	To            string
	Author        string // platform username/handle when available (never email/IP)
	AuthorRole    string // EventRole* or ""
	Body          string // reply/comment text (Markdown/plain); never internal notes or write-ups
	ExternalID    string // platform event/comment ID when available
	Origin        string // status_history, activity or platform_page when known
	PlatformLabel string // original public state caption, independent of the parsed transition
	Attachments   []ReportAttachment
}

// ReportAttachment deliberately excludes download links, their signatures and payloads.
type ReportAttachment struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type,omitempty"`
	Bytes       *int64 `json:"bytes,omitempty"`
}

// Report event kinds.
const (
	EventState          = "state"
	EventAssignment     = "assignment"
	EventActivity       = "activity"
	EventRejection      = "rejection"
	EventReopened       = "reopened"
	EventSeverity       = "severity"
	EventBounty         = "bounty"
	EventCommentProgram = "comment_program"
	EventCommentYou     = "comment_you"
)

// Normalized author roles for ReportEvent.AuthorRole.
const (
	EventRoleYou     = "you"
	EventRoleTriage  = "triage"
	EventRoleProgram = "program"
	EventRoleStaff   = "staff"
	EventRoleBot     = "bot"
)

// MaxEventBodyBytes caps stored reply/comment text per event.
const MaxEventBodyBytes = 64 * 1024

// MaxReportBodyBytes caps each stored write-up section (body, poc, impact).
const MaxReportBodyBytes = 256 * 1024

// TrimEventBody normalizes line endings (\r\n and \r to \n), trims outer
// whitespace, and safely truncates valid UTF-8 to MaxEventBodyBytes (appending
// an ellipsis when truncated).
func TrimEventBody(s string) string {
	return trimUTF8Body(s, MaxEventBodyBytes)
}

// TrimReportBody normalizes line endings, trims outer whitespace, and safely
// truncates valid UTF-8 to MaxReportBodyBytes (appending an ellipsis when
// truncated).
func TrimReportBody(s string) string {
	return trimUTF8Body(s, MaxReportBodyBytes)
}

func trimUTF8Body(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	limit := maxBytes - len(ellipsis)
	cut := 0
	for i := range s {
		if i > limit {
			break
		}
		cut = i
	}
	return s[:cut] + ellipsis
}

// ReportSyncOptions controls which parts of a report FetchReports extracts.
// ReportSyncOptionsFrom defaults IncludeComments to true and IncludeBody to
// false so existing callers preserve write-up privacy unless opted in.
type ReportSyncOptions struct {
	IncludeBody     bool
	IncludeComments bool
}

type reportSyncOptionsKey struct{}

// WithReportSyncOptions attaches opt to ctx for FetchReports implementations.
func WithReportSyncOptions(ctx context.Context, opt ReportSyncOptions) context.Context {
	return context.WithValue(ctx, reportSyncOptionsKey{}, opt)
}

// ReportSyncOptionsFrom reads ReportSyncOptions from ctx, defaulting to
// comments included and write-up body omitted.
func ReportSyncOptionsFrom(ctx context.Context) ReportSyncOptions {
	if opt, ok := ctx.Value(reportSyncOptionsKey{}).(ReportSyncOptions); ok {
		return opt
	}
	return ReportSyncOptions{IncludeComments: true}
}

// CommentAutomated is the From of a comment the platform's or program's
// bot made, where the platform shows it.
const CommentAutomated = "automated"

// ReportsSaver stores a batch of reports as they're read.
type ReportsSaver func(ctx context.Context, reports []Report) error

// ReportFetcher is implemented by platforms that can list the account's own
// reports.
type ReportFetcher interface {
	// ReportsConfigured reports whether the login reports need is set up.
	ReportsConfigured() bool
	// FetchReports lists the account's reports and reads the details of
	// those whose Marker isn't known[Key] (new, or changed since), newest
	// first, at most maxDetails of them; the rest are saved from the
	// listing alone (Detailed false) and read on a later run. It calls save
	// with batches as it goes. complete is true only when every page of the
	// listing was read, so a report missing from it is really gone.
	FetchReports(ctx context.Context, known map[string]string, maxDetails int, save ReportsSaver) (complete bool, err error)
}
