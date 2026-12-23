package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/testcreds"
)

// A program's Credentials tab: the test credentials it hands out, as
// stored (opening the tab asks the platform nothing), with the values of
// the sets you hold; "Check now" reads the platform and asks for them by
// testcreds' rules. Only an install with a keeper has it: a read-only
// copy never does.

// credsView is the Credentials tab.
type credsView struct {
	Supported bool // HuntDeck reads this platform's test credentials now
	FetchedAt *time.Time
	Error     string // why the last read failed
	// Instructions are the program's notes on its test credentials (the
	// same for every entry).
	Instructions string
	Rows         []credRow
	// Checked says the page follows a "Check now"; Failed that it failed
	// before anything was stored; Sealed that stored values can't be decrypted.
	Checked, Failed, Sealed bool
	// Mail is HuntMail's mail from the program since HuntDeck asked for
	// its test credentials (credsMail), when HuntMail is set up;
	// MailProblem says why it couldn't be read.
	Mail                  mailTable
	MailProblem           string
	OnePasswordConfigured bool
	HasSavableCreds       bool
}

// credRow is one scope entry's test credentials.
type credRow struct {
	Scope                     string
	ScopeID                   string
	Status                    string
	StatusLabel, StatusClass  string
	StatusTitle               string
	Available                 *int
	Values                    []credValue
	Details                   string
	Inquiry, Instructions     string
	ClaimedAt, ChangedAt      *time.Time
	GoneAt                    *time.Time
	ActionLabel, ActionNote   string
	ActionAt                  *time.Time
	AskedWith                 string
	AskedAt                   *time.Time
	Held, Revoked, NotOffered bool
	MailCount                 int // mail that reached AskedWith's aliases
}

// credValue is one value of a set.
type credValue struct{ Name, Value string }

// credStatuses label testcreds' statuses: words, chip class, tooltip.
var credStatuses = map[string][3]string{
	testcreds.StatusHeld:         {"yours", "ok", "You hold a set: its values are below"},
	testcreds.StatusHeldNoValues: {"yours, by email", "waiting", "A set is yours, but the platform shows no values: the program sends them by email"},
	testcreds.StatusRevoked:      {"revoked", "out", "The program revoked your set"},
	testcreds.StatusAvailable:    {"sets left", "creds", "Sets are left to claim: Check now claims one"},
	testcreds.StatusPending:      {"asked, waiting", "waiting", "HuntDeck asked (answered the program's question, or requested a set): waiting on the program"},
	testcreds.StatusNeedsManual:  {"needs you", "paused", "The program asks for something HuntDeck doesn't send: answer it on the platform"},
	testcreds.StatusInquiry:      {"question first", "req", "The program asks a question before handing them out: Check now answers it when it asks only who you are"},
	testcreds.StatusRequestable:  {"can request", "req", "None left: Check now requests a set"},
	testcreds.StatusNoneLeft:     {"none left", "req", "None left to claim, and nothing to ask"},
	testcreds.StatusNotOffered:   {"not offered", "removed", "The entry no longer hands any out"},
	testcreds.StatusGaveUp:       {"stopped asking", "req", "Sets show as left, but a week of daily claims got none: HuntDeck stopped asking on its own. Check now tries again"},
}

// credActions label what HuntDeck last did about an entry.
var credActions = map[string]string{
	testcreds.ActionClaimed:     "Claimed a set",
	testcreds.ActionAnswered:    "Answered the program's question",
	testcreds.ActionRequested:   "Requested a set",
	testcreds.ActionNoneLeft:    "Tried to claim: none left",
	testcreds.ActionNeedsManual: "Left for you",
	testcreds.ActionFailed:      "Failed",
	testcreds.ActionGaveUp:      "Stopped asking after a week",
}

var (
	credUserKey = regexp.MustCompile(`(?i)user|login|e-?mail|account`)
	credPassKey = regexp.MustCompile(`(?i)pass|pwd|secret|token|key`)
)

// credOrder ranks a value's name: usernames, then passwords, then the rest.
func credOrder(name string) int {
	switch {
	case credUserKey.MatchString(name):
		return 0
	case credPassKey.MatchString(name):
		return 1
	}
	return 2
}

// credsTab says whether the program's page has a Credentials tab, and how
// many sets you hold (its count): with a keeper, when HuntDeck has read
// some for it, or the platform says it hands them out and HuntDeck can
// read them.
func (s *server) credsTab(ctx context.Context, p *store.ProgramDetail, listed bool) (on bool, held int, err error) {
	if s.TestCredentials == nil || p.Platform == store.Independent {
		return false, 0, nil
	}
	rows, _, err := s.Store.TestCredentials(ctx, p.ID)
	if err != nil {
		return false, 0, err
	}
	for _, r := range rows {
		if r.Held && !r.Revoked {
			held++
		}
	}
	return len(rows) > 0 || (listed && s.TestCredentials.Supports(p.Platform)), held, nil
}

// programCreds builds the Credentials tab from what's stored.
func (s *server) programCreds(ctx context.Context, p *store.ProgramDetail) (*credsView, error) {
	v, err := s.TestCredentials.Stored(ctx, p.Platform, p.Handle)
	if err != nil && !errors.Is(err, testcreds.ErrSealed) {
		return nil, err
	}
	out := &credsView{
		Supported:             v.Supported,
		FetchedAt:             v.FetchedAt,
		Error:                 v.Error,
		OnePasswordConfigured: s.onePasswordConfigured(ctx),
	}
	if errors.Is(err, testcreds.ErrSealed) {
		out.Sealed = true
		out.Error = "The stored values can't be decrypted (the data directory's key changed): Check now reads them again."
	}
	for _, c := range v.Credentials {
		st := credStatuses[c.Status]
		r := credRow{Scope: c.Scope, ScopeID: c.ScopeID, Status: c.Status, StatusLabel: st[0], StatusClass: st[1], StatusTitle: st[2],
			Available: c.Available, Details: c.Details, Inquiry: c.Inquiry, Instructions: c.Instructions,
			ClaimedAt: c.ClaimedAt, ChangedAt: c.ChangedAt, GoneAt: c.GoneAt, ActionNote: c.ActionNote, ActionAt: c.ActionAt,
			AskedWith: c.AskedWith, AskedAt: c.AskedAt, Held: c.Held, Revoked: c.Revoked, NotOffered: c.Status == testcreds.StatusNotOffered}
		if r.StatusLabel == "" {
			r.StatusLabel, r.StatusClass = c.Status, "req"
		}
		if c.Action != "" {
			r.ActionLabel = credActions[c.Action]
		}
		for name, val := range c.Values {
			r.Values = append(r.Values, credValue{Name: name, Value: val})
		}
		sort.Slice(r.Values, func(i, j int) bool {
			a, b := r.Values[i], r.Values[j]
			if oa, ob := credOrder(a.Name), credOrder(b.Name); oa != ob {
				return oa < ob
			}
			return a.Name < b.Name
		})
		if out.Instructions == "" {
			out.Instructions = c.Instructions
		}
		if r.Held && len(r.Values) > 0 {
			out.HasSavableCreds = true
		}
		out.Rows = append(out.Rows, r)
	}
	// Yours first, then those that may still come, then the rest.
	rank := func(r credRow) int {
		switch r.Status {
		case testcreds.StatusHeld, testcreds.StatusHeldNoValues:
			return 0
		case testcreds.StatusAvailable, testcreds.StatusPending, testcreds.StatusNeedsManual, testcreds.StatusInquiry, testcreds.StatusRequestable:
			return 1
		case testcreds.StatusNotOffered:
			return 3
		}
		return 2
	}
	sort.SliceStable(out.Rows, func(i, j int) bool { return rank(out.Rows[i]) < rank(out.Rows[j]) })
	if s.Mail != nil {
		s.credsMail(ctx, p, out)
	}
	return out, nil
}

// credsMailShown is how much mail per search the tab lists.
const credsMailShown = 10

// credsMail lists the mail a program sent after HuntDeck asked for its
// test credentials (answered its question, or requested a set): to the
// aliases it answered with, or, since programs don't always use those,
// naming the program (subject or sender) since it asked. That's how
// accounts made for you arrive: an activation link, or the credentials.
// An entry waiting on the program that got mail is marked so.
func (s *server) credsMail(ctx context.Context, p *store.ProgramDetail, v *credsView) {
	listCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	seen := map[string]bool{}
	var all []huntmail.Email
	add := func(r *credRow, m huntmail.Email) {
		if r != nil {
			r.MailCount++
		}
		if !seen[m.ID] {
			seen[m.ID] = true
			all = append(all, m)
		}
	}
	var since *time.Time
	var asked []*credRow
	for i := range v.Rows {
		r := &v.Rows[i]
		if r.AskedAt != nil && (r.Status == testcreds.StatusPending || r.ActionLabel != "") {
			asked = append(asked, r)
			if since == nil || r.AskedAt.Before(*since) {
				since = r.AskedAt
			}
		}
		for _, alias := range strings.Split(r.AskedWith, ",") {
			alias = strings.TrimSpace(alias)
			if !strings.Contains(alias, "@") {
				continue
			}
			// By the part before the @: HuntMail fails (HTTP 500) on a
			// search for a whole address with a "+" in it.
			local, _, _ := strings.Cut(alias, "@")
			page, err := s.Mail.List(listCtx, huntmail.Filter{Q: local, Limit: credsMailShown, NoText: true})
			if err != nil {
				v.MailProblem = mailProblem(err) // the search by the program's name may still work
				continue
			}
			for _, m := range page.Emails {
				if strings.Contains(strings.ToLower(m.HeaderTo+" "+m.To), strings.ToLower(alias)) { // a recipient, not just mentioned
					add(r, m)
				}
			}
		}
	}
	if word := credsMailWord(p.Name); since != nil && word != "" {
		page, err := s.Mail.List(listCtx, huntmail.Filter{Q: word, Since: since.Add(-time.Minute), Limit: credsMailShown, NoText: true})
		if err != nil {
			v.MailProblem = mailProblem(err)
			return
		}
		for _, m := range page.Emails {
			if m.Newsletter || m.ReceivedAt.Before(since.Add(-time.Minute)) || !strings.Contains(strings.ToLower(m.Subject+" "+m.HeaderFrom+" "+m.From), strings.ToLower(word)) {
				continue
			}
			for _, r := range asked {
				if !m.ReceivedAt.Before(*r.AskedAt) {
					r.MailCount++
				}
			}
			add(nil, m)
		}
	}
	for i := range v.Rows {
		if r := &v.Rows[i]; r.MailCount > 0 && r.Status == testcreds.StatusPending {
			r.StatusLabel, r.StatusClass = "mail came", "new"
			r.StatusTitle = "The program sent mail since HuntDeck asked: see Mail since asking (an activation link, or the credentials)"
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ReceivedAt.After(all[j].ReceivedAt) })
	v.Mail = mailTable{Rows: mailRows(all, nil)}
}

// credsMailWord is the word of a program's name its mail is searched by:
// the first that's long enough to tell it apart ("Initech" in "Initech
// Cloud Backup"); "" if none is.
func credsMailWord(name string) string {
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len([]rune(w)) >= 4 && !credsMailStop[strings.ToLower(w)] {
			return w
		}
	}
	return ""
}

// credsMailStop are words too common in names to search mail by.
var credsMailStop = map[string]bool{"the": true, "bank": true, "group": true, "inc": true, "corp": true, "global": true,
	"private": true, "public": true, "program": true, "bounty": true, "security": true, "cloud": true, "team": true}

// checkCreds reads the program's test credentials from the platform now
// and asks for them by testcreds' rules ("Check now"), trying again where
// HuntDeck stopped asking or is waiting a day, then shows the tab.
func (s *server) checkCreds(w http.ResponseWriter, r *http.Request) {
	if s.TestCredentials == nil {
		s.renderError(w, r, http.StatusNotFound, "Page not found.")
		return
	}
	p, ok := s.labelTarget(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	to := programPath(p) + "?tab=credentials&checked=1"
	if _, err := s.TestCredentials.Check(ctx, p.Platform, p.Handle); err != nil {
		// The read's failure is stored with the program's credentials when
		// it got that far; the page says so.
		s.Log.Warn("test credentials not checked", "platform", p.Platform, "program", p.Handle, "err", err)
		to += "&failed=1"
	}
	http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // a local path: both parts are path-escaped
}

var credNoteShapes = []struct {
	re *regexp.Regexp
	zh string
}{
	{regexp.MustCompile(`^the pool had none left$`), "凭据池已空"},
	{regexp.MustCompile(`^claimed, but the platform shows no values: the program may send them by email$`), "已领取，但平台未显示凭据内容：项目可能会通过邮件发送"},
	{regexp.MustCompile(`^no platform aliases to answer with$`), "没有可用的平台邮箱别名来回复"},
	{regexp.MustCompile(`^answered with (.+)$`), "已使用 %s 回复"},
	{regexp.MustCompile(`^no set after (\d+) daily tries over a week: HuntDeck stopped asking \(it asks again when the platform shows more, or on Check now\)$`), "连续一周每日尝试（共 %s 次）均未获取到凭据：HuntDeck 已停止自动请求（平台显示有新凭据或点击「立即检查」时会重试）"},
	{regexp.MustCompile(`^the program asks a question HuntDeck can't read$`), "项目提出的问题 HuntDeck 无法识别"},
	{regexp.MustCompile(`^the program asks for more than your aliases \((.+)\): answer it on the platform$`), "项目要求的信息超出邮箱别名（%s）：请到平台手动回复"},
	{regexp.MustCompile(`^the program's question isn't about who you are: answer it on the platform$`), "项目的问题并非询问你的身份信息：请到平台手动回复"},
}

// credNote translates known testcreds action notes into the page's language.
func credNote(lang, s string) string {
	if lang != "zh" || s == "" {
		return s
	}
	for _, sh := range credNoteShapes {
		if m := sh.re.FindStringSubmatch(s); m != nil {
			args := make([]any, len(m)-1)
			for i, g := range m[1:] {
				args[i] = g
			}
			return fmt.Sprintf(sh.zh, args...)
		}
	}
	return s
}
