package testcreds

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Accounts: a set's values read as logins. The platforms give a set as
// named values: HackerOne as fields a program names (username1,
// password1, client_username, email2, role), Bugcrowd as buckets of free
// text ("SSO Org: https://… Username: … Password: …", several logins in
// one, or a bare alias). Accounts reads them into one item per login it
// can identify; what it can't read is said so, never guessed or dropped,
// and every item keeps the original text. The values themselves stay the
// source of truth.

// Account is one login read from a set's values.
type Account struct {
	// Label names it: the platform's own field or bucket name.
	Label string
	// SourceField is the value it was read from (the login's, for one read
	// from several fields); SourceFields are all of them.
	SourceField  string
	SourceFields []string
	// Parsed: a username (or email, or phone) was identified. ParseNote
	// says why not, or what was left unread; it never holds a value.
	Parsed    bool
	ParseNote string
	// Username is the login's name: the username, else the email, else
	// the phone number. Email is the email when one is named.
	Username, Email, Password, URL string
	// Extra holds anything else identified (tenant, role, org, mfa, otp,
	// message, …), keyed in lower case.
	Extra map[string]string
	// Raw is the original text: the value, or for a login read from
	// several fields, each "field: value" on its own line.
	Raw string
}

// ParseAccounts reads a set's values (as the platform names them) into
// logins.
func ParseAccounts(platformName string, values map[string]string) []Account {
	if len(values) == 0 {
		return nil
	}
	if platformName == "bugcrowd" {
		return bucketAccounts(values)
	}
	return fieldAccounts(values)
}

// --- Free text (Bugcrowd's buckets) ---------------------------------------

var (
	uuidRe  = regexp.MustCompile(`^[0-9A-Za-z]{8}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{12}$`)
	emailRe = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	// labelRe finds a label: words before a colon, after the start, a
	// space or a separator. Which are labels is decided in textLabels.
	labelRe = regexp.MustCompile(`(?:^|[\s|"(,;])([A-Za-z][A-Za-z0-9 \t#/()._-]{0,30}?)[ \t]*:`)
	// bareLabelRe finds a known label without its colon, before a single
	// value and a separator: "Username jane@example.com | Password: …".
	bareLabelRe = regexp.MustCompile(`(?i)(^|[\s|])(user\s*name|username|e-?mail)\s+([^\s|:]+)(\s*\||\s*$)`)
)

// bucketAccounts reads each bucket's text; a Traffic Control credential
// (a token, with the download link HuntDeck keeps as "<name> download") is
// said to be one.
func bucketAccounts(values map[string]string) []Account {
	var out []Account
	for _, k := range sortedKeys(values) {
		v := values[k]
		if base, ok := strings.CutSuffix(k, " download"); ok {
			if _, has := values[base]; has {
				continue // read with its token
			}
		}
		if dl, ok := values[k+" download"]; ok && uuidRe.MatchString(strings.TrimSpace(v)) {
			out = append(out, Account{Label: k, SourceField: k, SourceFields: []string{k, k + " download"}, Raw: v,
				ParseNote: "Bugcrowd Traffic Control credential (a token and its download link), not a login",
				Extra:     map[string]string{"token": strings.TrimSpace(v), "download": dl}})
			continue
		}
		out = append(out, textAccounts(k, k, v)...)
	}
	return out
}

// textAccounts reads one free-text value into logins.
func textAccounts(label, field, raw string) []Account {
	base := Account{Label: label, SourceField: field, SourceFields: []string{field}, Raw: raw}
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	if v == "" {
		base.ParseNote = "empty"
		return []Account{base}
	}
	if !strings.ContainsAny(v, " \t\r\n") && !strings.Contains(v, ":") {
		switch {
		case emailRe.MatchString(v):
			base.Parsed, base.Username, base.Email = true, v, v
			base.ParseNote = "an email address alone: no password given"
		case uuidRe.MatchString(v):
			base.ParseNote = "a token without a label, not a login"
		default:
			base.ParseNote = "a single value without a label: can't tell if it's a username"
		}
		return []Account{base}
	}
	v = bareLabelRe.ReplaceAllString(v, "$1$2: $3$4")
	segs, lead := textLabels(v)
	if len(segs) == 0 {
		base.ParseNote = "free text, no login found"
		return []Account{base}
	}
	var accts []*Account
	cur := &Account{}
	seen := map[string]bool{}
	start := func() {
		cur = &Account{}
		seen = map[string]bool{}
	}
	for _, s := range segs {
		kind := labelKind(s.label)
		key := kind
		if kind == "extra" {
			key = "extra:" + slug(s.label)
		}
		if seen[key] {
			accts = append(accts, cur)
			start()
		}
		seen[key] = true
		switch kind {
		case "username":
			cur.Username = s.value
		case "email":
			cur.Email = s.value
		case "password":
			cur.Password = s.value
		case "url":
			if cur.URL == "" && looksLikeURL(s.value) {
				cur.URL = s.value
			} else {
				setExtra(cur, slug(s.label), s.value)
			}
		default:
			name := kind
			if kind == "extra" {
				name = slug(s.label)
			}
			setExtra(cur, name, s.value)
		}
	}
	accts = append(accts, cur)
	if lead != "" {
		setExtra(accts[0], "text", lead)
	}
	out := make([]Account, 0, len(accts))
	for i, a := range accts {
		r := base
		r.Username, r.Email, r.Password, r.URL, r.Extra = a.Username, a.Email, a.Password, a.URL, a.Extra
		if r.Username == "" {
			r.Username = r.Email
		}
		if r.Email == "" && emailRe.MatchString(r.Username) {
			r.Email = r.Username
		}
		phone := r.Extra["phone"]
		if r.Username == "" && phone != "" {
			r.Username, r.ParseNote = phone, "a phone number login"
		}
		r.Parsed = r.Username != ""
		switch {
		case !r.Parsed:
			r.ParseNote = "no username, email or phone among its labels (" + strings.Join(extraKeys(r), ", ") + ")"
		case r.Password == "" && r.ParseNote == "":
			r.ParseNote = "no password given"
		case strings.ContainsAny(r.Password, " \t\r\n"):
			r.ParseNote = joinNote(r.ParseNote, "the password read has a space in it: it may run into text after it, check it against raw")
		}
		if lead != "" && i == 0 {
			r.ParseNote = joinNote(r.ParseNote, "text without a label kept in extra.text")
		}
		if len(accts) > 1 {
			r.ParseNote = joinNote(r.ParseNote, fmt.Sprintf("login %d of %d in this value", i+1, len(accts)))
		}
		out = append(out, r)
	}
	return out
}

// segment is one "label: value" of a free-text value.
type segment struct{ label, value string }

// textLabels splits v at its labels: the labels with their values, and
// the text before the first one.
func textLabels(v string) ([]segment, string) {
	type at struct{ start, labelStart, labelEnd, valueStart int }
	var marks []at
	for _, m := range labelRe.FindAllStringSubmatchIndex(v, -1) {
		ls, le, colon := m[2], m[3], m[1]
		label := strings.TrimSpace(v[ls:le])
		next := byte(' ')
		if colon < len(v) {
			next = v[colon]
		}
		known := labelKind(label) != "extra"
		if next == '/' || (!known && next != ' ' && next != '\t' && next != '\r' && next != '\n') {
			continue // a URL's scheme, or a colon inside a value
		}
		// A label of several words ending in a known one: the words before
		// it are the previous value's ("Password: abc Role: x" isn't a
		// label "abc Role").
		if words := strings.Fields(label); len(words) > 1 && len(marks) > 0 {
			for i := 1; i < len(words); i++ {
				if tail := strings.Join(words[i:], " "); labelKind(tail) != "extra" && labelKind(label) == labelKind(tail) {
					ls = le - len(tail)
					break
				}
			}
		}
		marks = append(marks, at{start: ls, labelStart: ls, labelEnd: le, valueStart: colon})
	}
	if len(marks) == 0 {
		return nil, ""
	}
	var segs []segment
	for i, m := range marks {
		end := len(v)
		if i+1 < len(marks) {
			end = marks[i+1].start
		}
		segs = append(segs, segment{label: strings.TrimSpace(v[m.labelStart:m.labelEnd]), value: trimValue(v[m.valueStart:end])})
	}
	// A value left empty because the next label swallowed it: the next
	// label's first word was the value ("Password: abc Business Unit: x"
	// can't be told from a label "abc Business Unit"; a known label
	// can't be empty).
	for i := 0; i+1 < len(segs); i++ {
		if segs[i].value == "" && labelKind(segs[i].label) != "extra" {
			if w := strings.Fields(segs[i+1].label); len(w) > 1 {
				segs[i].value, segs[i+1].label = w[0], strings.Join(w[1:], " ")
			}
		}
	}
	return segs, trimValue(v[:marks[0].start])
}

// labelKind classifies a label: username, email, password, url, tenant,
// role, phone, mfa, pin, or extra.
func labelKind(label string) string {
	l := strings.ToLower(strings.Trim(strings.Join(strings.Fields(label), " "), " #()"))
	has := func(words ...string) bool {
		for _, w := range words {
			if l == w || strings.HasSuffix(l, " "+w) || strings.HasPrefix(l, w+" ") || strings.Contains(l, " "+w+" ") {
				return true
			}
		}
		return false
	}
	switch {
	case strings.Contains(l, "password") || strings.Contains(l, "passwd") || strings.Contains(l, "passcode") || has("pass", "pwd", "pw"):
		return "password"
	case strings.Contains(l, "url") || has("link", "org", "organization", "portal", "site", "instance", "domain", "host"):
		return "url"
	case strings.Contains(l, "username") || has("user name", "user id", "userid", "user", "login", "login id"):
		return "username"
	case strings.Contains(l, "email") || strings.Contains(l, "e-mail") || has("mail"):
		return "email"
	case has("tenant", "tenant id", "tenant name"):
		return "tenant"
	case has("role"):
		return "role"
	case has("phone", "mobile", "phone number", "msisdn"):
		return "phone"
	case has("otp", "mfa", "totp", "2fa", "mfa seed", "authenticator", "seed"):
		return "mfa"
	case has("pin"):
		return "pin"
	}
	return "extra"
}

// trimValue trims spaces and the separators around a value; a "|", ","
// or ";" counts only standing apart (after a space or tab), so a password
// ending in one keeps it.
func trimValue(s string) string {
	for {
		t := strings.TrimSpace(s)
		if n := len(t); n > 0 && strings.ContainsRune("|,;", rune(t[n-1])) {
			if r, _ := utf8.DecodeLastRuneInString(t[:n-1]); n == 1 || unicode.IsSpace(r) {
				t = t[:n-1]
			}
		}
		if strings.HasPrefix(t, "|") {
			if r, _ := utf8.DecodeRuneInString(t[1:]); len(t) == 1 || unicode.IsSpace(r) {
				t = t[1:]
			}
		}
		if t == s {
			return t
		}
		s = t
	}
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") ||
		(!strings.ContainsAny(s, " @") && strings.Contains(s, ".") && !strings.HasSuffix(s, "."))
}

// --- Named fields (HackerOne) ----------------------------------------------

var (
	indexRe = regexp.MustCompile(`^(.*?)[ _-]?(\d+)$`)
	// fieldKinds are the field names' endings that say what they hold.
	fieldKinds = []struct{ suffix, kind string }{
		{"username", "username"}, {"user_name", "username"}, {"login", "username"}, {"user", "username"},
		{"email", "email"}, {"e-mail", "email"}, {"mail", "email"},
		{"password", "password"}, {"passwd", "password"}, {"passcode", "password"}, {"pass", "password"}, {"pwd", "password"},
		{"pin", "pin"}, {"account", "account"}, {"nickname", "nickname"},
		{"url", "url"}, {"link", "url"}, {"role", "role"}, {"tenant", "tenant"}, {"message", "message"},
		{"otp", "mfa"}, {"mfa", "mfa"}, {"totp", "mfa"}, {"phone", "phone"},
	}
)

// fieldGroup is the fields that make one login: those sharing a prefix
// and number (username1, password1; client_username, client_password).
type fieldGroup struct {
	name   string
	fields map[string]string // kind: field
	extra  map[string]string // name: field
	order  []string
}

// fieldAccounts groups named fields into logins.
func fieldAccounts(values map[string]string) []Account {
	groups := map[string]*fieldGroup{}
	var names []string
	for _, k := range sortedKeys(values) {
		lk := strings.ToLower(strings.TrimSpace(k))
		idx := ""
		if m := indexRe.FindStringSubmatch(lk); m != nil && m[1] != "" {
			lk, idx = m[1], m[2]
		}
		kind, prefix := "", lk
		for _, fk := range fieldKinds {
			if lk == fk.suffix || strings.HasSuffix(lk, "_"+fk.suffix) || strings.HasSuffix(lk, " "+fk.suffix) || strings.HasSuffix(lk, "-"+fk.suffix) {
				kind, prefix = fk.kind, strings.TrimRight(strings.TrimSuffix(lk, fk.suffix), "_ -")
				if kind == "password" || kind == "pin" { // victim_account_pin goes with victim_account
					for _, owner := range []string{"account", "user", "login"} {
						if p, ok := strings.CutSuffix(prefix, owner); ok && (p == "" || strings.HasSuffix(p, "_")) {
							prefix = strings.TrimRight(p, "_ -")
							break
						}
					}
				}
				break
			}
		}
		name := prefix + "#" + idx
		if kind == "" {
			name = "#" + idx // a field that isn't a login's part goes with its number's login
		}
		g := groups[name]
		if g == nil {
			g = &fieldGroup{name: name, fields: map[string]string{}, extra: map[string]string{}}
			groups[name] = g
			names = append(names, name)
		}
		g.order = append(g.order, k)
		switch {
		case kind == "":
			g.extra[slug(lk)] = k
		case g.fields[kind] != "":
			g.extra[kind] = k // a second of a kind: kept, not a login's part
		default:
			g.fields[kind] = k
		}
	}
	login := func(g *fieldGroup) bool {
		return g.fields["username"] != "" || g.fields["email"] != "" || g.fields["nickname"] != "" ||
			(g.fields["account"] != "" && (g.fields["password"] != "" || g.fields["pin"] != ""))
	}
	// Fields with neither a prefix nor a number join the one login there
	// is, if there's only one.
	var logins []*fieldGroup
	for _, n := range names {
		if login(groups[n]) {
			logins = append(logins, groups[n])
		}
	}
	if loose := groups["#"]; loose != nil && !login(loose) && len(logins) == 1 {
		for name, k := range loose.extra {
			logins[0].extra[name] = k
		}
		for kind, k := range loose.fields {
			logins[0].extra[kind] = k
		}
		logins[0].order = append(logins[0].order, loose.order...)
		delete(groups, "#")
	}
	sort.SliceStable(names, func(i, j int) bool { return groupOrder(names[i]) < groupOrder(names[j]) })
	var out []Account
	for _, n := range names {
		g := groups[n]
		if g == nil {
			continue
		}
		a := Account{SourceFields: g.order, Extra: map[string]string{}}
		var raw []string
		for _, k := range g.order {
			raw = append(raw, k+": "+values[k])
		}
		a.Raw = strings.Join(raw, "\n")
		if !login(g) {
			a.Label, a.SourceField = g.order[0], g.order[0]
			for kind, k := range g.fields {
				a.Extra[kind] = values[k]
			}
			for name, k := range g.extra {
				a.Extra[name] = values[k]
			}
			// A value holding a labelled login of its own ("Username: …
			// Password: …") is read as text.
			if len(g.order) == 1 {
				if t := textAccounts(g.order[0], g.order[0], values[g.order[0]]); len(t) > 0 && t[0].Parsed {
					out = append(out, t...)
					continue
				}
			}
			a.ParseNote = "no username or email in these fields (" + strings.Join(g.order, ", ") + ")"
			if len(a.Extra) == 0 {
				a.Extra = nil
			}
			out = append(out, a)
			continue
		}
		primary := firstOf(g.fields, "username", "email", "nickname", "account")
		a.Label, a.SourceField, a.Parsed = primary, primary, true
		a.Username = values[primary]
		if k := g.fields["email"]; k != "" {
			a.Email = values[k]
		} else if emailRe.MatchString(a.Username) {
			a.Email = a.Username
		}
		if k := firstOf(g.fields, "password", "pin"); k != "" {
			a.Password = values[k]
		}
		if k := g.fields["url"]; k != "" {
			a.URL = values[k]
		}
		for kind, k := range g.fields {
			switch kind {
			case "username", "email", "password", "url":
			case "pin":
				if g.fields["password"] != "" {
					a.Extra["pin"] = values[k]
				}
			case "nickname", "account":
				if k != primary {
					a.Extra[kind] = values[k]
				}
			default:
				a.Extra[kind] = values[k]
			}
		}
		for name, k := range g.extra {
			a.Extra[name] = values[k]
		}
		if a.Password == "" {
			a.ParseNote = "no password given"
		}
		if len(a.Extra) == 0 {
			a.Extra = nil
		}
		out = append(out, a)
	}
	return out
}

// groupOrder sorts groups: unprefixed first, then by number.
func groupOrder(name string) string {
	prefix, idx, _ := strings.Cut(name, "#")
	n, _ := strconv.Atoi(idx)
	return fmt.Sprintf("%s#%06d", prefix, n)
}

// --- Helpers ---------------------------------------------------------------

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if m[k] != "" {
			return m[k]
		}
	}
	return ""
}

func setExtra(a *Account, name, value string) {
	if a.Extra == nil {
		a.Extra = map[string]string{}
	}
	for n, k := name, 2; ; k++ {
		if _, taken := a.Extra[n]; !taken {
			a.Extra[n] = value
			return
		}
		n = fmt.Sprintf("%s_%d", name, k)
	}
}

func extraKeys(a Account) []string {
	keys := make([]string, 0, len(a.Extra))
	for k := range a.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// slug is a label as an extra's key: "Account Number #" → "account_number".
func slug(label string) string {
	var b strings.Builder
	label = strings.Join(strings.Fields(label), " ")
	us := false
	for _, r := range strings.ToLower(label) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			us = false
		} else if !us && b.Len() > 0 {
			b.WriteByte('_')
			us = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
