package testcreds

import (
	"maps"
	"sort"
	"strings"
	"testing"
)

// acct is what a test expects of one account: "parsed" or "unparsed",
// then the fields set (u=username e=email p=password url=URL x.<key>=extra).
func describe(a Account) string {
	var parts []string
	if a.Parsed {
		parts = append(parts, "parsed")
	} else {
		parts = append(parts, "unparsed")
	}
	add := func(name, v string) {
		if v != "" {
			parts = append(parts, name+"="+v)
		}
	}
	add("u", a.Username)
	add("e", a.Email)
	add("p", a.Password)
	add("url", a.URL)
	keys := make([]string, 0, len(a.Extra))
	for k := range a.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		add("x."+k, a.Extra[k])
	}
	return strings.Join(parts, " ")
}

func TestParseAccounts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		platform string
		values   map[string]string
		want     []string
		notes    []string // a note each account's ParseNote contains ("" for none)
	}{
		{"hackerone username and password", "hackerone",
			map[string]string{"username": "hunter@example.com", "password": "pw-1!"},
			[]string{"parsed u=hunter@example.com e=hunter@example.com p=pw-1!"}, []string{""}},
		{"hackerone numbered sets with messages", "hackerone",
			map[string]string{"username1": "a@example.com", "username2": "b@example.com",
				"message1": "a@example.com is the admin of the workspace. Sign in by email.", "message2": "b is a user."},
			[]string{"parsed u=a@example.com e=a@example.com x.message=a@example.com is the admin of the workspace. Sign in by email.",
				"parsed u=b@example.com e=b@example.com x.message=b is a user."}, []string{"no password", "no password"}},
		{"hackerone email, nickname and id per number", "hackerone",
			map[string]string{"email1": "a@example.com", "nickname1": "TESTA", "id1": "111", "password1": "p1",
				"email2": "b@example.com", "nickname2": "TESTB", "id2": "222", "password2": "p2"},
			[]string{"parsed u=a@example.com e=a@example.com p=p1 x.id=111 x.nickname=TESTA",
				"parsed u=b@example.com e=b@example.com p=p2 x.id=222 x.nickname=TESTB"}, []string{"", ""}},
		{"hackerone two logins by prefix", "hackerone",
			map[string]string{"username": "advisor", "password": "pa", "client_username": "client", "client_password": "pc"},
			[]string{"parsed u=advisor p=pa", "parsed u=client p=pc"}, []string{"", ""}},
		{"hackerone extras join the one login", "hackerone",
			map[string]string{"username": "u@example.com", "password": "p", "country": "US", "credit_score": "700", "role": "Admin"},
			[]string{"parsed u=u@example.com e=u@example.com p=p x.country=US x.credit_score=700 x.role=Admin"}, []string{""}},
		{"hackerone account and pin", "hackerone",
			map[string]string{"username": "03001234567", "password": "1234", "victim_customer_account": "03007654321", "victim_customer_account_pin": "4321"},
			[]string{"parsed u=03001234567 p=1234", "parsed u=03007654321 p=4321"}, []string{"", ""}},
		{"hackerone no login in the set", "hackerone",
			map[string]string{"employee_id": "12345", "last_name": "Doe"},
			[]string{"unparsed x.employee_id=12345 x.last_name=Doe"}, []string{"no username or email in these fields (employee_id, last_name)"}},
		{"hackerone a link and a number", "hackerone",
			map[string]string{"link": "https://example.com/track", "parcel_number": "1234 5678"},
			[]string{"unparsed x.parcel_number=1234 5678 x.url=https://example.com/track"}, []string{"no username or email"}},
		{"hackerone a username alone", "hackerone",
			map[string]string{"username": "jdoe"}, []string{"parsed u=jdoe"}, []string{"no password"}},

		{"bugcrowd org, username, password", "bugcrowd",
			map[string]string{"SSO Admin": "SSO Org: https://acme.sso.example Username: admin@example.com Password: Pa55word"},
			[]string{"parsed u=admin@example.com e=admin@example.com p=Pa55word url=https://acme.sso.example"}, []string{""}},
		{"bugcrowd alias buckets", "bugcrowd",
			map[string]string{"Employer": "me+emp@bugcrowdninja.com", "Jobseeker": "me+job@bugcrowdninja.com"},
			[]string{"parsed u=me+emp@bugcrowdninja.com e=me+emp@bugcrowdninja.com", "parsed u=me+job@bugcrowdninja.com e=me+job@bugcrowdninja.com"},
			[]string{"no password", "no password"}},
		{"bugcrowd pipes, account number and name", "bugcrowd",
			map[string]string{"Test Account - Agent A": "Account Number #: 1001 Name: Agent Email: a@example.com Password: Secret1"},
			[]string{"parsed u=a@example.com e=a@example.com p=Secret1 x.account_number=1001 x.name=Agent"}, []string{""}},
		{"bugcrowd three logins in one value", "bugcrowd",
			map[string]string{"Users": "Org ID: 42 Role: Standard User 1 | Username: u1@example.com | Password: Aa1% | Business Unit: North | " +
				"Role: Standard User 2 | Username: u2@example.com | Password: Bb2$ | Business Unit: South"},
			[]string{"parsed u=u1@example.com e=u1@example.com p=Aa1% x.business_unit=North x.org_id=42 x.role=Standard User 1",
				"parsed u=u2@example.com e=u2@example.com p=Bb2$ x.business_unit=South x.role=Standard User 2"},
			[]string{"login 1 of 2", "login 2 of 2"}},
		{"bugcrowd two logins without pipes between", "bugcrowd",
			map[string]string{"Tenant 1 + 2": "Username: a@example.com | Password: A1! Username: b@example.com | Password: B2!"},
			[]string{"parsed u=a@example.com e=a@example.com p=A1!", "parsed u=b@example.com e=b@example.com p=B2!"}, []string{"login 1 of 2", "login 2 of 2"}},
		{"bugcrowd label without a colon", "bugcrowd",
			map[string]string{"Admin": "Username a@example.com | Password: Xy!z", "Std": "Username jdoe | Password: Pw"},
			[]string{"parsed u=a@example.com e=a@example.com p=Xy!z", "parsed u=jdoe p=Pw"}, []string{"", ""}},
		{"bugcrowd quoted, with symbols", "bugcrowd",
			map[string]string{"Admin": `"Username: a@example.com | Password: {Ab%c+"`},
			[]string{"parsed u=a@example.com e=a@example.com p={Ab%c+"}, []string{""}},
		{"bugcrowd password without a space", "bugcrowd",
			map[string]string{"User | Password": "user: student1 | password:Hunter2"},
			[]string{"parsed u=student1 p=Hunter2"}, []string{""}},
		{"bugcrowd tenant, user id, role", "bugcrowd",
			map[string]string{"Tenant A": "Tenant: acme | User ID: a@example.com | Role: Admin | Password: Pw1 |"},
			[]string{"parsed u=a@example.com e=a@example.com p=Pw1 x.role=Admin x.tenant=acme"}, []string{""}},
		{"bugcrowd phone and otp", "bugcrowd",
			map[string]string{"Mobile - user": "Phone: 77010000000 OTP: 1234"},
			[]string{"parsed u=77010000000 x.mfa=1234 x.phone=77010000000"}, []string{"phone number login"}},
		{"bugcrowd traffic control", "bugcrowd",
			map[string]string{"TC": "abcd1234-ab12-cd34-ef56-abcdef123456", "TC download": "https://bugcrowd.com/tc/download/1"},
			[]string{"unparsed x.download=https://bugcrowd.com/tc/download/1 x.token=abcd1234-ab12-cd34-ef56-abcdef123456"},
			[]string{"Traffic Control"}},
		{"bugcrowd a message", "bugcrowd",
			map[string]string{"Note": "Accounts are reset every Monday, ask in the forum for more."},
			[]string{"unparsed"}, []string{"free text, no login found"}},
		{"bugcrowd a bare word", "bugcrowd",
			map[string]string{"Code": "ZXCVB"}, []string{"unparsed"}, []string{"can't tell"}},
		{"bugcrowd tabs in labels and before separators", "bugcrowd",
			map[string]string{"Policy - A": "Auto\tPolicy #: 123 State: TX Email: a@example.com\t| Password: Pw1\t|"},
			[]string{"parsed u=a@example.com e=a@example.com p=Pw1 x.auto_policy=123 x.state=TX"}, []string{""}},
		{"bugcrowd a password with text after it", "bugcrowd",
			map[string]string{"User": "Username: a@example.com Password: Pw1$ copy"},
			[]string{"parsed u=a@example.com e=a@example.com p=Pw1$ copy"}, []string{"check it against raw"}},
		{"bugcrowd a password ending in a separator character", "bugcrowd",
			map[string]string{"User": "Username: a@example.com | Password: Pw1|"},
			[]string{"parsed u=a@example.com e=a@example.com p=Pw1|"}, []string{""}},
		{"bugcrowd text before the labels", "bugcrowd",
			map[string]string{"Admin": "Sales Admin login details | Username: s.admin | Password: Pw9"},
			[]string{"parsed u=s.admin p=Pw9 x.text=Sales Admin login details"}, []string{"extra.text"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := ParseAccounts(tt.platform, maps.Clone(tt.values))
			var desc []string
			for _, a := range got {
				desc = append(desc, describe(a))
			}
			if strings.Join(desc, "\n") != strings.Join(tt.want, "\n") {
				t.Fatalf("got\n%s\nwant\n%s", strings.Join(desc, "\n"), strings.Join(tt.want, "\n"))
			}
			for i, a := range got {
				if !strings.Contains(a.ParseNote, tt.notes[i]) || (tt.notes[i] == "" && a.ParseNote != "") {
					t.Errorf("account %d: note %q, want %q", i, a.ParseNote, tt.notes[i])
				}
				// Never a value in a note; always the original text; a
				// source field that's in the values.
				for _, v := range tt.values {
					if len(v) > 3 && strings.Contains(a.ParseNote, v) {
						t.Errorf("account %d: a value in the note %q", i, a.ParseNote)
					}
				}
				if a.Raw == "" || a.Label == "" || len(a.SourceFields) == 0 {
					t.Errorf("account %d: raw, label or sources missing: %+v", i, a)
				}
				for _, f := range a.SourceFields {
					if _, ok := tt.values[f]; !ok {
						t.Errorf("account %d: source field %q isn't a value", i, f)
					}
				}
			}
			// Nothing dropped: every value is some account's source.
			used := map[string]bool{}
			for _, a := range got {
				for _, f := range a.SourceFields {
					used[f] = true
				}
			}
			for k := range tt.values {
				if !used[k] {
					t.Errorf("value %q is in no account", k)
				}
			}
		})
	}
	if got := ParseAccounts("hackerone", nil); got != nil {
		t.Errorf("no values: %v", got)
	}
}
