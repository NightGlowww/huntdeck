package onepassword

import (
	"strings"
	"testing"
	"time"
)

func TestBugcrowdNativeOTPBinding(t *testing.T) {
	for _, field := range []ItemField{
		{ID: "native", Type: "Totp", Value: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"},
		{ID: "native", Type: "OTP", TOTP: "012345"},
	} {
		item := Item{ItemSummary: ItemSummary{ID: "login"}, Fields: []ItemField{
			{ID: "other", Type: "STRING", Label: "2FA recovery codes", Value: "backup"},
			field,
		}}
		s := SuggestPlatformBindings("vault", item, "bugcrowd")
		if len(s) != 1 || s[0].FieldName != "BC_TOTP_SECRET" || s[0].OpRef != "op://vault/login/native?attribute=otp" {
			t.Errorf("%s: expected native live OTP binding", field.Type)
		}
	}
}

func TestCachedResolverDoesNotReuseOTP(t *testing.T) {
	for _, attribute := range []string{"otp", "totp"} {
		fc := &fakeClient{val: "012345"}
		resolve := CachedResolver(fc, time.Minute)
		ref := "op://vault/login/field?attribute=" + attribute
		_, _ = resolve(t.Context(), ref)
		fc.val = "654321"
		if v, err := resolve(t.Context(), ref); err != nil || v != fc.val || fc.calls.Load() != 2 {
			t.Errorf("%s: cached a one-time code", attribute)
		}
	}
}

func TestPlatformLoginItems(t *testing.T) {
	cases := []struct {
		group, prefix string
		api           []string
	}{
		{"hackerone", "H1", []string{"H1_USERNAME", "H1_TOKEN"}},
		{"bugcrowd", "BC", nil}, {"intigriti", "IT", []string{"IT_TOKEN"}}, {"yeswehack", "YWH", nil},
		{"vulbox", "VB", nil}, {"issuehunt", "IH", []string{"IH_API_KEY"}},
		{"gobugfree", "GBF", nil}, {"inspectiv", "INS", nil}, {"cyberbay", "CB", nil},
	}
	for _, tc := range cases {
		t.Run(tc.group, func(t *testing.T) {
			item := Item{ItemSummary: ItemSummary{ID: "item", Title: tc.group, Category: "Login"}}
			for _, field := range tc.api {
				item.Fields = append(item.Fields, ItemField{ID: field, Label: field, Type: "Concealed", Value: "fixture"})
			}
			if tc.group != "issuehunt" {
				item.Fields = append(item.Fields, ItemField{ID: "u", Title: "username", Type: "String", Value: "user@example.com"}, ItemField{ID: "p", Title: "password", Type: "Concealed", Value: "fixture"})
			}
			if tc.group != "inspectiv" && tc.group != "issuehunt" {
				item.Fields = append(item.Fields, ItemField{ID: "otp", Type: "Totp", TOTP: "123456"})
			}
			m := LoginBindings("v", item, tc.group)
			if len(m) != len(item.Fields) {
				t.Fatalf("mapped %d of %d login fields", len(m), len(item.Fields))
			}
			for _, sg := range m {
				if !strings.HasPrefix(sg.FieldName, tc.prefix+"_") || (strings.HasSuffix(sg.FieldName, "_TOTP_SECRET") != IsOTPReference(sg.OpRef)) {
					t.Errorf("wrong field binding for %s", sg.FieldName)
				}
			}
		})
	}
	for _, summary := range []ItemSummary{
		{Title: "abc"}, {Title: "Example", URLs: []string{"https://bugcrowd.com.example.net/"}}, {Title: "Bugcrowd and HackerOne"}, {Title: "Bugcrowd", Category: "SecureNote"}, {Title: "Bugcrowd", Tags: []string{"huntdeck-test-cred"}},
	} {
		if LoginGroup(summary) != "" {
			t.Error("a non-login, ambiguous or unrelated item was selected")
		}
	}
}
