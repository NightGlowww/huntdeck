package testability

import (
	"testing"
)

func TestAssessDetectionRulesAndNegativeTraps(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   ProgramInput
		want Assessment
	}{
		{
			name: "empty input is unknown and verify_first",
			in:   ProgramInput{Platform: "hackerone"},
			want: Assessment{
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictVerifyFirst,
			},
		},
		{
			name: "policy known via flags without text",
			in:   ProgramInput{NoAutomationFlag: true},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: true,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictNoGo,
			},
		},
		{
			name: "policy known via held creds without text",
			in:   ProgramInput{HeldCredAccounts: 2},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountHeldMulti,
				TwoAccountReady: TwoAccountConfirmed,
				Verdict:         VerdictGo,
				Ready:           true,
			},
		},
		{
			name: "auth testing banned explicit not in scope",
			in: ProgramInput{
				PolicyText: "Authenticated testing is not in scope. Please sign up for a free account on example.com only if invited.",
			},
			want: Assessment{
				PolicyKnown:       true,
				AuthTestingBanned: true,
				// SelfSignupMentioned suppressed when AuthTestingBanned is true.
				SelfSignupMentioned: false,
				AccountAccess:       AccountAuthBanned,
				TwoAccountReady:     TwoAccountBlocked,
				Verdict:             VerdictNoGo,
			},
		},
		{
			name: "auth testing banned does not support",
			in: ProgramInput{
				PolicyText: "This program does not support authenticated testing on app.example.com.",
			},
			want: Assessment{
				PolicyKnown:       true,
				AuthTestingBanned: true,
				AccountAccess:     AccountAuthBanned,
				TwoAccountReady:   TwoAccountBlocked,
				Verdict:           VerdictNoGo,
			},
		},
		{
			name: "auth testing banned unauthenticated only",
			in: ProgramInput{
				PolicyText: "This scope is unauthenticated testing only.",
			},
			want: Assessment{
				PolicyKnown:       true,
				AuthTestingBanned: true,
				AccountAccess:     AccountAuthBanned,
				TwoAccountReady:   TwoAccountBlocked,
				Verdict:           VerdictNoGo,
			},
		},
		{
			name: "auth testing banned account registration not allowed",
			in: ProgramInput{
				PolicyText: "Account registration is not allowed for researchers.",
			},
			want: Assessment{
				PolicyKnown:       true,
				AuthTestingBanned: true,
				AccountAccess:     AccountAuthBanned,
				TwoAccountReady:   TwoAccountBlocked,
				Verdict:           VerdictNoGo,
			},
		},
		{
			name: "negative trap auth rules do not false positive",
			in: ProgramInput{
				PolicyText: "Do not access other users' accounts. Only test accounts you own; never touch accounts you do not own. CSRF on unauthenticated forms is out of scope. Brute force against unauthenticated endpoints is prohibited.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictVerifyFirst,
			},
		},
		{
			name: "ai agents banned prohibit",
			in: ProgramInput{
				PolicyText: "We prohibit any AI agents from interacting with example.com.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AIAgentsBanned:  true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictNoGo,
			},
		},
		{
			name: "ai agents banned no ai driven testing",
			in: ProgramInput{
				PolicyText: "No AI-driven scanning or testing is permitted.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AIAgentsBanned:  true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictNoGo,
			},
		},
		{
			name: "ai agents banned are forbidden",
			in: ProgramInput{
				PolicyText: "AI agents are forbidden on staging.example.net.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AIAgentsBanned:  true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictNoGo,
			},
		},
		{
			name: "policy no automation explicit ban",
			in: ProgramInput{
				PolicyText: "Please do not run automated scanners against example.com.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: true,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictNoGo,
			},
		},
		{
			name: "policy no automation strictly prohibited",
			in: ProgramInput{
				PolicyText: "Automated tools are strictly prohibited on this program.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: true,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictNoGo,
			},
		},
		{
			name: "policy no automation rate limit above does not false positive",
			in: ProgramInput{
				PolicyText: "Do not run automated scanners above 5 req/s.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: false,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictVerifyFirst,
			},
		},
		{
			name: "policy no automation rate limit exceeding does not false positive",
			in: ProgramInput{
				PolicyText: "Do not use automated tools exceeding 10 req/s.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: false,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictVerifyFirst,
			},
		},
		{
			name: "policy no automation rate limit plus explicit ban still blocks",
			in: ProgramInput{
				PolicyText: "Do not run automated scanners above 5 req/s. Automated scanning is prohibited.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PolicyNoAutomation: true,
				AccountAccess:      AccountUnknown,
				TwoAccountReady:    TwoAccountUnverified,
				Verdict:            VerdictNoGo,
			},
		},
		{
			name: "negative trap scanner output and rate limit do not false positive",
			in: ProgramInput{
				PolicyText: "Scanner output and scanner-generated reports without a PoC are not accepted. Automated scanning tools must be limited to 5 req/s.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictVerifyFirst,
			},
		},
		{
			name: "temporary pause via policy text",
			in: ProgramInput{
				PolicyText: "We have temporarily paused our program while migrating example.com.",
			},
			want: Assessment{
				PolicyKnown:          true,
				TemporaryBountyPause: true,
				AccountAccess:        AccountUnknown,
				TwoAccountReady:      TwoAccountUnverified,
				Verdict:              VerdictNoGo,
			},
		},
		{
			name: "temporary pause via low bounty cap",
			in: ProgramInput{
				OffersBounty: true,
				TableKnown:   true,
				TopTableUSD:  100,
				PolicyText:   "Create your own test accounts on example.com.",
			},
			want: Assessment{
				PolicyKnown:          true,
				TemporaryBountyPause: true,
				SelfSignupMentioned:  true,
				AccountAccess:        AccountSelfSignup,
				TwoAccountReady:      TwoAccountLikely,
				Verdict:              VerdictNoGo,
			},
		},
		{
			name: "bounty cap above 100 is not temporary pause",
			in: ProgramInput{
				OffersBounty: true,
				TableKnown:   true,
				TopTableUSD:  101,
				PolicyText:   "Create your own test accounts on example.com.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountSelfSignup,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "self signup with platform email alias bugcrowdninja is not a barrier",
			in: ProgramInput{
				Platform:   "bugcrowd",
				PolicyText: "Please sign up with your @bugcrowdninja.com email address.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountSelfSignup,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "self signup with platform email alias wearehackerone",
			in: ProgramInput{
				Platform:   "hackerone",
				PolicyText: "Register using your @wearehackerone.com email to test example.com.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountSelfSignup,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "self signup with platform email alias intigriti",
			in: ProgramInput{
				Platform:   "intigriti",
				PolicyText: "Sign up using your @intigriti.me alias on example.net.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountSelfSignup,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "self signup with platform email alias yeswehack",
			in: ProgramInput{
				Platform:   "yeswehack",
				PolicyText: "Register with your @yeswehack.ninja email address.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountSelfSignup,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "phone or otp required",
			in: ProgramInput{
				PolicyText: "SMS verification is required when registering an account on example.com.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PhoneOrOTPRequired: true,
				AccountAccess:      AccountPhoneOrOTP,
				TwoAccountReady:    TwoAccountBlocked,
				Verdict:            VerdictLowPriority,
			},
		},
		{
			name: "sms otp verification is required",
			in: ProgramInput{
				PolicyText: "SMS OTP verification is required to sign up on example.com.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PhoneOrOTPRequired: true,
				AccountAccess:      AccountPhoneOrOTP,
				TwoAccountReady:    TwoAccountBlocked,
				Verdict:            VerdictLowPriority,
			},
		},
		{
			name: "telegram mini app required",
			in: ProgramInput{
				PolicyText: "Testing requires our Telegram mini app; signing up with your Telegram account is needed.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PhoneOrOTPRequired: true,
				AccountAccess:      AccountPhoneOrOTP,
				TwoAccountReady:    TwoAccountBlocked,
				Verdict:            VerdictLowPriority,
			},
		},
		{
			name: "manual coupon via text",
			in: ProgramInput{
				PolicyText: "Email security@example.com for a coupon to unlock pro features.",
			},
			want: Assessment{
				PolicyKnown:           true,
				ManualCouponOrRequest: true,
				AccountAccess:         AccountCouponOrRequest,
				TwoAccountReady:       TwoAccountBlocked,
				Verdict:               VerdictLowPriority,
			},
		},
		{
			name: "manual coupon via claim wording",
			in: ProgramInput{
				PolicyText: "Claim your coupon through the program page before testing billing.",
			},
			want: Assessment{
				PolicyKnown:           true,
				ManualCouponOrRequest: true,
				AccountAccess:         AccountCouponOrRequest,
				TwoAccountReady:       TwoAccountBlocked,
				Verdict:               VerdictLowPriority,
			},
		},
		{
			name: "negative trap manual coupon does not cross sentence boundary",
			in: ProgramInput{
				PolicyText: "Contact support@example.com with questions. Thanks for a trial run.",
			},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountUnknown,
				TwoAccountReady: TwoAccountUnverified,
				Verdict:         VerdictVerifyFirst,
			},
		},
		{
			name: "manual coupon via offered creds without held accounts",
			in: ProgramInput{
				OfferedCreds:     true,
				HeldCredAccounts: 0,
				PolicyText:       "Register a new account or wait for staff.",
			},
			want: Assessment{
				PolicyKnown:           true,
				SelfSignupMentioned:   true,
				ManualCouponOrRequest: true,
				AccountAccess:         AccountCouponOrRequest,
				TwoAccountReady:       TwoAccountBlocked,
				Verdict:               VerdictLowPriority,
			},
		},
		{
			name: "paid plan required",
			in: ProgramInput{
				PolicyText: "A paid subscription is required to access the workspace.",
			},
			want: Assessment{
				PolicyKnown:      true,
				PaidPlanRequired: true,
				AccountAccess:    AccountPaidOnly,
				TwoAccountReady:  TwoAccountBlocked,
				Verdict:          VerdictLowPriority,
			},
		},
		{
			name: "sandbox docs with unknown account is verify_first and not ready",
			in: ProgramInput{
				PolicyText: "OpenAPI and Swagger documentation live at docs.example.com.",
			},
			want: Assessment{
				PolicyKnown:      true,
				SandboxOrAPIDocs: true,
				AccountAccess:    AccountUnknown,
				TwoAccountReady:  TwoAccountUnverified,
				Verdict:          VerdictVerifyFirst,
				Ready:            false,
			},
		},
		{
			name: "held single with self signup and no barriers is likely and go",
			in: ProgramInput{
				HeldCredAccounts: 1,
				PolicyText:       "You may create a second test account via open registration.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountHeldSingle,
				TwoAccountReady:     TwoAccountLikely,
				Verdict:             VerdictGo,
				Ready:               true,
			},
		},
		{
			name: "held single with phone required stays unverified and verify_first",
			in: ProgramInput{
				HeldCredAccounts: 1,
				PolicyText:       "Open registration requires phone number required verification.",
			},
			want: Assessment{
				PolicyKnown:         true,
				SelfSignupMentioned: true,
				PhoneOrOTPRequired:  true,
				AccountAccess:       AccountHeldSingle,
				TwoAccountReady:     TwoAccountUnverified,
				Verdict:             VerdictVerifyFirst,
			},
		},
		{
			name: "held single with sandbox scope is go via sandbox rule",
			in: ProgramInput{
				HeldCredAccounts:     1,
				HasSandboxOrAPIScope: true,
			},
			want: Assessment{
				PolicyKnown:      true,
				SandboxOrAPIDocs: true,
				AccountAccess:    AccountHeldSingle,
				TwoAccountReady:  TwoAccountUnverified,
				Verdict:          VerdictGo,
				Ready:            true,
			},
		},
		{
			name: "fortress downgrades held multi to low_priority",
			in: ProgramInput{
				HeldCredAccounts: 2,
				Fortress:         true,
			},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountHeldMulti,
				TwoAccountReady: TwoAccountConfirmed,
				Verdict:         VerdictLowPriority,
				Ready:           false,
			},
		},
		{
			name: "hard req unmet forces no_go over held multi",
			in: ProgramInput{
				HeldCredAccounts: 2,
				HardReqUnmet:     true,
			},
			want: Assessment{
				PolicyKnown:     true,
				AccountAccess:   AccountHeldMulti,
				TwoAccountReady: TwoAccountConfirmed,
				Verdict:         VerdictNoGo,
				Ready:           false,
			},
		},
		{
			name: "account access precedence auth_banned beats held_multi",
			in: ProgramInput{
				HeldCredAccounts: 3,
				PolicyText:       "Authenticated testing is prohibited.",
			},
			want: Assessment{
				PolicyKnown:       true,
				AuthTestingBanned: true,
				AccountAccess:     AccountAuthBanned,
				TwoAccountReady:   TwoAccountBlocked,
				Verdict:           VerdictNoGo,
			},
		},
		{
			name: "account access precedence coupon beats phone and paid and self_signup",
			in: ProgramInput{
				PolicyText: "Request test credentials from support. Phone number is required. Paid plan is required. Open registration is also listed.",
			},
			want: Assessment{
				PolicyKnown:           true,
				ManualCouponOrRequest: true,
				PhoneOrOTPRequired:    true,
				PaidPlanRequired:      true,
				SelfSignupMentioned:   true,
				AccountAccess:         AccountCouponOrRequest,
				TwoAccountReady:       TwoAccountBlocked,
				Verdict:               VerdictLowPriority,
			},
		},
		{
			name: "account access precedence phone beats paid and self_signup",
			in: ProgramInput{
				PolicyText: "Use your own personal phone number for SMS. Must purchase a subscription. Self-register at app.example.com.",
			},
			want: Assessment{
				PolicyKnown:         true,
				PhoneOrOTPRequired:  true,
				PaidPlanRequired:    true,
				SelfSignupMentioned: true,
				AccountAccess:       AccountPhoneOrOTP,
				TwoAccountReady:     TwoAccountBlocked,
				Verdict:             VerdictLowPriority,
			},
		},
		{
			name: "whatsapp account counts as phone_or_otp",
			in: ProgramInput{
				PolicyText: "Link your WhatsApp account to receive verification codes.",
			},
			want: Assessment{
				PolicyKnown:        true,
				PhoneOrOTPRequired: true,
				AccountAccess:      AccountPhoneOrOTP,
				TwoAccountReady:    TwoAccountBlocked,
				Verdict:            VerdictLowPriority,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Assess(tc.in)
			if got != tc.want {
				t.Fatalf("Assess(%+v)\n got: %+v\nwant: %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestEffectiveInScope(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name                                                           string
		raw, distinctApexes, wildcardApexes, webEntries, nonWebEntries int
		want                                                           int
	}{
		{"zero raw", 0, 5, 1, 5, 0, 0},
		{"negative raw", -3, 5, 1, 5, 0, 0},
		{"no apexes or nonweb returns raw", 12, 0, 0, 12, 0, 12},
		{"collapses 174 regional gateways across 6 apexes 3 wildcards", 174, 6, 3, 174, 0, 24},
		{"never exceeds raw", 3, 5, 2, 5, 4, 3},
		{"single apex with nonweb entries", 10, 1, 0, 1, 2, 3},
		{"floor is 1 when raw positive", 1, 0, 0, 0, 0, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := EffectiveInScope(tc.raw, tc.distinctApexes, tc.wildcardApexes, tc.webEntries, tc.nonWebEntries)
			if got != tc.want {
				t.Fatalf("EffectiveInScope(%d,%d,%d,%d,%d) = %d, want %d",
					tc.raw, tc.distinctApexes, tc.wildcardApexes, tc.webEntries, tc.nonWebEntries, got, tc.want)
			}
			if tc.raw > 0 && got > tc.raw {
				t.Fatalf("EffectiveInScope returned %d > rawInScope %d", got, tc.raw)
			}
		})
	}
}

func TestIsRegionalShard(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		host        string
		instruction string
		want        bool
	}{
		{"region instruction prefix", "app.example.com", "Region: eu-west-1", true},
		{"regions instruction prefix with leading spaces", "app.example.com", "  Regions: us-east-1, us-west-2", true},
		{"gateway with cloud region", "api-gw.euce1.example.com", "", true},
		{"edge with aws token", "edge.aws.example.net", "", true},
		{"ingress with standard region", "ingress.us-east-1.example.com", "", true},
		{"scf with apse region", "scf-01.apse2.example.org", "", true},
		{"plain gateway without region", "gw.example.com", "", false},
		{"plain api host", "api.example.com", "Production API", false},
		{"mentions region mid sentence", "portal.example.com", "Available in multiple regions: global", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsRegionalShard(tc.host, tc.instruction); got != tc.want {
				t.Fatalf("IsRegionalShard(%q, %q) = %v, want %v", tc.host, tc.instruction, got, tc.want)
			}
		})
	}
}

func TestIsRichBusinessSurface(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"api kind", "API", "example.com", "", true},
		{"graphql subdomain", "url", "graphql.example.com", "", true},
		{"sandbox path", "url", "example.com/sandbox/v1", "", true},
		{"developer portal in instruction", "wildcard", "*.example.net", "https://portal.example.net", true},
		{"substring does not match", "url", "rapid.example.com", "Static marketing", false},
		{"admin console", "url", "admin-console.example.com", "", true},
		{"oauth endpoint", "url", "oauth.example.com", "", true},
		{"regional api shard excluded", "api", "api-gw.eu-central-1.example.com", "", false},
		{"regional instruction excluded", "url", "app.example.com", "Region: us-west-2", false},
		{"static marketing site", "url", "www.example.com", "Marketing pages", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsRichBusinessSurface(tc.kind, tc.value, tc.instruction); got != tc.want {
				t.Fatalf("IsRichBusinessSurface(%q, %q, %q) = %v, want %v", tc.kind, tc.value, tc.instruction, got, tc.want)
			}
		})
	}
}

func TestClassifyHunterReports(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		texts []string
		want  HunterProfile
	}{
		{
			name:  "empty history",
			texts: nil,
			want:  HunterProfile{},
		},
		{
			name: "fewer than 3 valid reports never sets prefers flag",
			texts: []string{
				"IDOR on GET /api/invoices/{id}",
				"BOLA in workspace member export",
			},
			want: HunterProfile{
				ValidCount:           2,
				AuthAccessCount:      2,
				PrefersAuthAccessAPI: false,
			},
		},
		{
			name: "english and chinese mix reaches 50 percent threshold",
			texts: []string{
				"BFLA on admin role update endpoint",
				"垂直越权访问企业管理接口",
				"Reflected XSS on public search page",
				"Open redirect on logout handler",
			},
			want: HunterProfile{
				ValidCount:           4,
				AuthAccessCount:      2,
				PrefersAuthAccessAPI: true,
			},
		},
		{
			name: "below 50 percent does not set prefers flag",
			texts: []string{
				"Account takeover via password reset bypass",
				"Reflected XSS in blog filter",
				"CSS injection in profile preview",
				"Information disclosure in robots.txt",
			},
			want: HunterProfile{
				ValidCount:           4,
				AuthAccessCount:      1,
				PrefersAuthAccessAPI: false,
			},
		},
		{
			name: "matches credentials business flow and chinese bypass keywords",
			texts: []string{
				"Hardcoded credentials in mobile client",
				"Exposed API secret in JS bundle",
				"短信验证码绕过登录",
				"Business logic bypass in coupon redemption",
				"Session fixation after SSO login",
			},
			want: HunterProfile{
				ValidCount:           5,
				AuthAccessCount:      5,
				PrefersAuthAccessAPI: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ClassifyHunterReports(tc.texts)
			if got != tc.want {
				t.Fatalf("ClassifyHunterReports(%v) = %+v, want %+v", tc.texts, got, tc.want)
			}
		})
	}
}
