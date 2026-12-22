package testability

import (
	"testing"
)

func TestAssessV7CaptchaAndBotBlock(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		in          ProgramInput
		wantCaptcha bool
		wantVerdict string
		wantReady   bool
	}{
		{
			name:        "cloudflare turnstile detected and downgrades self_signup to verify_first",
			in:          ProgramInput{PolicyText: "Login is protected by Cloudflare Turnstile. Self-register at app.example.com."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "turnstile verification detected with platform email flag",
			in:          ProgramInput{PlatformEmailFlag: true, PolicyText: "Signup requires Turnstile verification."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "solve a captcha detected",
			in:          ProgramInput{PlatformEmailFlag: true, PolicyText: "Users must solve a CAPTCHA before creating an account."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "recaptcha is required detected",
			in:          ProgramInput{PolicyText: "reCAPTCHA is required on login."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "hcaptcha enforced detected",
			in:          ProgramInput{PolicyText: "hCaptcha enforced on registration."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "datadome detected",
			in:          ProgramInput{PolicyText: "DataDome protects www.example.com."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "perimeterx detected",
			in:          ProgramInput{PolicyText: "PerimeterX is deployed on checkout."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "bot fight mode detected",
			in:          ProgramInput{PolicyText: "Cloudflare Bot Fight Mode is active."},
			wantCaptcha: true,
			wantVerdict: VerdictVerifyFirst,
			wantReady:   false,
		},
		{
			name:        "held multi creds bypass captcha verify_first downgrade",
			in:          ProgramInput{HeldCredAccounts: 2, PolicyText: "Cloudflare Turnstile protects public login."},
			wantCaptcha: true,
			wantVerdict: VerdictGo,
			wantReady:   true,
		},
		{
			name:        "held single cred with self signup bypasses captcha downgrade",
			in:          ProgramInput{HeldCredAccounts: 1, PolicyText: "Open registration uses reCAPTCHA is required."},
			wantCaptcha: true,
			wantVerdict: VerdictGo,
			wantReady:   true,
		},
		{
			name:        "no_go beats captcha_or_bot_block",
			in:          ProgramInput{PolicyText: "AI agents are prohibited. DataDome is enabled."},
			wantCaptcha: true,
			wantVerdict: VerdictNoGo,
			wantReady:   false,
		},
		{
			name:        "low_priority coupon barrier beats captcha_or_bot_block",
			in:          ProgramInput{PolicyText: "Request test credentials from support. Cloudflare Turnstile is active."},
			wantCaptcha: true,
			wantVerdict: VerdictLowPriority,
			wantReady:   false,
		},
		{
			name:        "low_priority fortress beats captcha_or_bot_block",
			in:          ProgramInput{Fortress: true, PolicyText: "Bot Fight Mode enabled on example.com."},
			wantCaptcha: true,
			wantVerdict: VerdictLowPriority,
			wantReady:   false,
		},
		{
			name:        "negative guard captcha bypass out of scope",
			in:          ProgramInput{PlatformEmailFlag: true, PolicyText: "CAPTCHA bypass is out of scope on example.com."},
			wantCaptcha: false,
			wantVerdict: VerdictGo,
			wantReady:   true,
		},
		{
			name:        "negative guard rate limiting brute force captcha issues",
			in:          ProgramInput{PlatformEmailFlag: true, PolicyText: "Out of scope: rate limiting / brute force / captcha issues."},
			wantCaptcha: false,
			wantVerdict: VerdictGo,
			wantReady:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Assess(tc.in)
			if got.CaptchaOrBotBlock != tc.wantCaptcha {
				t.Fatalf("CaptchaOrBotBlock = %v, want %v (got=%+v)", got.CaptchaOrBotBlock, tc.wantCaptcha, got)
			}
			if got.Verdict != tc.wantVerdict {
				t.Fatalf("Verdict = %q, want %q (got=%+v)", got.Verdict, tc.wantVerdict, got)
			}
			if got.Ready != tc.wantReady {
				t.Fatalf("Ready = %v, want %v (got=%+v)", got.Ready, tc.wantReady, got)
			}
		})
	}
}

func TestAssessV7SelfSignupAndGuards(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name              string
		in                ProgramInput
		wantSelfSignup    bool
		wantAccountAccess string
		wantVerdict       string
		wantPolicyKnown   bool
	}{
		{
			name:              "platform email flag alone enables self signup and policy known",
			in:                ProgramInput{PlatformEmailFlag: true},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "self-service account registration",
			in:                ProgramInput{PolicyText: "Use self-service account registration on app.example.com."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "register via url",
			in:                ProgramInput{PolicyText: "Please register via https://app.example.com/signup."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "sign up on url",
			in:                ProgramInput{PolicyText: "You can sign up on https://portal.example.net/register."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "free trial account",
			in:                ProgramInput{PolicyText: "Create a free-trial account to test workspace features."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "sign up with arbitrary domain alias",
			in:                ProgramInput{PolicyText: "Sign up with your researcher@acme.example address."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "bare wearehackerone alias",
			in:                ProgramInput{PolicyText: "Only @wearehackerone.com addresses are eligible."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountSelfSignup,
			wantVerdict:       VerdictGo,
			wantPolicyKnown:   true,
		},
		{
			name:              "negated do not create an account",
			in:                ProgramInput{PolicyText: "Please do not create an account on example.com."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "negated must not attempt to register",
			in:                ProgramInput{PolicyText: "Researchers must not attempt to register a new account."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "negated cannot try to self-register",
			in:                ProgramInput{PolicyText: "External testers cannot try to self-register."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "negated no open registration",
			in:                ProgramInput{PolicyText: "There is no open registration for this service."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "bare email alias ignored when preceded by do not email",
			in:                ProgramInput{PolicyText: "Do not email ops@wearehackerone.com directly."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "bare email alias ignored when preceded by contact",
			in:                ProgramInput{PolicyText: "Contact triage@bugcrowdninja.com for questions."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "bare email alias ignored when preceded by reach out to",
			in:                ProgramInput{PolicyText: "Reach out to the team at help@intigriti.me for scope help."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountUnknown,
			wantVerdict:       VerdictVerifyFirst,
			wantPolicyKnown:   true,
		},
		{
			name:              "barriers still beat platform email flag",
			in:                ProgramInput{PlatformEmailFlag: true, PolicyText: "SMS verification is required to activate."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountPhoneOrOTP,
			wantVerdict:       VerdictLowPriority,
			wantPolicyKnown:   true,
		},
		{
			name:              "coupon barrier still beats self signup",
			in:                ProgramInput{PlatformEmailFlag: true, PolicyText: "Email security@example.com for a coupon."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountCouponOrRequest,
			wantVerdict:       VerdictLowPriority,
			wantPolicyKnown:   true,
		},
		{
			name:              "paid plan barrier still beats self signup",
			in:                ProgramInput{PolicyText: "Self-register at app.example.com. Paid plan is required."},
			wantSelfSignup:    true,
			wantAccountAccess: AccountPaidOnly,
			wantVerdict:       VerdictLowPriority,
			wantPolicyKnown:   true,
		},
		{
			name:              "auth testing banned still suppresses platform email flag",
			in:                ProgramInput{PlatformEmailFlag: true, PolicyText: "Authenticated testing is prohibited."},
			wantSelfSignup:    false,
			wantAccountAccess: AccountAuthBanned,
			wantVerdict:       VerdictNoGo,
			wantPolicyKnown:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Assess(tc.in)
			if got.SelfSignupMentioned != tc.wantSelfSignup {
				t.Fatalf("SelfSignupMentioned = %v, want %v (got=%+v)", got.SelfSignupMentioned, tc.wantSelfSignup, got)
			}
			if got.AccountAccess != tc.wantAccountAccess {
				t.Fatalf("AccountAccess = %q, want %q (got=%+v)", got.AccountAccess, tc.wantAccountAccess, got)
			}
			if got.Verdict != tc.wantVerdict {
				t.Fatalf("Verdict = %q, want %q (got=%+v)", got.Verdict, tc.wantVerdict, got)
			}
			if got.PolicyKnown != tc.wantPolicyKnown {
				t.Fatalf("PolicyKnown = %v, want %v (got=%+v)", got.PolicyKnown, tc.wantPolicyKnown, got)
			}
		})
	}
}

func TestIsStaticOrContentURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		kind  string
		value string
		want  bool
	}{
		{"blog path", "url", "https://example.com/blog/post", true},
		{"bare domain with blog path", "url", "example.com/blog/post", true},
		{"empty kind with careers path", "", "https://example.com/careers/", true},
		{"privacy policy", "url", "https://example.com/privacy-policy", true},
		{"terms of service", "url", "https://example.com/terms-of-service?lang=en", true},
		{"about us", "url", "https://example.com/about-us", true},
		{"wp-content asset", "url", "https://example.com/wp-content/uploads/banner.webp", true},
		{"static extension pdf", "url", "https://example.com/docs/whitepaper.pdf?v=2", true},
		{"static extension tar.gz", "url", "https://example.com/downloads/release.tar.gz", true},
		{"static extension xpi on downloads host", "url", "https://downloads.example.com/ext/latest.xpi", true},
		{"static extension xpi on api host", "url", "https://api.example.com/ext/latest.xpi", true},
		{"static extension crx", "url", "https://example.com/ext/browser.crx", true},
		{"static extension dmg", "url", "https://example.com/releases/app.dmg", true},
		{"static extension exe", "url", "https://example.com/releases/setup.exe", true},
		{"static extension msi", "url", "https://example.com/releases/setup.msi", true},
		{"static extension pkg", "url", "https://example.com/releases/setup.pkg", true},
		{"static extension deb", "url", "https://example.com/releases/setup.deb", true},
		{"static extension rpm", "url", "https://example.com/releases/setup.rpm", true},
		{"browser download path", "url", "https://example.com/browser/download/", true},
		{"download linux path", "url", "https://example.com/download/linux/", true},
		{"download macos path", "url", "https://example.com/download/macos/", true},
		{"download windows path", "url", "https://example.com/download/windows/", true},
		{"download app path not rescued by app word", "url", "https://example.com/download/app/", true},
		{"app host with blog path is static", "url", "https://app.example.com/blog/post", true},
		{"app host with privacy path is static", "url", "https://app.example.com/privacy", true},
		{"downloads subdomain", "domain", "downloads.example.com", true},
		{"dl subdomain", "domain", "dl.example.com", true},
		{"releases subdomain", "domain", "releases.example.com", true},
		{"blog subdomain", "domain", "blog.example.com", true},
		{"news wildcard", "wildcard", "*.news.example.com", true},
		{"status subdomain", "domain", "status.example.net", true},
		{"jobs subdomain", "url", "https://jobs.example.com", true},

		// Explicit API endpoints override static path/host keywords (except binary extensions)
		{"api host with v1 blog path", "url", "https://api.example.com/v1/blog", false},
		{"api v2 downloads path", "url", "https://example.com/api/v2/downloads", false},
		{"query string keywords do not trigger static", "url", "https://app.example.com/dashboard?ref=blog&mode=static&file=a.pdf", false},
		{"query string only path not flagged", "url", "https://example.com?redirect=/blog", false},
		{"plain marketing root not flagged", "url", "https://www.example.com/", false},

		// API kind follows the same binary-extension, API-token, and static-host/path rules
		{"api kind binary extension xpi", "api", "https://api.example.com/ext/addon.xpi", true},
		{"api kind downloads host releases path", "api", "https://downloads.example.com/releases/latest", true},
		{"api kind blog host news path", "api", "https://blog.example.com/news", true},
		{"api kind api host root", "api", "https://api.example.com", false},
		{"api kind api host v1 downloads", "api", "https://api.example.com/v1/downloads", false},
		{"api kind portal graphql path", "api", "https://portal.example.com/graphql", false},

		// Non-web kinds never flagged
		{"android kind excluded", "android", "com.example.blog", false},
		{"ios kind excluded", "ios", "com.example.news", false},
		{"source kind excluded", "source", "https://example.com/blog", false},
		{"cidr kind excluded", "cidr", "10.0.0.0/24", false},
		{"ip kind excluded", "ip", "93.184.216.34", false},
		{"hardware kind excluded", "hardware", "blog.example.com", false},
		{"smart_contract kind excluded", "smart_contract", "https://example.com/static/c.pdf", false},
		{"empty kind cidr excluded", "", "192.0.2.0/24", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsStaticOrContentURL(tc.kind, tc.value); got != tc.want {
				t.Fatalf("IsStaticOrContentURL(%q, %q) = %v, want %v", tc.kind, tc.value, got, tc.want)
			}
		})
	}
}

func TestIsStagingOrTestnetTarget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"staging subdomain", "url", "https://staging.example.com/api", "", true},
		{"stage prefix", "domain", "api-stage.example.net", "", true},
		{"stg wildcard", "wildcard", "*.stg.example.com", "", true},
		{"testnet subdomain", "url", "https://testnet.acme.example", "", true},
		{"devnet subdomain", "domain", "rpc.devnet.example.com", "", true},
		{"uat subdomain", "url", "https://uat.example.com", "", true},
		{"preprod hyphenated", "domain", "portal-preprod.example.com", "", true},
		{"nonprod subdomain", "domain", "nonprod.example.com", "", true},
		{"sandbox subdomain", "url", "https://sandbox.example.com", "", true},
		{"test subdomain with 3 labels", "domain", "test.acme.example", "", true},
		{"test subdomain url", "url", "https://test.app.example.com/login", "", true},
		{"staging-only instruction", "url", "https://app.example.com", "Staging-only target", true},
		{"testnet only instruction", "url", "https://node.example.com", "Use testnet only", true},
		{"test environment only instruction", "url", "https://app.example.com", "Test environment only", true},
		{"non-production only instruction", "url", "https://app.example.com", "non-production only", true},
		{"capped at low instruction", "url", "https://app.example.com", "Findings are capped at Low", true},

		// Negative guards
		{"dot test TLD does not match", "domain", "acme.test", "", false},
		{"two label test domain does not match", "domain", "test.example", "", false},
		{"contest substring does not match", "domain", "contest.example.com", "", false},
		{"backstage substring does not match", "domain", "backstage.example.com", "", false},
		{"production host", "url", "https://api.example.com/v1", "", false},
		{"source kind skipped", "source", "https://staging.example.com/repo", "staging-only", false},
		{"hardware kind skipped", "hardware", "staging.example.com", "capped at low", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsStagingOrTestnetTarget(tc.kind, tc.value, tc.instruction); got != tc.want {
				t.Fatalf("IsStagingOrTestnetTarget(%q, %q, %q) = %v, want %v", tc.kind, tc.value, tc.instruction, got, tc.want)
			}
		})
	}
}

func TestIsWebSocketOnly(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"wss scheme", "url", "wss://ws.example.com/feed", "", true},
		{"ws scheme uppercase", "url", "WS://stream.example.com/events", "", true},
		{"ws subdomain bare", "domain", "ws.example.com", "", true},
		{"wss subdomain bare", "domain", "wss.example.net", "", true},
		{"websocket-only instruction", "url", "https://stream.example.com", "WebSocket-only endpoint", true},
		{"websocket only instruction", "url", "https://stream.example.com", "This host is websocket only", true},

		// Negative guards
		{"ws host with api label", "domain", "ws.api.example.com", "", false},
		{"ws host with http scheme", "url", "http://ws.example.com/health", "", false},
		{"ws host with rest api instruction", "domain", "ws.example.com", "Serves REST API and streams", false},
		{"ws host with graphql instruction", "domain", "ws.example.com", "GraphQL subscriptions", false},
		{"regular api url", "url", "https://api.example.com/v1", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsWebSocketOnly(tc.kind, tc.value, tc.instruction); got != tc.want {
				t.Fatalf("IsWebSocketOnly(%q, %q, %q) = %v, want %v", tc.kind, tc.value, tc.instruction, got, tc.want)
			}
		})
	}
}

func TestIsHTTPWebOrAPISurfaceAndRichSurfaceV7(t *testing.T) {
	t.Parallel()

	httpCases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"wildcard public", "wildcard", "*.example.com", "", true},
		{"domain public", "domain", "app.example.com", "", true},
		{"url public", "url", "https://api.example.com/v1", "", true},
		{"api kind public", "api", "api.example.net", "", true},
		{"api kind api host root", "api", "https://api.example.com", "", true},
		{"api kind api host v1 downloads", "api", "https://api.example.com/v1/downloads", "", true},
		{"api kind portal graphql path", "api", "https://portal.example.com/graphql", "", true},
		{"api kind binary extension xpi excluded", "api", "https://api.example.com/ext/addon.xpi", "", false},
		{"api kind downloads host releases path excluded", "api", "https://downloads.example.com/releases/latest", "", false},
		{"api host with blog path stays http api", "url", "https://api.example.com/v1/blog", "", true},
		{"internal excluded", "url", "https://api.internal/v1", "", false},
		{"third party store excluded", "url", "https://github.com/acme/repo", "", false},
		{"static blog excluded", "url", "https://example.com/blog/post", "", false},
		{"websocket excluded", "url", "wss://ws.example.com/feed", "", false},
		{"android kind excluded", "android", "com.acme.app", "", false},
		{"source kind excluded", "source", "https://example.com/repo", "", false},
		{"empty kind excluded", "", "https://api.example.com", "", false},
	}

	for _, tc := range httpCases {
		t.Run("http/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsHTTPWebOrAPISurface(tc.kind, tc.value, tc.instruction); got != tc.want {
				t.Fatalf("IsHTTPWebOrAPISurface(%q, %q, %q) = %v, want %v", tc.kind, tc.value, tc.instruction, got, tc.want)
			}
		})
	}

	richCases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"staging no longer rich by itself", "domain", "staging.example.com", "", false},
		{"uat no longer rich by itself", "domain", "uat.example.com", "", false},
		{"dev no longer rich by itself", "domain", "dev.example.com", "", false},
		{"sandbox still rich", "domain", "sandbox.example.com", "", true},
		{"api still rich", "domain", "api.example.com", "", true},
		{"static blog excluded from rich even with portal instruction", "url", "https://example.com/blog/post", "portal", false},
		{"websocket excluded from rich even with api kind", "api", "wss://ws.example.com/feed", "", false},
		{"api kind api host root is rich", "api", "https://api.example.com", "", true},
		{"api kind api host v1 downloads is rich", "api", "https://api.example.com/v1/downloads", "", true},
		{"api kind portal graphql path is rich", "api", "https://portal.example.com/graphql", "", true},
		{"api kind binary extension xpi excluded from rich", "api", "https://api.example.com/ext/addon.xpi", "", false},
		{"api kind downloads host releases path excluded from rich", "api", "https://downloads.example.com/releases/latest", "", false},
	}

	for _, tc := range richCases {
		t.Run("rich/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsRichBusinessSurface(tc.kind, tc.value, tc.instruction); got != tc.want {
				t.Fatalf("IsRichBusinessSurface(%q, %q, %q) = %v, want %v", tc.kind, tc.value, tc.instruction, got, tc.want)
			}
		})
	}
}
