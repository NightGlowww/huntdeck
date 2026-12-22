package testability

import "testing"

func TestIsInternalOrNonRoutable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		kind  string
		value string
		want  bool
	}{
		// Loopback
		{"ipv4 loopback", "ip", "127.0.0.1", true},
		{"ipv4 loopback url with port", "url", "http://127.0.0.1:8080/health", true},
		{"ipv4 loopback cidr", "cidr", "127.0.0.0/8", true},
		{"ipv6 loopback bare", "ip", "::1", true},
		{"ipv6 loopback url", "url", "https://[::1]:8443/api", true},
		{"ipv4 mapped ipv6 loopback", "url", "http://[::ffff:127.0.0.1]:8080/", true},

		// RFC1918 / IPv6 ULA
		{"rfc1918 10/8 ip", "ip", "10.20.30.40", true},
		{"rfc1918 10/8 cidr", "cidr", "10.20.0.0/16", true},
		{"rfc1918 172.16/12 low", "ip", "172.16.0.1", true},
		{"rfc1918 172.16/12 high", "ip", "172.31.255.254", true},
		{"public adjacent to 172.16/12 low", "ip", "172.15.255.255", false},
		{"public adjacent to 172.16/12 high", "ip", "172.32.0.1", false},
		{"rfc1918 192.168/16 url", "url", "https://192.168.1.10:8443/login", true},
		{"rfc1918 192.168/16 host port", "", "192.168.0.5:9000/status", true},
		{"ipv6 ula fd", "ip", "fd12:3456:789a::1", true},
		{"ipv6 ula fc cidr", "cidr", "fc00::/7", true},

		// Link-local, unspecified, multicast
		{"ipv4 link-local", "ip", "169.254.169.254", true},
		{"ipv6 link-local", "ip", "fe80::1", true},
		{"ipv6 link-local with zone", "url", "http://[fe80::1%25eth0]/", true},
		{"ipv4 unspecified", "ip", "0.0.0.0", true},
		{"ipv6 unspecified", "ip", "::", true},
		{"ipv4 multicast", "ip", "224.0.0.1", true},
		{"ipv6 multicast", "ip", "ff02::1", true},

		// CGNAT, IETF protocol, TEST-NET, benchmark
		{"cgnat low", "ip", "100.64.0.1", true},
		{"cgnat cidr", "cidr", "100.64.0.0/10", true},
		{"public adjacent to cgnat", "ip", "100.128.0.1", false},
		{"ietf protocol assignment", "ip", "192.0.0.1", true},
		{"test-net-1", "ip", "192.0.2.10", true},
		{"test-net-2 cidr", "cidr", "198.51.100.0/24", true},
		{"test-net-3", "ip", "203.0.113.5", true},
		{"ipv6 doc range", "cidr", "2001:db8::/32", true},
		{"ipv6 doc addr", "ip", "2001:db8::42", true},
		{"benchmark low", "ip", "198.18.0.1", true},
		{"benchmark high", "cidr", "198.19.0.0/16", true},
		{"public adjacent to benchmark", "ip", "198.20.0.1", false},

		// Public IPs and CIDRs
		{"public ipv4", "ip", "93.184.216.34", false},
		{"public cidr", "cidr", "8.8.8.0/24", false},
		{"public ipv6", "ip", "2606:2800:220:1:248:1893:25c8:1946", false},

		// Internal hostnames and suffixes
		{"localhost", "domain", "localhost", true},
		{"localhost fqdn", "domain", "LOCALHOST.", true},
		{"localhost subdomain", "url", "http://dev.localhost:3000/cb", true},
		{"internal suffix", "domain", "api.internal", true},
		{"internal wildcard", "wildcard", "*.internal", true},
		{"local suffix", "domain", "printer.local", true},
		{"corp suffix", "domain", "wiki.corp", true},
		{"lan suffix", "domain", "nas.lan", true},
		{"home.arpa suffix", "domain", "router.home.arpa", true},
		{"intranet suffix", "url", "https://hr.intranet/portal", true},
		{"localdomain suffix", "domain", "db.localdomain", true},
		{"priv suffix", "domain", "vault.priv", true},

		// Critical non-false-positives: documentation & test domains
		{"example bare", "domain", "example", false},
		{"foo.example", "domain", "foo.example", false},
		{"acme.example", "domain", "acme.example", false},
		{"example.com", "domain", "example.com", false},
		{"api.example.com", "url", "https://api.example.com/v1", false},
		{"example.net wildcard", "wildcard", "*.example.net", false},
		{"example.org", "domain", "app.example.org", false},
		{"dot test domain", "domain", "staging.test", false},
		{"internal label in public domain", "domain", "internal.example.com", false},
		{"localhost lookalike", "domain", "mylocalhost.example.com", false},
		{"url with ip in path only", "url", "https://example.com/10.0.0.1", false},

		// Non-network kinds skipped
		{"android package ending in local", "android", "com.acme.local", false},
		{"source kind skipped", "source", "https://git.internal/acme/app", false},
		{"empty value", "domain", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsInternalOrNonRoutable(tc.kind, tc.value); got != tc.want {
				t.Fatalf("IsInternalOrNonRoutable(%q, %q) = %v, want %v", tc.kind, tc.value, got, tc.want)
			}
		})
	}
}

func TestIsThirdPartyStoreOrRepoHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		kind  string
		value string
		want  bool
	}{
		{"google play url", "url", "https://play.google.com/store/apps/details?id=com.acme.app", true},
		{"app store url", "url", "https://apps.apple.com/us/app/example/id123456", true},
		{"itunes store", "domain", "itunes.apple.com", true},
		{"testflight", "url", "https://testflight.apple.com/join/abc", true},
		{"chrome web store legacy", "url", "https://chrome.google.com/webstore/detail/abc", true},
		{"chrome web store", "url", "https://chromewebstore.google.com/detail/abc", true},
		{"edge addons", "url", "https://microsoftedge.microsoft.com/addons/detail/abc", true},
		{"firefox addons", "url", "https://addons.mozilla.org/en-US/firefox/addon/acme/", true},
		{"opera addons", "url", "https://addons.opera.com/en/extensions/details/acme/", true},
		{"vscode marketplace", "url", "https://marketplace.visualstudio.com/items?itemName=acme.ext", true},
		{"github url", "url", "https://github.com/acme/repo", true},
		{"github wildcard", "wildcard", "*.github.com", true},
		{"github subdomain", "domain", "RAW.GITHUB.COM.", true},
		{"gitlab", "url", "https://gitlab.com/acme/repo", true},
		{"bitbucket", "url", "https://bitbucket.org/acme/repo", true},
		{"npmjs", "url", "https://www.npmjs.com/package/acme", true},
		{"pypi", "url", "https://pypi.org/project/acme/", true},
		{"rubygems", "url", "https://rubygems.org/gems/acme", true},
		{"crates.io", "url", "https://crates.io/crates/acme", true},
		{"packagist", "url", "https://packagist.org/packages/acme/pkg", true},
		{"docker hub", "url", "https://hub.docker.com/r/acme/app", true},
		{"docker.io", "domain", "registry-1.docker.io", true},
		{"sourceforge", "url", "https://sourceforge.net/projects/acme/", true},
		{"huggingface", "url", "https://huggingface.co/acme/model", true},
		{"figma", "url", "https://www.figma.com/community/plugin/123", true},
		{"linktr.ee", "url", "https://linktr.ee/acme", true},

		// Empty kind only classifies http/https URLs
		{"empty kind https url", "", "https://github.com/acme/repo", true},
		{"empty kind http url", "", "http://play.google.com/store", true},
		{"empty kind bare domain not classified", "", "github.com", false},

		// Uppercase kind normalized
		{"uppercase URL kind", "URL", "https://github.com/acme/repo", true},
		{"uppercase WILDCARD kind", "WILDCARD", "*.npmjs.com", true},

		// Non-web kinds always false
		{"source kind with github url", "source", "https://github.com/acme/repo", false},
		{"android kind with play url", "android", "https://play.google.com/store/apps/details?id=com.acme", false},
		{"ios kind with app store url", "ios", "https://apps.apple.com/app/id1", false},
		{"hardware kind", "hardware", "https://github.com/acme/fw", false},
		{"smart_contract kind", "smart_contract", "https://github.com/acme/contracts", false},
		{"api kind excluded by contract", "api", "https://github.com/acme/api", false},

		// Lookalikes and normal hosts
		{"lookalike suffix", "url", "https://notgithub.com/acme", false},
		{"normal target host", "url", "https://app.example.com", false},
		{"target domain containing github label", "domain", "github.example.com", false},
		{"paas host is not store or repo", "domain", "app.vercel.app", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsThirdPartyStoreOrRepoHost(tc.kind, tc.value); got != tc.want {
				t.Fatalf("IsThirdPartyStoreOrRepoHost(%q, %q) = %v, want %v", tc.kind, tc.value, got, tc.want)
			}
		})
	}
}

func TestIsSharedMultiTenantApex(t *testing.T) {
	t.Parallel()

	cases := []struct {
		host string
		want bool
	}{
		// Includes store/repo hosts
		{"github.com", true},
		{"play.google.com", true},
		{"sub.huggingface.co", true},
		{"linktr.ee", true},

		// Cloud / PaaS / CDN / SaaS multi-tenant apexes
		{"s3.amazonaws.com", true},
		{"d1234.cloudfront.net", true},
		{"acme.azurewebsites.net", true},
		{"acme.azureedge.net", true},
		{"blob.core.windows.net", true},
		{"portal.azure.com", true},
		{"acme.trafficmanager.net", true},
		{"acme.herokuapp.com", true},
		{"acme.herokudns.com", true},
		{"acme.vercel.app", true},
		{"*.netlify.app", true},
		{"https://acme.pages.dev/login", true},
		{"acme.workers.dev", true},
		{"pub.r2.dev", true},
		{"acme.fly.dev", true},
		{"acme.onrender.com", true},
		{"acme.railway.app", true},
		{"acme.appspot.com", true},
		{"acme.run.app", true},
		{"us-central1-acme.cloudfunctions.net", true},
		{"acme.web.app", true},
		{"acme.firebaseapp.com", true},
		{"acme.github.io", true},
		{"acme.gitlab.io", true},
		{"acme.zendesk.com", true},
		{"acme.freshdesk.com", true},
		{"acme.myshopify.com", true},
		{"acme.force.com", true},
		{"acme.salesforce.com", true},
		{"acme.notion.site", true},

		// First-party / non-shared hosts
		{"example.com", false},
		{"acme.example.net", false},
		{"notvercel.app", false},
		{"amazonaws.example.com", false},
		{"", false},
	}

	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			t.Parallel()
			if got := IsSharedMultiTenantApex(tc.host); got != tc.want {
				t.Fatalf("IsSharedMultiTenantApex(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestIsRegionalShardV6(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		host        string
		instruction string
		want        bool
	}{
		{"oos cloud region", "oos.eu-west-2.example.com", "", true},
		{"s3 cloud region", "s3.us-east-1.example.com", "", true},
		{"app with ap-northeast-1", "app.ap-northeast-1.example.com", "", true},
		{"il-central-1 root label", "il-central-1.example.com", "", true},
		{"cn-northwest-1 url", "https://api.cn-northwest-1.example.net:8443/v1", "", true},
		{"infra prefix oss with region", "oss-01.ap.example.com", "", true},
		{"infra prefix cdn with eu", "cdn2.eu.example.com", "", true},
		{"infra prefix relay with us-", "relay.us-prod.example.com", "", true},
		{"infra prefix turn with me.", "turn.me.example.org", "", true},

		// Normal hosts must stay false
		{"api host", "api.example.com", "", false},
		{"eu host", "eu.example.com", "", false},
		{"auth host", "auth.example.com", "", false},
		{"us host", "us.example.com", "", false},
		{"cdn without region", "cdn.example.com", "", false},
		{"edge europe full word", "edge.europe.example.com", "", false},
		{"hyphenated prefix before region", "my-eu-west-1.example.com", "", false},
		{"region zero invalid", "app.us-east-0.example.com", "", false},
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

func TestIsRichBusinessSurfaceV6Exclusions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		kind        string
		value       string
		instruction string
		want        bool
	}{
		{"internal api hostname excluded", "url", "https://api.internal/v1", "", false},
		{"rfc1918 api kind excluded", "api", "10.0.0.5", "", false},
		{"localhost admin excluded", "url", "http://localhost:3000/admin", "", false},
		{"github api repo excluded", "url", "https://github.com/acme/api-portal", "", false},
		{"play store url with app token excluded", "url", "https://play.google.com/store/apps/details?id=com.acme.portal", "", false},
		{"oos regional api excluded", "url", "https://oos.eu-west-2.example.com/api", "", false},
		{"source kind github still rich if keyword matches", "source", "https://github.com/acme/api-portal", "", true},
		{"public example api stays rich", "url", "https://api.example.com/v1", "", true},
		{"public example sandbox stays rich", "api", "sandbox.example.net", "", true},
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

func TestAssessVerifyFirstNeverReady(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   ProgramInput
	}{
		{
			name: "sandbox scope without known account",
			in:   ProgramInput{HasSandboxOrAPIScope: true},
		},
		{
			name: "openapi docs without known account",
			in:   ProgramInput{PolicyText: "Swagger and OpenAPI docs are available on docs.example.com."},
		},
		{
			name: "held single account with phone barrier",
			in:   ProgramInput{HeldCredAccounts: 1, PolicyText: "Open registration requires phone number required verification."},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Assess(tc.in)
			if got.Verdict != VerdictVerifyFirst {
				t.Fatalf("Assess(%+v).Verdict = %q, want %q", tc.in, got.Verdict, VerdictVerifyFirst)
			}
			if got.Ready {
				t.Fatalf("Assess(%+v).Ready = true for %q verdict, want false", tc.in, got.Verdict)
			}
		})
	}
}
