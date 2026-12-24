package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func source(env map[string]string, files map[string]string) Source {
	return Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, fs.ErrNotExist
		},
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen != DefaultListen || cfg.DataDir != DefaultDataDir || cfg.LogFormat != "text" || cfg.LogLevel != slog.LevelInfo ||
		cfg.Timezone != "America/New_York" || cfg.ChromeTimezone != "America/New_York" || !cfg.ExchangeRates {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if cfg.DBPath() != "/data/huntdeck.db" || cfg.BackupDir() != "/data/backups" {
		t.Errorf("paths: %s %s", cfg.DBPath(), cfg.BackupDir())
	}
}

func TestLoadValues(t *testing.T) {
	cfg, err := Load(source(map[string]string{
		"HUNTDECK_LISTEN":            "127.0.0.1:9000",
		"HUNTDECK_DATA_DIR":          "/tmp/hd",
		"HUNTDECK_LOG_LEVEL":         "debug",
		"HUNTDECK_LOG_FORMAT":        "JSON",
		"HUNTDECK_TIMEZONE":          "Australia/Brisbane",
		"HUNTDECK_FEEDBACK_EMAIL":    "hello@example.com",
		"HUNTDECK_CLIENT_IP_HEADER":  "CF-Connecting-IP",
		"HUNTDECK_PUBLIC_URL":        "https://demo.example.com/",
		"HUNTDECK_X_ACCOUNT":         "@huntdeck",
		"HUNTDECK_REPO_URL":          "https://github.com/example/huntdeck/",
		"HUNTDECK_TURNSTILE_SITEKEY": " 1x00000000000000000000BB ",
		"HUNTDECK_EXCHANGE_RATES":    "false",
		"HUNTDECK_LANGUAGE":          "ZH",
		"HUNTDECK_PASSWORD":          "a long enough password",
	}, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9000" || cfg.DataDir != "/tmp/hd" || cfg.LogLevel != slog.LevelDebug || cfg.LogFormat != "json" ||
		cfg.Timezone != "Australia/Brisbane" || cfg.ChromeTimezone != "Australia/Brisbane" || cfg.FeedbackEmail != "hello@example.com" ||
		cfg.ClientIPHeader != "CF-Connecting-IP" || cfg.PublicURL != "https://demo.example.com" || cfg.XAccount != "huntdeck" ||
		cfg.RepoURL != "https://github.com/example/huntdeck" || cfg.TurnstileSitekey != "1x00000000000000000000BB" || cfg.ExchangeRates ||
		cfg.Language != "zh" || cfg.Password.Reveal() != "a long enough password" {
		t.Errorf("unexpected config: %+v", cfg)
	}
}

func TestLoadFromFile(t *testing.T) {
	cfg, err := Load(source(
		map[string]string{"HUNTDECK_DATA_DIR_FILE": "/run/secrets/dir"},
		map[string]string{"/run/secrets/dir": "/srv/huntdeck\n"},
	))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DataDir != "/srv/huntdeck" {
		t.Errorf("DataDir = %q, want trimmed file contents", cfg.DataDir)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		wants []string
	}{
		{"both value and file", map[string]string{"HUNTDECK_LISTEN": ":1", "HUNTDECK_LISTEN_FILE": "/x"}, []string{"both set"}},
		{"missing file", map[string]string{"HUNTDECK_LISTEN_FILE": "/nope"}, []string{`HUNTDECK_LISTEN_FILE: cannot read the configured file`}},
		{"bad listen", map[string]string{"HUNTDECK_LISTEN": "8080"}, []string{"HUNTDECK_LISTEN"}},
		{"empty data dir", map[string]string{"HUNTDECK_DATA_DIR": ""}, []string{"HUNTDECK_DATA_DIR"}},
		{"bad format", map[string]string{"HUNTDECK_LOG_FORMAT": "xml"}, []string{"HUNTDECK_LOG_FORMAT"}},
		{"bad level", map[string]string{"HUNTDECK_LOG_LEVEL": "loud"}, []string{"HUNTDECK_LOG_LEVEL"}},
		{"h1 bad interval", map[string]string{"H1_FULL_INTERVAL": "soon"}, []string{"H1_FULL_INTERVAL"}},
		{"h1 interval too short", map[string]string{"H1_QUICK_INTERVAL": "10s"}, []string{"H1_QUICK_INTERVAL"}},
		{"h1 rate too high", map[string]string{"H1_RATE": "50"}, []string{"H1_RATE"}},
		{"h1 concurrency", map[string]string{"H1_CONCURRENCY": "0"}, []string{"H1_CONCURRENCY"}},
		{"bc public only not bool", map[string]string{"BC_PUBLIC_ONLY": "maybe"}, []string{"BC_PUBLIC_ONLY"}},
		{"client ip header not a header", map[string]string{"HUNTDECK_CLIENT_IP_HEADER": "CF-Connecting-IP: x"}, []string{"HUNTDECK_CLIENT_IP_HEADER"}},
		{"feedback not an address", map[string]string{"HUNTDECK_FEEDBACK_EMAIL": "not an email"}, []string{"HUNTDECK_FEEDBACK_EMAIL"}},
		{"feedback with a name", map[string]string{"HUNTDECK_FEEDBACK_EMAIL": "Us <hello@example.com>"}, []string{"HUNTDECK_FEEDBACK_EMAIL"}},
		{"public url not https", map[string]string{"HUNTDECK_PUBLIC_URL": "http://demo.example.com"}, []string{"HUNTDECK_PUBLIC_URL"}},
		{"public url with a path", map[string]string{"HUNTDECK_PUBLIC_URL": "https://example.com/demo"}, []string{"HUNTDECK_PUBLIC_URL"}},
		{"x account not a handle", map[string]string{"HUNTDECK_X_ACCOUNT": "https://x.com/huntdeck"}, []string{"HUNTDECK_X_ACCOUNT"}},
		{"seed url not https", map[string]string{"HUNTDECK_SEED_URL": "http://example.com/seed.db.gz"}, []string{"HUNTDECK_SEED_URL"}},
		{"seed url not a url", map[string]string{"HUNTDECK_SEED_URL": "seed.db.gz"}, []string{"HUNTDECK_SEED_URL"}},
		{"exchange rates not bool", map[string]string{"HUNTDECK_EXCHANGE_RATES": "maybe"}, []string{"HUNTDECK_EXCHANGE_RATES"}},
		{"turnstile site key with a space", map[string]string{"HUNTDECK_TURNSTILE_SITEKEY": "0x4AAAAAAA key"}, []string{"HUNTDECK_TURNSTILE_SITEKEY"}},
		{"turnstile site key a url", map[string]string{"HUNTDECK_TURNSTILE_SITEKEY": "https://challenges.cloudflare.com/0x4AAAAAAA"}, []string{"HUNTDECK_TURNSTILE_SITEKEY"}},
		{"turnstile site key too short", map[string]string{"HUNTDECK_TURNSTILE_SITEKEY": "0x4AAAAA"}, []string{"HUNTDECK_TURNSTILE_SITEKEY"}},
		{"x account too long", map[string]string{"HUNTDECK_X_ACCOUNT": "a_very_long_handle_name"}, []string{"HUNTDECK_X_ACCOUNT"}},
		{"bc rate too high", map[string]string{"BC_RATE": "10"}, []string{"BC_RATE"}},
		{"it rate", map[string]string{"IT_RATE": "0"}, []string{"IT_RATE"}},
		{"ywh public only not bool", map[string]string{"YWH_PUBLIC_ONLY": "sure"}, []string{"YWH_PUBLIC_ONLY"}},
		{"vb rate too high", map[string]string{"VB_RATE": "10"}, []string{"VB_RATE"}},
		{"vb concurrency", map[string]string{"VB_CONCURRENCY": "9"}, []string{"VB_CONCURRENCY"}},
		{"vb auto join not bool", map[string]string{"VB_AUTO_JOIN": "maybe"}, []string{"VB_AUTO_JOIN"}},
		{"vb public only not bool", map[string]string{"VB_PUBLIC_ONLY": "nope"}, []string{"VB_PUBLIC_ONLY"}},
		{"ih rate too high", map[string]string{"IH_RATE": "10"}, []string{"IH_RATE"}},
		{"ih concurrency", map[string]string{"IH_CONCURRENCY": "9"}, []string{"IH_CONCURRENCY"}},
		{"ih public only not bool", map[string]string{"IH_PUBLIC_ONLY": "nope"}, []string{"IH_PUBLIC_ONLY"}},
		{"gbf rate too high", map[string]string{"GBF_RATE": "10"}, []string{"GBF_RATE"}},
		{"gbf concurrency", map[string]string{"GBF_CONCURRENCY": "9"}, []string{"GBF_CONCURRENCY"}},
		{"gbf public only not bool", map[string]string{"GBF_PUBLIC_ONLY": "nope"}, []string{"GBF_PUBLIC_ONLY"}},
		{"ins rate too high", map[string]string{"INS_RATE": "10"}, []string{"INS_RATE"}},
		{"ins concurrency", map[string]string{"INS_CONCURRENCY": "9"}, []string{"INS_CONCURRENCY"}},
		{"ins interval too short", map[string]string{"INS_QUICK_INTERVAL": "10s"}, []string{"INS_QUICK_INTERVAL"}},
		{"cb rate too high", map[string]string{"CB_RATE": "10"}, []string{"CB_RATE"}},
		{"cb concurrency", map[string]string{"CB_CONCURRENCY": "9"}, []string{"CB_CONCURRENCY"}},
		{"cb interval too short", map[string]string{"CB_QUICK_INTERVAL": "10s"}, []string{"CB_QUICK_INTERVAL"}},
		{"bad proxy", map[string]string{"HUNTDECK_PROXY": "127.0.0.1:8080"}, []string{"HUNTDECK_PROXY"}},
		{"bad time zone", map[string]string{"HUNTDECK_TIMEZONE": "Brisbane"}, []string{"HUNTDECK_TIMEZONE"}},
		{"local time zone", map[string]string{"HUNTDECK_TIMEZONE": "Local"}, []string{"HUNTDECK_TIMEZONE"}},
		{"bad browser time zone", map[string]string{"HUNTDECK_CHROME_TIMEZONE": "New York"}, []string{"HUNTDECK_CHROME_TIMEZONE"}},
		{"short password", map[string]string{"HUNTDECK_PASSWORD": "short"}, []string{"at least 8 characters"}},
		{"language too long", map[string]string{"HUNTDECK_LANGUAGE": "chinese-simplified"}, []string{"HUNTDECK_LANGUAGE"}},
		{"huntmail url without key", map[string]string{"HUNTMAIL_URL": "https://mail.example.workers.dev/0123456789abcdef"}, []string{"HUNTMAIL_URL and HUNTMAIL_API_KEY"}},
		{"huntmail url without base path", map[string]string{"HUNTMAIL_URL": "https://mail.example.workers.dev/", "HUNTMAIL_API_KEY": "k"}, []string{"HUNTMAIL_URL: needs its base path"}},
		{"huntmail url not https", map[string]string{"HUNTMAIL_URL": "http://mail.example.com/0123456789abcdef", "HUNTMAIL_API_KEY": "k"}, []string{"HUNTMAIL_URL: must start with https"}},
		{"huntmail domain", map[string]string{"HUNTMAIL_DOMAINS": "example.com, not a domain"}, []string{"HUNTMAIL_DOMAINS"}},
		{"reports all problems", map[string]string{"HUNTDECK_LOG_FORMAT": "xml", "HUNTDECK_LOG_LEVEL": "loud"}, []string{"HUNTDECK_LOG_FORMAT", "HUNTDECK_LOG_LEVEL"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(source(tt.env, nil))
			if err == nil {
				t.Fatal("expected error")
			}
			for _, want := range tt.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestFileErrorDoesNotLeakContents(t *testing.T) {
	src := source(map[string]string{"HUNTDECK_LISTEN_FILE": "/f"}, nil)
	src.ReadFile = func(string) ([]byte, error) { return nil, errors.New("s3cr3t-value") }
	_, err := Load(src)
	if err == nil || strings.Contains(err.Error(), "s3cr3t-value") {
		t.Fatalf("error should not include the underlying read error: %v", err)
	}
}

func TestHackerOneConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.HackerOne
	if h.Enabled() || h.FullInterval != 6*time.Hour || h.QuickInterval != 15*time.Minute || h.RatePerSecond != 5 || h.Concurrency != 4 || h.AutoAccept {
		t.Errorf("defaults: %+v", h)
	}

	cfg, err = Load(source(map[string]string{
		"H1_USERNAME": "me", "H1_TOKEN_FILE": "/run/secrets/h1", "H1_FULL_INTERVAL": "0",
		"H1_QUICK_INTERVAL": "30m", "H1_RATE": "2.5", "H1_CONCURRENCY": "2", "H1_AUTO_ACCEPT": "true", "HUNTDECK_PROXY": "http://127.0.0.1:8081",
		"HUNTDECK_ALLOWED_HOSTS": " HuntDeck.Tailnet.ts.net, ,lan-box ",
	}, map[string]string{"/run/secrets/h1": "tok-xyz\n"}))
	if err != nil {
		t.Fatal(err)
	}
	h = cfg.HackerOne
	if !h.Enabled() || h.Token.Reveal() != "tok-xyz" || h.FullInterval != 0 || h.QuickInterval != 30*time.Minute ||
		h.RatePerSecond != 2.5 || h.Concurrency != 2 || !h.AutoAccept || cfg.Proxy == nil || cfg.Proxy.Host != "127.0.0.1:8081" {
		t.Errorf("parsed: %+v proxy=%v", h, cfg.Proxy)
	}
	if strings.Join(cfg.AllowedHosts, ",") != "huntdeck.tailnet.ts.net,lan-box" {
		t.Errorf("AllowedHosts = %q", cfg.AllowedHosts)
	}
}

func TestBugcrowdConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Bugcrowd
	if b.Enabled() || b.FullInterval != 6*time.Hour || b.QuickInterval != 30*time.Minute || b.RatePerSecond != 1 || b.Concurrency != 2 {
		t.Errorf("defaults: %+v", b)
	}

	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"public only", map[string]string{"BC_PUBLIC_ONLY": "true"}},
		{"session", map[string]string{"BC_SESSION": "abc"}},
		{"login", map[string]string{"BC_EMAIL": "me@example.com", "BC_PASSWORD": "p#ss$word!", "BC_TOTP_SECRET": "JBSWY3DPEHPK3PXP"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.Bugcrowd.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	cfg, _ = Load(source(map[string]string{"BC_EMAIL": "me@example.com", "BC_PASSWORD": "p#ss$word!"}, nil))
	if cfg.Bugcrowd.Password.Reveal() != "p#ss$word!" {
		t.Errorf("password not kept verbatim")
	}
}

func TestIntigritiAndYesWeHackConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intigriti.Enabled() || cfg.YesWeHack.Enabled() {
		t.Fatal("platforms must be off by default")
	}
	if cfg.YesWeHack.QuickInterval != 30*time.Minute || cfg.Intigriti.RatePerSecond != 2 {
		t.Errorf("defaults: %+v %+v", cfg.YesWeHack, cfg.Intigriti)
	}
	cfg, err = Load(source(map[string]string{
		"IT_TOKEN": "t", "YWH_EMAIL": "me@example.com", "YWH_PASSWORD": "p",
	}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Intigriti.Enabled() || !cfg.YesWeHack.Enabled() {
		t.Errorf("enabled: %+v %+v", cfg.Intigriti, cfg.YesWeHack)
	}
	if y, _ := Load(source(map[string]string{"YWH_PUBLIC_ONLY": "1"}, nil)); !y.YesWeHack.Enabled() {
		t.Error("YWH_PUBLIC_ONLY should enable YesWeHack")
	}
}

func TestVulBoxConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.VulBox
	if v.Enabled() || !v.AutoJoin || v.PublicOnly || v.FullInterval != 6*time.Hour || v.QuickInterval != 30*time.Minute || v.Rate != 1 || v.Concurrency != 2 {
		t.Errorf("defaults: %+v", v)
	}
	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"public only", map[string]string{"VB_PUBLIC_ONLY": "true"}},
		{"session", map[string]string{"VB_SESSION": "tok-abc"}},
		{"login", map[string]string{"VB_ACCOUNT": "hunter@example.com", "VB_PASSWORD": "p#ss$word!", "VB_TOTP_SECRET": "JBSWY3DPEHPK3PXP", "VB_AUTO_JOIN": "false"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.VulBox.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	cfg, err = Load(source(map[string]string{"VB_ACCOUNT": "hunter@example.com", "VB_PASSWORD": "p#ss$word!", "VB_AUTO_JOIN": "false", "VB_RATE": "2.5", "VB_CONCURRENCY": "3"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VulBox.Password.Reveal() != "p#ss$word!" || cfg.VulBox.AutoJoin || cfg.VulBox.Rate != 2.5 || cfg.VulBox.Concurrency != 3 {
		t.Errorf("parsed: %+v", cfg.VulBox)
	}
}

func TestIssueHuntAndGObugfreeConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	ih := cfg.IssueHunt
	if ih.Enabled() || ih.PublicOnly || ih.FullInterval != 6*time.Hour || ih.QuickInterval != 30*time.Minute || ih.Rate != 1.5 || ih.Concurrency != 2 {
		t.Errorf("IssueHunt defaults: %+v", ih)
	}
	gbf := cfg.GObugfree
	if gbf.Enabled() || gbf.PublicOnly || gbf.FullInterval != 6*time.Hour || gbf.QuickInterval != 30*time.Minute || gbf.Rate != 1.5 || gbf.Concurrency != 2 {
		t.Errorf("GObugfree defaults: %+v", gbf)
	}
	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"ih public only", map[string]string{"IH_PUBLIC_ONLY": "true"}},
		{"ih api key", map[string]string{"IH_API_KEY": "ihk_secret_token"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.IssueHunt.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"gbf public only", map[string]string{"GBF_PUBLIC_ONLY": "true"}},
		{"gbf token", map[string]string{"GBF_TOKEN": "tok-abc"}},
		{"gbf login", map[string]string{"GBF_EMAIL": "hunter@example.com", "GBF_PASSWORD": "p#ss$word!", "GBF_TOTP_SECRET": "JBSWY3DPEHPK3PXP"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.GObugfree.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	cfg, err = Load(source(map[string]string{
		"IH_API_KEY": "ihk_tok", "IH_RATE": "2.5", "IH_CONCURRENCY": "3", "IH_FULL_INTERVAL": "12h", "IH_QUICK_INTERVAL": "1h",
		"GBF_EMAIL": "hunter@example.com", "GBF_PASSWORD": "p#ss$word!", "GBF_RATE": "2.0", "GBF_CONCURRENCY": "4",
	}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IssueHunt.APIKey.Reveal() != "ihk_tok" || cfg.IssueHunt.Rate != 2.5 || cfg.IssueHunt.Concurrency != 3 ||
		cfg.IssueHunt.FullInterval != 12*time.Hour || cfg.IssueHunt.QuickInterval != time.Hour {
		t.Errorf("IssueHunt parsed: %+v", cfg.IssueHunt)
	}
	if cfg.GObugfree.Password.Reveal() != "p#ss$word!" || cfg.GObugfree.Rate != 2.0 || cfg.GObugfree.Concurrency != 4 {
		t.Errorf("GObugfree parsed: %+v", cfg.GObugfree)
	}
	if strings.Contains(fmt.Sprintf("%+v", cfg.IssueHunt), "ihk_tok") || strings.Contains(fmt.Sprintf("%+v", cfg.GObugfree), "p#ss$word!") {
		t.Error("secret printed in formatted output")
	}
}

func TestInspectivConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Inspectiv
	if i.Enabled() || i.FullInterval != 6*time.Hour || i.QuickInterval != 30*time.Minute || i.Rate != 1.5 || i.Concurrency != 2 {
		t.Errorf("defaults: %+v", i)
	}
	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"token", map[string]string{"INS_TOKEN": "0123456789abcdef0123456789abcdef01234567"}},
		{"login", map[string]string{"INS_EMAIL": "hunter@example.com", "INS_PASSWORD": "p#ss$word!"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.Inspectiv.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	cfg, err = Load(source(map[string]string{"INS_EMAIL": "hunter@example.com", "INS_PASSWORD": "p#ss$word!", "INS_TOKEN": "Token abcd", "INS_RATE": "2", "INS_CONCURRENCY": "3", "INS_FULL_INTERVAL": "12h"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	i = cfg.Inspectiv
	if i.Password.Reveal() != "p#ss$word!" || i.Token.Reveal() != "Token abcd" || i.Rate != 2 || i.Concurrency != 3 || i.FullInterval != 12*time.Hour {
		t.Errorf("parsed: %+v", i)
	}
	if out := fmt.Sprintf("%+v", i); strings.Contains(out, "p#ss$word!") || strings.Contains(out, "abcd") {
		t.Errorf("secret printed: %s", out)
	}
}

func TestCyberBayConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	cb := cfg.CyberBay
	if cb.Enabled() || cb.FullInterval != 6*time.Hour || cb.QuickInterval != 30*time.Minute || cb.Rate != 1.5 || cb.Concurrency != 2 {
		t.Errorf("defaults: %+v", cb)
	}
	for _, tt := range []struct {
		name string
		env  map[string]string
	}{
		{"token", map[string]string{"CB_TOKEN": "tok-abc"}},
		{"login", map[string]string{"CB_EMAIL": "hunter@example.com", "CB_PASSWORD": "p#ss$word!", "CB_TOTP_SECRET": "JBSWY3DPEHPK3PXP"}},
	} {
		cfg, err := Load(source(tt.env, nil))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !cfg.CyberBay.Enabled() {
			t.Errorf("%s: not enabled", tt.name)
		}
	}
	cfg, err = Load(source(map[string]string{
		"CB_EMAIL": "+86-13800138000", "CB_PASSWORD": "p#ss$word!", "CB_TOTP_SECRET": "JBSWY3DPEHPK3PXP",
		"CB_TOKEN": "Bearer tok-xyz", "CB_RATE": "2", "CB_CONCURRENCY": "3", "CB_FULL_INTERVAL": "12h",
	}, nil))
	if err != nil {
		t.Fatal(err)
	}
	cb = cfg.CyberBay
	if cb.Email != "+86-13800138000" || cb.Password.Reveal() != "p#ss$word!" || cb.TOTPSecret.Reveal() != "JBSWY3DPEHPK3PXP" ||
		cb.Token.Reveal() != "Bearer tok-xyz" || cb.Rate != 2 || cb.Concurrency != 3 || cb.FullInterval != 12*time.Hour {
		t.Errorf("parsed: %+v", cb)
	}
	if out := fmt.Sprintf("%+v", cb); strings.Contains(out, "p#ss$word!") || strings.Contains(out, "tok-xyz") || strings.Contains(out, "JBSWY3DPEHPK3PXP") {
		t.Errorf("secret printed: %s", out)
	}
}

func TestSecretNeverPrints(t *testing.T) {
	s := Secret("tok-xyz")
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "value", s)
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v %s %#v", s, s, s), fmt.Sprintf("%+v", HackerOne{Token: s}), buf.String()} {
		if strings.Contains(out, "tok-xyz") {
			t.Errorf("secret leaked: %s", out)
		}
	}
}

// A read-only copy starts only without anything that would poll or sign
// in, and says which settings to unset.
func TestReadOnly(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want []string // in the error; none: it starts
	}{
		{map[string]string{"HUNTDECK_READ_ONLY": "1"}, nil},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "H1_USERNAME": "u", "H1_TOKEN": "t"}, []string{"H1_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "BC_PUBLIC_ONLY": "1", "HUNTDECK_VNC": "1"}, []string{"BC_*", "HUNTDECK_VNC"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "YWH_PUBLIC_ONLY": "1", "HUNTDECK_PROXY": "http://127.0.0.1:3128"}, []string{"YWH_*", "HUNTDECK_PROXY"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "VB_SESSION": "tok"}, []string{"VB_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "IH_PUBLIC_ONLY": "1"}, []string{"IH_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "IH_API_KEY": "ihk_tok"}, []string{"IH_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "GBF_PUBLIC_ONLY": "1"}, []string{"GBF_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "GBF_TOKEN": "tok"}, []string{"GBF_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "INS_TOKEN": "tok"}, []string{"INS_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "INS_EMAIL": "me@example.com", "INS_PASSWORD": "p"}, []string{"INS_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "CB_TOKEN": "tok"}, []string{"CB_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "CB_EMAIL": "me@example.com", "CB_PASSWORD": "p"}, []string{"CB_*"}},
		{map[string]string{"HUNTDECK_READ_ONLY": "1", "HUNTMAIL_URL": "https://mail.example.workers.dev/0123456789abcdef", "HUNTMAIL_API_KEY": "k"}, []string{"HUNTMAIL_URL"}},
		{map[string]string{"H1_USERNAME": "u", "H1_TOKEN": "t"}, nil},
	}
	for _, tt := range tests {
		cfg, err := Load(source(tt.env, nil))
		if len(tt.want) == 0 {
			if err != nil {
				t.Errorf("%v: %v", tt.env, err)
			}
			continue
		}
		for _, w := range tt.want {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("%v: error %v doesn't name %s", tt.env, err, w)
			}
		}
		if !cfg.ReadOnly {
			t.Errorf("%v: not read-only", tt.env)
		}
	}
}

// A new install downloads the public starter seed unless told otherwise.
func TestSeedURL(t *testing.T) {
	tests := []struct{ set, want string }{
		{"", DefaultSeedURL}, // unset
		{"off", ""},
		{"OFF", ""},
		{"none", ""},
		{"https://seeds.example.com/my.db.gz", "https://seeds.example.com/my.db.gz"},
	}
	for _, tt := range tests {
		env := map[string]string{}
		if tt.set != "" {
			env["HUNTDECK_SEED_URL"] = tt.set
		}
		cfg, err := Load(source(env, nil))
		if err != nil || cfg.SeedURL != tt.want {
			t.Errorf("HUNTDECK_SEED_URL=%q: %q, %v; want %q", tt.set, cfg.SeedURL, err, tt.want)
		}
	}
	if !strings.HasPrefix(DefaultSeedURL, "https://github.com/mdpsec/huntdeck/releases/download/seed/") {
		t.Errorf("DefaultSeedURL = %s", DefaultSeedURL)
	}
}

// HuntMail: off by default; its address and key go together, its domains
// are cleaned up, and the address (which holds a secret path) never prints
// in an error.
func TestHuntMailConfig(t *testing.T) {
	cfg, err := Load(source(nil, nil))
	if err != nil || cfg.HuntMail.Enabled() {
		t.Fatalf("off by default: %+v %v", cfg.HuntMail, err)
	}
	cfg, err = Load(source(map[string]string{"HUNTMAIL_URL": " https://mail.example.workers.dev/0123456789abcdef/ ", "HUNTMAIL_API_KEY": "k",
		"HUNTMAIL_DOMAINS": "Example.com, @example.net"}, nil))
	if err != nil || !cfg.HuntMail.Enabled() || strings.Join(cfg.HuntMail.Domains, ",") != "example.com,example.net" {
		t.Fatalf("set up: %+v %v", cfg.HuntMail, err)
	}
	_, err = Load(source(map[string]string{"HUNTMAIL_URL": "https://mail.example.workers.dev/s3cretpath?x=1", "HUNTMAIL_API_KEY": "k"}, nil))
	if err == nil || strings.Contains(err.Error(), "s3cretpath") {
		t.Errorf("bad address: %v", err)
	}
}

// The site keys Cloudflare issues (0x4AAAAAAA…) and its test keys are
// accepted; anything that isn't a bare key is a config error, so a broken
// widget shows up on start rather than in the browser.
func TestTurnstileSitekeyShapes(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{
		"0x4AAAAAAGdTS3LLZqO1VJH2": true, "1x00000000000000000000BB": true, "2x00000000000000000000AB": true,
		"a-key_with-dashes_12": true,
		"":                     true, // unset or empty: pre-clearance is off
		"0x4AAAAA":             false, "0x4AAAAAAA key": false,
		"https://challenges.cloudflare.com/turnstile/v0/api.js": false,
		`<div class="cf-turnstile" data-sitekey="0x4AAA">`:      false,
	} {
		cfg, err := Load(source(map[string]string{"HUNTDECK_TURNSTILE_SITEKEY": key}, nil))
		if (err == nil) != want {
			t.Errorf("%q: err = %v, want accepted = %v", key, err, want)
		}
		if want && cfg.TurnstileSitekey != key {
			t.Errorf("%q: kept as %q", key, cfg.TurnstileSitekey)
		}
	}
}

func TestOnePasswordConfigAndCheck(t *testing.T) {
	// Default: disabled, provider defaults to service_account.
	cfg, err := Load(source(nil, nil))
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.OnePassword.Enabled() || cfg.OnePassword.Provider != "service_account" || cfg.Chrome1PasswordExt {
		t.Fatalf("unexpected defaults: op=%+v ext=%v", cfg.OnePassword, cfg.Chrome1PasswordExt)
	}

	// Valid Service Account with op:// references across platforms.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":      "ops_fake_token_value",
		"HUNTDECK_1PASSWORD_VAULT":      "Hunting",
		"HUNTDECK_CHROME_1PASSWORD_EXT": "true",
		"H1_USERNAME":                   "op://v1/i1/username",
		"H1_TOKEN":                      "op://v1/i1/token",
		"CB_TOTP_SECRET":                "op://v1/i2/otp?attribute=otp",
		"CB_EMAIL":                      "op://v1/i2/email",
		"CB_PASSWORD":                   "op://v1/i2/password",
	}, nil))
	if err != nil {
		t.Fatalf("Load service account: %v", err)
	}
	if !cfg.OnePassword.Enabled() || !cfg.Chrome1PasswordExt {
		t.Fatalf("expected enabled op and chrome ext")
	}
	if err := Check(cfg); err != nil {
		t.Fatalf("Check valid service account + op:// refs: %v", err)
	}

	// Valid Connect configuration.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_PROVIDER": "connect",
		"HUNTDECK_1PASSWORD_TOKEN":    "connect_fake_token",
		"HUNTDECK_1PASSWORD_URL":      "http://127.0.0.1:8081",
		"HUNTDECK_1PASSWORD_PROXY":    "socks5://127.0.0.1:1080",
	}, nil))
	if err != nil {
		t.Fatalf("Load connect: %v", err)
	}
	if err := Check(cfg); err != nil {
		t.Fatalf("Check valid connect: %v", err)
	}

	// Connect pairing error: token without URL, URL without token.
	for _, env := range []map[string]string{
		{"HUNTDECK_1PASSWORD_PROVIDER": "connect", "HUNTDECK_1PASSWORD_TOKEN": "tok"},
		{"HUNTDECK_1PASSWORD_PROVIDER": "connect", "HUNTDECK_1PASSWORD_URL": "http://127.0.0.1:8081"},
	} {
		cfg, err = Load(source(env, nil))
		if err != nil {
			t.Fatalf("Load pairing case %+v: %v", env, err)
		}
		err = Check(cfg)
		if err == nil || !strings.Contains(err.Error(), "must be set together for 1Password Connect") {
			t.Errorf("Check pairing %+v: got %v", env, err)
		}
	}

	// Invalid provider, URL with userinfo, invalid proxy.
	if _, err := Load(source(map[string]string{"HUNTDECK_1PASSWORD_PROVIDER": "invalid"}, nil)); err == nil {
		t.Error("expected error for invalid provider")
	}
	if _, err := Load(source(map[string]string{"HUNTDECK_1PASSWORD_URL": "https://user:pass@connect.example.com"}, nil)); err == nil || strings.Contains(err.Error(), "pass") {
		t.Errorf("expected redacted error for URL userinfo, got %v", err)
	}
	if _, err := Load(source(map[string]string{"HUNTDECK_1PASSWORD_PROXY": "ftp://proxy.example.com"}, nil)); err == nil {
		t.Error("expected error for invalid proxy scheme")
	}

	// HUNTDECK_PASSWORD rejects op:// references.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
		"HUNTDECK_PASSWORD":        "op://v1/i1/password",
	}, nil))
	if err != nil {
		t.Fatalf("Load password op://: %v", err)
	}
	if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "HUNTDECK_PASSWORD cannot use a 1Password op:// reference") {
		t.Errorf("Check HUNTDECK_PASSWORD op://: got %v", err)
	}

	// Invalid op:// syntax rejected.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
		"IH_API_KEY":               "op://only-two/segments",
	}, nil))
	if err != nil {
		t.Fatalf("Load invalid op://: %v", err)
	}
	if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "IH_API_KEY") {
		t.Errorf("Check invalid op://: got %v", err)
	}

	// op:// reference without 1Password configured rejected.
	cfg, err = Load(source(map[string]string{
		"IH_API_KEY": "op://v1/i1/apikey",
	}, nil))
	if err != nil {
		t.Fatalf("Load op:// without 1p: %v", err)
	}
	if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "requires 1Password to be configured") {
		t.Errorf("Check op:// without 1p: got %v", err)
	}

	// ReadOnly conflicts reject 1Password and Chrome 1Password extension.
	if _, err := Load(source(map[string]string{
		"HUNTDECK_READ_ONLY":       "true",
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
	}, nil)); err == nil || !strings.Contains(err.Error(), "1Password integration") {
		t.Errorf("ReadOnly + 1Password: got %v", err)
	}
	if _, err := Load(source(map[string]string{
		"HUNTDECK_READ_ONLY":            "true",
		"HUNTDECK_CHROME_1PASSWORD_EXT": "true",
	}, nil)); err == nil || !strings.Contains(err.Error(), "HUNTDECK_CHROME_1PASSWORD_EXT") {
		t.Errorf("ReadOnly + Chrome 1Password ext: got %v", err)
	}

	// All 8 integration fields accept op:// references when 1Password is configured.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
		"HUNTMAIL_URL":             "op://v1/hm/url",
		"HUNTMAIL_API_KEY":         "op://v1/hm/key",
		"HUNTDECK_PROXY":           "op://v1/net/proxy",
		"HUNTDECK_AI_BASE_URL":     "https://api.example.com/v1",
		"HUNTDECK_AI_MODEL":        "gpt-test",
		"HUNTDECK_AI_KEY":          "op://v1/ai/key",
		"HUNTDECK_POJIA_KEY":       "op://v1/pj/key",
		"HUNTDECK_SCAN_URL":        "http://127.0.0.1:8082",
		"HUNTDECK_SCAN_KEY":        "op://v1/sc/key",
		"HUNTDECK_JEV_KEY":         "op://v1/jv/key",
		"HUNTDECK_JEV_PROXY":       "op://v1/jv/proxy",
	}, nil))
	if err != nil {
		t.Fatalf("Load integration op:// refs: %v", err)
	}
	if cfg.Proxy != nil || cfg.ProxyRef.Reveal() != "op://v1/net/proxy" {
		t.Errorf("expected Proxy=nil and ProxyRef set, got Proxy=%v ProxyRef=%q", cfg.Proxy, cfg.ProxyRef.Reveal())
	}
	if err := Check(cfg); err != nil {
		t.Errorf("Check valid integration op:// refs: %v", err)
	}

	// Integration op:// ref without 1Password configured rejected.
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_PROXY": "op://v1/net/proxy",
	}, nil))
	if err != nil {
		t.Fatalf("Load proxy op:// without 1p: %v", err)
	}
	if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "HUNTDECK_PROXY") || !strings.Contains(err.Error(), "requires 1Password") {
		t.Errorf("Check proxy op:// without 1p: got %v", err)
	}

	// ReadOnly rejects HUNTDECK_PROXY as an op:// ref too.
	if _, err := Load(source(map[string]string{
		"HUNTDECK_READ_ONLY": "true",
		"HUNTDECK_PROXY":     "op://v1/net/proxy",
	}, nil)); err == nil || !strings.Contains(err.Error(), "HUNTDECK_PROXY") {
		t.Errorf("ReadOnly + ProxyRef: got %v", err)
	}

	// New 1Password environment and test credential sync fields: defaults and parsing.
	cfg, err = Load(source(nil, nil))
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.OnePassword.Environment != "" || cfg.OnePassword.CredsVault != "" || cfg.OnePassword.AutoSyncCreds {
		t.Errorf("unexpected new OnePassword defaults: %+v", cfg.OnePassword)
	}
	cfg, err = Load(source(map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":           "ops_fake_token_value",
		"HUNTDECK_1PASSWORD_ENVIRONMENT":     "  HuntDeck Prod  ",
		"HUNTDECK_1PASSWORD_CREDS_VAULT":     "  Test Accounts  ",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS": "true",
	}, nil))
	if err != nil {
		t.Fatalf("Load new OnePassword fields: %v", err)
	}
	if cfg.OnePassword.Environment != "HuntDeck Prod" || cfg.OnePassword.CredsVault != "Test Accounts" || !cfg.OnePassword.AutoSyncCreds {
		t.Errorf("unexpected parsed OnePassword fields: %+v", cfg.OnePassword)
	}

	// ReadOnly rejects all three new fields.
	for _, tc := range []struct {
		key, val string
	}{
		{"HUNTDECK_1PASSWORD_ENVIRONMENT", "prod"},
		{"HUNTDECK_1PASSWORD_CREDS_VAULT", "creds"},
		{"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS", "true"},
	} {
		if _, err := Load(source(map[string]string{
			"HUNTDECK_READ_ONLY": "true",
			tc.key:               tc.val,
		}, nil)); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("ReadOnly + %s: got %v", tc.key, err)
		}
	}
}

func TestIsOnePasswordEnvironmentField(t *testing.T) {
	allowed := []string{
		"H1_USERNAME", "H1_TOKEN", "H1_PASSWORD",
		"BC_EMAIL", "BC_SESSION",
		"IT_TOKEN", "IT_TOTP_SECRET",
		"YWH_EMAIL", "YWH_TOKEN",
		"VB_ACCOUNT", "VB_SESSION",
		"IH_API_KEY",
		"GBF_EMAIL", "GBF_TOKEN",
		"INS_EMAIL", "INS_TOKEN",
		"CB_EMAIL", "CB_TOKEN",
		"HUNTMAIL_URL", "HUNTMAIL_API_KEY",
		"HUNTDECK_PROXY", "HUNTDECK_CHROME_TIMEZONE",
		"HUNTDECK_AI_BASE_URL", "HUNTDECK_AI_MODEL", "HUNTDECK_AI_KEY",
		"HUNTDECK_POJIA_KEY", "HUNTDECK_POJIA_URL",
		"HUNTDECK_SCAN_URL", "HUNTDECK_SCAN_KEY", "HUNTDECK_SCAN_READ_BATCH",
		"HUNTDECK_JEV_KEY", "HUNTDECK_JEV_MODEL", "HUNTDECK_JEV_URL", "HUNTDECK_JEV_PROXY",
	}
	for _, name := range allowed {
		if !IsOnePasswordEnvironmentField(name) {
			t.Errorf("IsOnePasswordEnvironmentField(%q) = false, want true", name)
		}
	}

	denied := []string{
		"HUNTDECK_1PASSWORD_PROVIDER",
		"HUNTDECK_1PASSWORD_TOKEN",
		"HUNTDECK_1PASSWORD_URL",
		"HUNTDECK_1PASSWORD_VAULT",
		"HUNTDECK_1PASSWORD_PROXY",
		"HUNTDECK_1PASSWORD_ENVIRONMENT",
		"HUNTDECK_1PASSWORD_CREDS_VAULT",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS",
		"HUNTDECK_PASSWORD",
		"HUNTDECK_ALLOWED_HOSTS",
		"HUNTDECK_READ_ONLY",
		"HUNTDECK_CLIENT_IP_HEADER",
		"HUNTDECK_DATA_DIR",
		"HUNTDECK_LISTEN",
		"HUNTDECK_LANGUAGE",
		"HUNTDECK_EXCHANGE_RATES",
		"HUNTDECK_CHROME_HEADLESS",
		"HUNTDECK_CHROME_1PASSWORD_EXT",
		"HUNTDECK_VNC",
		"HUNTDECK_SOURCES",
		"HUNTDECK_LOG_LEVEL",
		"HUNTDECK_SEED_URL",
		"UNKNOWN_FIELD",
		"",
	}
	for _, name := range denied {
		if IsOnePasswordEnvironmentField(name) {
			t.Errorf("IsOnePasswordEnvironmentField(%q) = true, want false", name)
		}
	}
}

func TestSourceFallback(t *testing.T) {
	base := source(map[string]string{
		"SET":   "from-base",
		"EMPTY": "",
		"FKEY":  "",
	}, map[string]string{
		"/run/secrets/fkey": "from-file",
	})
	base.LookupEnv = func(k string) (string, bool) {
		switch k {
		case "SET":
			return "from-base", true
		case "EMPTY":
			return "", true
		case "FKEY_FILE":
			return "/run/secrets/fkey", true
		default:
			return "", false
		}
	}
	fb := base.Fallback(map[string]string{
		"SET":      "from-default",
		"EMPTY":    "from-default",
		"MISSING":  "from-default",
		"FKEY":     "from-default",
		"DEFEMPTY": "",
	})
	if v, ok := fb.LookupEnv("SET"); !ok || v != "from-base" {
		t.Errorf("SET = (%q, %v), want from-base", v, ok)
	}
	if v, ok := fb.LookupEnv("EMPTY"); !ok || v != "from-default" {
		t.Errorf("EMPTY = (%q, %v), want from-default", v, ok)
	}
	if v, ok := fb.LookupEnv("MISSING"); !ok || v != "from-default" {
		t.Errorf("MISSING = (%q, %v), want from-default", v, ok)
	}
	if v, ok := fb.LookupEnv("FKEY"); ok || v != "" {
		t.Errorf("FKEY with FKEY_FILE set = (%q, %v), want (\"\", false)", v, ok)
	}
	if v, ok := fb.LookupEnv("DEFEMPTY"); ok || v != "" {
		t.Errorf("DEFEMPTY = (%q, %v), want (\"\", false)", v, ok)
	}
	// Load uses FKEY_FILE without clashing with fallback FKEY.
	cfg, err := Load(base.Fallback(map[string]string{
		"H1_USERNAME": "env-user",
		"H1_TOKEN":    "env-tok",
	}).Overlay(map[string]string{
		"H1_USERNAME": "saved-user",
	}))
	if err != nil {
		t.Fatalf("Load with fallback+overlay: %v", err)
	}
	if cfg.HackerOne.Username != "saved-user" || cfg.HackerOne.Token.Reveal() != "env-tok" {
		t.Errorf("unexpected H1 from fallback+overlay: user=%q", cfg.HackerOne.Username)
	}
	// Empty defaults returns src unchanged.
	same := base.Fallback(nil)
	if v, ok := same.LookupEnv("SET"); !ok || v != "from-base" {
		t.Errorf("nil fallback SET = (%q, %v)", v, ok)
	}
}
