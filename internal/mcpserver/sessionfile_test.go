package mcpserver

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureSessionValue() string {
	return fmt.Sprintf("v1|%d|fixture_nonce.fixture_signature", time.Now().Unix())
}

func fixtureSessionFile(base, value string, required bool) string {
	header := "# Netscape HTTP Cookie File\n# Private fixture.\n"
	if !required {
		return header + "# HuntDeck-Auth-Required: no\n"
	}
	u, _ := url.Parse(base)
	secure := "FALSE"
	if u.Scheme == "https" {
		secure = "TRUE"
	}
	return header + fmt.Sprintf("# HuntDeck-Auth-Required: yes\n#HttpOnly_%s\tFALSE\t/\t%s\t%d\thd_session\t%s\n", u.Hostname(), secure, time.Now().Unix()+3600, value)
}

func writeSessionFixture(t *testing.T, text string, mode os.FileMode) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "private-session-file")
	if err := os.WriteFile(file, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	// os.WriteFile applies process umask; enforce mode explicitly so the
	// "public" (0o644) rejection subtest holds even under umask 0077.
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestSessionFileAuthenticatesOnlyItsOrigin(t *testing.T) {
	value := fixtureSessionValue()
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("hd_session")
		if r.Header.Get("Authorization") != "" || err != nil || cookie.Value != value || len(r.Cookies()) != 1 {
			http.Error(w, "wrong file authentication", http.StatusUnauthorized)
			return
		}
		calls.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "unrelated", Value: "must-not-save", Path: "/"})
		_, _ = w.Write([]byte(`{"platforms":[]}`))
	}))
	defer api.Close()
	s := New(api.URL, "old-password", "fixture", false)
	s.Token = "old-token"
	base, _ := url.Parse(api.URL)
	s.jar.SetCookies(base, []*http.Cookie{{Name: "hd_session", Value: "old-session", Path: "/"}})
	path := writeSessionFixture(t, fixtureSessionFile(api.URL, value, true), 0o600)
	if err := s.UseSessionFile(path); err != nil {
		t.Fatal(err)
	}
	// Even an accidental later legacy assignment cannot override explicit file
	// authentication. The wire must still carry only the file's session.
	s.Token = "old-token"
	s.Password = "old-password"
	if _, err := s.callTool(t.Context(), "huntdeck_status", nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("session file did not reach the API")
	}
	cookies := s.HTTP.Jar.Cookies(base)
	if len(cookies) != 1 || cookies[0].Name != "hd_session" || cookies[0].Value != value {
		t.Fatal("jar retained an unrelated or old credential")
	}
	for _, raw := range []string{"http://127.0.0.1:1", "https://" + base.Host, "http://localhost:" + base.Port()} {
		other, _ := url.Parse(raw)
		if len(s.HTTP.Jar.Cookies(other)) != 0 {
			t.Errorf("session was available to another origin")
		}
	}
}

func TestSessionFileRejectsWrongFilesWithoutEchoOrFallback(t *testing.T) {
	const base = "http://127.0.0.1:8080"
	value := fixtureSessionValue()
	valid := fixtureSessionFile(base, value, true)
	lines := strings.Split(strings.TrimSuffix(valid, "\n"), "\n")
	expiry := strings.Split(lines[len(lines)-1], "\t")[4]
	cases := []struct {
		name, text, origin string
		mode               os.FileMode
	}{
		{"empty", "", base, 0o600},
		{"header_missing", strings.TrimPrefix(valid, "# Netscape HTTP Cookie File\n"), base, 0o600},
		{"marker_missing", strings.ReplaceAll(valid, "# HuntDeck-Auth-Required: yes\n", ""), base, 0o600},
		{"marker_duplicate", valid + "# HuntDeck-Auth-Required: yes\n", base, 0o600},
		{"cookie_missing", fixtureSessionFile(base, "", false) + "# HuntDeck-Auth-Required: yes\n", base, 0o600},
		{"required_missing_cookie", "# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: yes\n", base, 0o600},
		{"duplicate_cookie", valid + strings.Split(valid, "# HuntDeck-Auth-Required: yes\n")[1], base, 0o600},
		{"other_cookie", strings.ReplaceAll(valid, "\thd_session\t", "\tother_cookie\t"), base, 0o600},
		{"other_host", valid, "http://other.example", 0o600},
		{"subdomains", strings.Replace(valid, "\tFALSE\t/", "\tTRUE\t/", 1), base, 0o600},
		{"path", strings.Replace(valid, "\t/\t", "\t/api\t", 1), base, 0o600},
		{"secure_mismatch", valid, "https://127.0.0.1:8080", 0o600},
		{"expired", strings.Replace(valid, expiry, "1", 1), base, 0o600},
		{"invalid_cookie", strings.ReplaceAll(valid, value, "not-a-huntdeck-session"), base, 0o600},
		{"gateoff_with_cookie", strings.Replace(valid, "Required: yes", "Required: no", 1), base, 0o600},
		{"public", valid, base, 0o644},
		{"oversized", valid + strings.Repeat("#", 16385), base, 0o600},
		{"origin_credentials", valid, "http://user:private-origin-secret@127.0.0.1:8080", 0o600},
		{"origin_path", valid, base + "/different-app", 0o600},
		{"origin_query", valid, base + "?private-origin-secret", 0o600},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			file := writeSessionFixture(t, test.text, test.mode)
			s := New(test.origin, "old-password", "fixture", false)
			s.Token = "old-token"
			err := s.UseSessionFile(file)
			if !errors.Is(err, ErrSessionFile) {
				t.Fatal("wrong file was accepted")
			}
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), file) || strings.Contains(err.Error(), "private-origin-secret") {
				t.Fatal("file error disclosed credential material")
			}
			if s.canLogin(t.Context()) {
				t.Fatal("failed file input retained password fallback")
			}
			auth, _ := s.requestAuth(t.Context())
			if auth.token != "" {
				t.Fatal("failed file input retained bearer fallback")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		file := writeSessionFixture(t, valid, 0o600)
		link := file + "-link"
		if err := os.Symlink(file, link); err != nil {
			t.Fatal(err)
		}
		if New(base, "", "fixture", false).UseSessionFile(link) == nil {
			t.Fatal("symlink was accepted")
		}
	})
	t.Run("missing", func(t *testing.T) {
		if New(base, "", "fixture", false).UseSessionFile(filepath.Join(t.TempDir(), "missing")) == nil {
			t.Fatal("missing file was accepted")
		}
	})
}

func TestSessionFileOpenGateAndRejectedSessionNeverUseLegacyCredentials(t *testing.T) {
	for _, test := range []struct {
		name           string
		open, required bool
		wantError      bool
	}{{"gateoff", true, false, false}, {"empty_on_protected", false, false, true}, {"rejected_session", false, true, true}} {
		t.Run(test.name, func(t *testing.T) {
			var tokens, logins atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login" {
					logins.Add(1)
					http.SetCookie(w, &http.Cookie{Name: "hd_session", Value: "legacy-valid-session", Path: "/"})
					w.WriteHeader(303)
					return
				}
				if r.Header.Get("Authorization") != "" {
					tokens.Add(1)
					_, _ = w.Write([]byte(`{"platforms":[]}`))
					return
				}
				if !test.open {
					http.Error(w, "no session", http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"platforms":[]}`))
			}))
			defer api.Close()
			s := New(api.URL, "legacy-valid-password", "fixture", false)
			s.Token = "legacy-valid-token"
			file := writeSessionFixture(t, fixtureSessionFile(api.URL, fixtureSessionValue(), test.required), 0o600)
			if err := s.UseSessionFile(file); err != nil {
				t.Fatal(err)
			}
			_, err := s.callTool(t.Context(), "huntdeck_status", nil)
			if (err != nil) != test.wantError {
				t.Fatalf("file mode error=%v, want error=%v", err, test.wantError)
			}
			if tokens.Load() != 0 || logins.Load() != 0 {
				t.Fatal("file mode fell back to an old environment credential")
			}
		})
	}
}

func TestSessionFileAcceptsHTTPSIPv6AndCaseInsensitiveHosts(t *testing.T) {
	for _, base := range []string{"https://huntdeck.example:8443", "http://[::1]:8080", "http://LOCALHOST:8080"} {
		s := New(base, "", "fixture", false)
		file := writeSessionFixture(t, fixtureSessionFile(base, fixtureSessionValue(), true), 0o600)
		if err := s.UseSessionFile(file); err != nil {
			t.Fatal("valid host-only session rejected")
		}
		u, _ := url.Parse(base)
		if len(s.HTTP.Jar.Cookies(u)) != 1 {
			t.Fatal("session jar lost its credential")
		}
	}
}
