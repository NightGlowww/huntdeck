package mcpserver

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxSessionFile = 16 << 10

// ErrSessionFile deliberately carries no path, URL, file text or cookie value.
var ErrSessionFile = errors.New("a private, current HuntDeck cookie file for this origin is required")

// UseSessionFile configures a stdio client before Run. Explicit file input is
// authoritative even on failure: no existing token, password or jar is retained.
// The format is the private host-only Netscape file written by `huntdeck session`.
func (s *Server) UseSessionFile(path string) error {
	s.sessionFile = true
	s.Password, s.Token = "", ""
	empty, _ := cookiejar.New(nil)
	s.jar = empty
	s.HTTP.Jar = empty

	base, err := sessionFileBase(s.Base)
	if err != nil || path == "" {
		return ErrSessionFile
	}
	before, err := os.Lstat(path)
	if err != nil || !privateSessionInfo(before) {
		return ErrSessionFile
	}
	// Check the opened object again: replacing the path between Lstat and Open
	// must not let a different file or a symlink target provide credentials.
	//nolint:gosec // explicit local credential path; regular/private identity is checked before reading
	file, err := os.Open(path)
	if err != nil {
		return ErrSessionFile
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !privateSessionInfo(info) || !os.SameFile(before, info) {
		return ErrSessionFile
	}
	body, err := io.ReadAll(io.LimitReader(file, maxSessionFile+1))
	if err != nil || len(body) > maxSessionFile || !utf8.Valid(body) {
		return ErrSessionFile
	}
	info, err = file.Stat()
	if err != nil || !privateSessionInfo(info) {
		return ErrSessionFile
	}
	cookies, err := parseSessionFile(string(body), base, time.Now())
	if err != nil {
		return ErrSessionFile
	}
	inner, _ := cookiejar.New(nil)
	jar := &sessionFileJar{jar: inner, origin: cookieOrigin(base)}
	jar.SetCookies(base, cookies)
	if len(jar.Cookies(base)) != len(cookies) {
		return ErrSessionFile
	}
	s.jar, s.HTTP.Jar = jar, jar
	return nil
}

func privateSessionInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 && info.Size() <= maxSessionFile
}

func sessionFileBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || cookieOrigin(u) == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrSessionFile
	}
	return u, nil
}

// Netscape records host and Secure, not ports. The imported jar is additionally
// pinned to this client's complete origin, so it cannot send the session to a
// different scheme, host or port on a later request.
func cookieOrigin(u *url.URL) string {
	if u == nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return ""
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(n))
}

func parseSessionFile(text string, base *url.URL, now time.Time) ([]*http.Cookie, error) {
	if !strings.HasPrefix(text, "# Netscape HTTP Cookie File\n") {
		return nil, ErrSessionFile
	}
	required, marked := false, false
	var cookies []*http.Cookie
	sessionValue := regexp.MustCompile(`^v1\|[0-9]+\|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "# HuntDeck-Auth-Required:") {
			if marked || (line != "# HuntDeck-Auth-Required: yes" && line != "# HuntDeck-Auth-Required: no") {
				return nil, ErrSessionFile
			}
			marked = true
			required = line == "# HuntDeck-Auth-Required: yes"
			continue
		}
		if line == "" || (strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#HttpOnly_")) {
			continue
		}
		fields := strings.Split(strings.TrimPrefix(line, "#HttpOnly_"), "\t")
		if len(fields) != 7 {
			return nil, ErrSessionFile
		}
		domain, subdomains, path, secure, expiry, name, value := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
		if !strings.EqualFold(domain, base.Hostname()) || subdomains != "FALSE" || path != "/" || (secure != "TRUE" && secure != "FALSE") || name != "hd_session" || !sessionValue.MatchString(value) {
			return nil, ErrSessionFile
		}
		if (secure == "TRUE") != (base.Scheme == "https") || expiry == "" || strings.ContainsFunc(expiry, func(r rune) bool { return r < '0' || r > '9' }) {
			return nil, ErrSessionFile
		}
		seconds, err := strconv.ParseInt(expiry, 10, 64)
		if err != nil || seconds <= now.Unix() {
			return nil, ErrSessionFile
		}
		//nolint:gosec // Secure matches the validated URL scheme; the jar sends this imported cookie only to that pinned origin
		cookies = append(cookies, &http.Cookie{Name: "hd_session", Value: value, Path: "/", Secure: secure == "TRUE", HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: time.Unix(seconds, 0)})
	}
	if !marked || (required && len(cookies) != 1) || (!required && len(cookies) != 0) {
		return nil, ErrSessionFile
	}
	return cookies, nil
}

type sessionFileJar struct {
	jar    http.CookieJar
	origin string
}

func (j *sessionFileJar) Cookies(u *url.URL) []*http.Cookie {
	if cookieOrigin(u) != j.origin {
		return nil
	}
	return j.jar.Cookies(u)
}

func (j *sessionFileJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if cookieOrigin(u) != j.origin {
		return
	}
	var session []*http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "hd_session" {
			session = append(session, cookie)
		}
	}
	j.jar.SetCookies(u, session)
}
