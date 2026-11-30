package web

import (
	"net/http"
	"testing"
	"time"
)

func TestLocalAccessSessionUsesExistingProtocol(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const password = "fixture-only-access-password"
	cookie := NewAccessSessionCookie(password, now)
	if cookie == nil || cookie.Name != "hd_session" || cookie.Path != "/" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || !cookie.Expires.Equal(now.Add(30*24*time.Hour)) {
		t.Fatal("local session has the wrong browser-cookie contract")
	}
	a := newAuth(password)
	a.now = func() time.Time { return now }
	if !a.valid(cookie.Value) {
		t.Fatal("existing authentication rejects the local session")
	}
	other := newAuth("different-fixture-password")
	other.now = a.now
	if other.valid(cookie.Value) || a.valid(cookie.Value+"x") {
		t.Fatal("changed password or tampering accepted the local session")
	}
	a.now = func() time.Time { return now.Add(30 * 24 * time.Hour) }
	if a.valid(cookie.Value) {
		t.Fatal("local session outlived the existing lifetime")
	}
	if NewAccessSessionCookie("", now) != nil {
		t.Fatal("an unprotected installation should not issue an access cookie")
	}
}
