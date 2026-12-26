package cyberbay

import "testing"

func TestLoginIDFromVault(t *testing.T) {
	for _, tc := range []struct{ raw, cc, id string }{
		{"+66 812 345678", "66", "812345678"},
		{"+66-812345678", "66", "812345678"},
		{"+66812345678", "", "+66812345678"},
		{"user+test@example.com", "", "user+test@example.com"},
		{"+66 user@example.com", "", "+66 user@example.com"},
		{"+66 123x 45", "", "+66 123x 45"},
	} {
		if cc, id := splitLoginID(tc.raw); cc != tc.cc || id != tc.id {
			t.Errorf("login ID parsed incorrectly for %q", tc.raw)
		}
	}
}
