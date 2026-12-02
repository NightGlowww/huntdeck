package platform

import (
	"context"
	"errors"
	"time"
)

// TestCredentialFetcher is a platform that hands out test credentials
// (accounts on the program's own systems) for some scope entries, or the
// whole program, and lets HuntDeck read the ones the user holds. Their
// values are secrets: callers keep them out of logs, errors and anything
// public.
type TestCredentialFetcher interface {
	// TestCredentials returns the program's entries that hand out test
	// credentials (or are asked for through an inquiry), with the set the
	// user holds for each, if any. It never claims or asks. scopeIDs are
	// entries (ScopeEntry.PlatformID) to read besides the ones the
	// platform lists now, such as entries whose credentials were seen
	// before: one revoked since is still reported.
	TestCredentials(ctx context.Context, handle string, scopeIDs []string) ([]TestCredential, error)
	// ClaimTestCredential takes one set of credentials from the pool for
	// the entry, and returns the entry as it is after.
	ClaimTestCredential(ctx context.Context, handle, scopeID string) (TestCredential, error)
}

// TestCredentialAsker is a platform where a hacker asks a program for test
// credentials when there are none to claim: HackerOne's credential
// inquiries (the program's question, answered once), Bugcrowd's "Request
// credentials".
type TestCredentialAsker interface {
	// AskTestCredentials asks for the entry's credentials. answer is the
	// reply to its inquiry, where it has one.
	AskTestCredentials(ctx context.Context, handle, scopeID, answer string) error
	// TestCredentialAliases are addresses to give a program that asks
	// which accounts to make (HackerOne: two of the user's
	// @wearehackerone.com aliases); none where the platform has none.
	TestCredentialAliases(handle string, now time.Time) []string
}

// ProgramWide is the ScopeID of credentials a platform hands out for a
// whole program rather than a scope entry (Bugcrowd).
const ProgramWide = "program"

// TestCredential is a scope entry (or a whole program, ProgramWide) that
// hands out test credentials, and the set the user holds for it.
type TestCredential struct {
	ScopeID string // ScopeEntry.PlatformID, or ProgramWide
	Scope   string // the entry's identifier
	// Offered says the program hands them out for the entry now.
	Offered bool
	// Available is how many sets are left to claim; nil when the platform
	// doesn't say (an entry asked for through its inquiry).
	Available *int
	// TopUp says the program would hand out more to complete the user's
	// set (Bugcrowd).
	TopUp bool
	// Inquiry is what the program asks before handing them out, if it
	// asks; InquiryID answers it (TestCredentialAsker).
	Inquiry, InquiryID string
	// Requestable says a set can be requested from the program
	// (Bugcrowd's "Request credentials").
	Requestable bool
	// Asked says the user has answered the inquiry or has a request
	// pending; AskedAt when, if known.
	Asked   bool
	AskedAt *time.Time
	// Instructions are the program's notes on its test credentials.
	Instructions string
	// Held says the user holds a set; the rest describe it.
	Held      bool
	ID        string            // the platform's ID for the set
	Values    map[string]string // as the platform names them: username, password, …
	Details   string            // the program's notes on this set
	ClaimedAt *time.Time
	Revoked   bool
}

// Errors from ClaimTestCredential.
var (
	// ErrNoneLeft means the program's pool has no credentials to hand out.
	ErrNoneLeft = errors.New("no test credentials left to hand out")
	// ErrNotOffered means the scope entry doesn't hand out credentials.
	ErrNotOffered = errors.New("the scope entry doesn't hand out test credentials")
	// ErrProgramNotFound means the platform doesn't show the program to the
	// user (gone, or private and not theirs).
	ErrProgramNotFound = errors.New("program not found")
)
