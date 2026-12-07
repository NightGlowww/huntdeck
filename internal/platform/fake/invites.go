package fake

import (
	"context"
	"fmt"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// SetInvites sets what ListInvites returns, or err instead; see Inviting.
func (f *Platform) SetInvites(err error, in ...platform.Invite) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invites, f.invitesErr = in, err
}

// Inviting is a fake platform that also lists pending invitations, as
// Intigriti does.
type Inviting struct{ *Platform }

// ListInvites implements platform.InviteLister.
func (i Inviting) ListInvites(context.Context) ([]platform.Invite, error) {
	f := i.Platform
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if f.invitesErr != nil {
		return nil, f.invitesErr
	}
	return append([]platform.Invite(nil), f.invites...), nil
}

// AcceptInvite implements platform.InviteAccepter: the invitation leaves
// the list ListInvites returns. An unlisted one is an error, as on the
// platform.
func (i Inviting) AcceptInvite(_ context.Context, handle string) error {
	f := i.Platform
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	for n, in := range f.invites {
		if in.Handle == handle {
			f.invites = append(f.invites[:n:n], f.invites[n+1:]...)
			f.acceptedInvites = append(f.acceptedInvites, handle)
			return nil
		}
	}
	return fmt.Errorf("fake: no invitation to %s", handle)
}

// AcceptedInvites are the invitations AcceptInvite accepted.
func (f *Platform) AcceptedInvites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acceptedInvites...)
}

// FailTerms makes AcceptTerms fail for handle (nil clears it).
func (f *Platform) FailTerms(handle string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.termsErr == nil {
		f.termsErr = map[string]error{}
	}
	f.termsErr[handle] = err
}

// AcceptTerms implements platform.TermsAccepter.
func (i Inviting) AcceptTerms(_ context.Context, handle string) error {
	f := i.Platform
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if err := f.termsErr[handle]; err != nil {
		return err
	}
	f.acceptedTerms = append(f.acceptedTerms, handle)
	yes := true
	for idx := range f.programs {
		if f.programs[idx].Handle == handle && f.programs[idx].Requirements != nil {
			req := *f.programs[idx].Requirements
			req.Terms = true
			req.TermsAccepted = &yes
			f.programs[idx].Requirements = &req
		}
	}
	if d, ok := f.details[handle]; ok && d.Requirements != nil {
		req := *d.Requirements
		req.Terms = true
		req.TermsAccepted = &yes
		d.Requirements = &req
		f.details[handle] = d
	}
	return nil
}

// AcceptedTerms are the programs AcceptTerms accepted.
func (f *Platform) AcceptedTerms() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acceptedTerms...)
}
