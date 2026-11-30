package mcpserver

import "context"

type transportAuthKey struct{}

type transportAuth struct {
	token   string
	session string
}

// WithBearerToken binds an already authenticated HTTP caller's credential to
// this request. An explicitly empty token is anonymous and must not inherit a
// configured stdio token, cookie jar or password-login fallback.
func WithBearerToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, transportAuthKey{}, transportAuth{token: token})
}

// WithSessionCookie forwards only HuntDeck's already-authenticated access
// session, never other browser cookies. It does not create or verify a session;
// the outer access gate and the loopback API both retain that responsibility.
func WithSessionCookie(ctx context.Context, session string) context.Context {
	return context.WithValue(ctx, transportAuthKey{}, transportAuth{session: session})
}

func (s *Server) requestAuth(ctx context.Context) (transportAuth, bool) {
	if auth, ok := ctx.Value(transportAuthKey{}).(transportAuth); ok {
		return auth, true
	}
	if s.sessionFile {
		return transportAuth{}, false
	}
	return transportAuth{token: s.Token}, false
}

func (s *Server) canLogin(ctx context.Context) bool {
	_, bound := s.requestAuth(ctx)
	return !bound && !s.sessionFile && s.Token == "" && s.Password != ""
}
