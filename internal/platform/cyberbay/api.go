package cyberbay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

var errCaptchaRequired = errors.New("cyberbay: CAPTCHA verification required")

// apiError represents CyberBay's JSON error envelope.
type apiError struct {
	Status   flexInt  `json:"statusCode"`
	Message  string   `json:"message"`
	ErrorMsg string   `json:"error"`
	Paths    []string `json:"paths"`
}

func (e *apiError) Error() string {
	msg := firstNonEmpty(e.Message, e.ErrorMsg)
	if msg != "" {
		if len(e.Paths) > 0 {
			return fmt.Sprintf("cyberbay: HTTP %d: %s (%s)", e.Status.Int(), msg, strings.Join(e.Paths, ", "))
		}
		return fmt.Sprintf("cyberbay: HTTP %d: %s", e.Status.Int(), msg)
	}
	return fmt.Sprintf("cyberbay: HTTP %d", e.Status.Int())
}

func decodeStatusError(res *httpclient.Response) *apiError {
	var ae apiError
	if len(res.Body) > 0 && json.Unmarshal(res.Body, &ae) == nil && (ae.Message != "" || ae.ErrorMsg != "" || ae.Status != 0) {
		if ae.Status == 0 {
			ae.Status = flexInt(res.StatusCode)
		}
		return &ae
	}
	return &apiError{Status: flexInt(res.StatusCode)}
}

func (c *Client) getJSON(ctx context.Context, path string, into any) error {
	return c.doJSON(ctx, http.MethodGet, path, nil, into, true)
}

func (c *Client) getJSONNoRenew(ctx context.Context, path string, into any) error {
	return c.doJSON(ctx, http.MethodGet, path, nil, into, false)
}

func (c *Client) postJSON(ctx context.Context, path string, body, into any) error {
	return c.doJSON(ctx, http.MethodPost, path, body, into, true)
}

func (c *Client) doJSON(ctx context.Context, method, path string, body, into any, allowRenew bool) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("cyberbay: encode body: %w", err)
		}
	}

	u := c.base.String() + path
	hc := c.http
	if method == http.MethodPost {
		hc = c.action
	}

	renewed := false
	for {
		var req *http.Request
		var err error
		if payload != nil {
			req, err = http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		} else {
			req, err = http.NewRequestWithContext(ctx, method, u, nil)
		}
		if err != nil {
			return err
		}
		c.attachHeaders(req, payload != nil)

		res, err := hc.Do(ctx, req)
		if err != nil {
			return err
		}

		if res.StatusCode == http.StatusUnauthorized {
			if allowRenew && !renewed && c.authenticated() {
				renewed = true
				if rerr := c.renewSession(ctx); rerr != nil {
					return rerr
				}
				continue
			}
			return ErrSessionExpired
		}

		if res.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%w: %s", errNotFound, decodeStatusError(res).Error())
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return decodeStatusError(res)
		}

		if into == nil || len(bytes.TrimSpace(res.Body)) == 0 {
			if c.authenticated() {
				c.cred.Accepted()
			}
			return nil
		}
		if err := json.Unmarshal(res.Body, into); err != nil {
			return fmt.Errorf("cyberbay: decode JSON from %s: %w", path, err)
		}
		if c.authenticated() {
			c.cred.Accepted()
		}
		return nil
	}
}

// attachHeaders sets Accept, Content-Type (when hasBody), and CyberBay's raw
// Authorization header (WITHOUT "Bearer ").
func (c *Client) attachHeaders(req *http.Request, hasBody bool) {
	req.Header.Set("Accept", "application/json")
	if tok := c.currentToken(); tok != "" {
		req.Header.Set("Authorization", tok)
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
}

// attachWebOrigin sets Origin and Referer headers matching the CyberBay web app.
func (c *Client) attachWebOrigin(req *http.Request) {
	if c.web == nil {
		return
	}
	origin := strings.TrimSuffix(c.web.String(), "/")
	if origin != "" {
		req.Header.Set("Origin", origin)
		req.Header.Set("Referer", origin+"/")
	}
}

type refreshResp struct {
	AccessToken    string  `json:"accessToken"`
	TokenExpiresIn flexInt `json:"tokenExpiresIn"`
}

// refreshTokenLocked exchanges refresh cookies in c.jar via POST /userservice/refresh.
// Caller must hold c.authMu.
func (c *Client) refreshTokenLocked(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+"/userservice/refresh", bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	c.attachWebOrigin(req)

	res, err := c.action.Do(ctx, req)
	if err != nil {
		return err
	}

	if res.StatusCode == http.StatusBadRequest || res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		c.seedToken("")
		return ErrSessionExpired
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return decodeStatusError(res)
	}

	var out refreshResp
	if err := json.Unmarshal(res.Body, &out); err != nil {
		return fmt.Errorf("cyberbay: decode refresh response: %w", err)
	}
	tok := normalizeAccessToken(out.AccessToken)
	if tok == "" {
		c.seedToken("")
		return ErrSessionExpired
	}

	c.seedToken(tok)
	var exp *time.Time
	if expIn := out.TokenExpiresIn.Int(); expIn > 0 {
		t := c.now().Add(time.Duration(expIn) * time.Second).UTC()
		c.setTokenExpiry(t)
		exp = &t
	}
	c.cred.SignedIn(exp)
	if c.logins != nil {
		c.logins.Renewed()
	}
	c.log.Info("cyberbay: refreshed access token", "expires_in", out.TokenExpiresIn.Int())
	return nil
}

type accountInfoResp struct {
	UserID    string `json:"userid"`
	UserIDAlt string `json:"userId"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Role      string `json:"role"`
	Status    string `json:"status"`
}

func (c *Client) sessionCheck(ctx context.Context) (bool, error) {
	var info accountInfoResp
	if err := c.getJSONNoRenew(ctx, "/userservice/account/info", &info); err != nil {
		if errors.Is(err, ErrSessionExpired) {
			return false, nil
		}
		return false, err
	}
	uid := firstNonEmpty(info.UserID, info.UserIDAlt)
	if uid == "" && strings.TrimSpace(info.Email) == "" {
		return false, nil
	}
	c.setAccountInfo(uid, info.Email)
	c.markSessionVerified()
	c.cred.Accepted()
	return true, nil
}

type signInReq struct {
	PhoneCountryCode string `json:"phoneCountryCode"`
	LoginID          string `json:"loginId"`
	Password         string `json:"password"`
}

type signInResp struct {
	AccessToken    string  `json:"accessToken"`
	TokenExpiresIn flexInt `json:"tokenExpiresIn"`
}

// splitLoginID splits "+<cc>-<num>" into (cc, num); otherwise returns ("", email).
func splitLoginID(raw string) (phoneCountryCode, loginID string) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, "+"); ok {
		if cc, num, cutOK := strings.Cut(rest, "-"); cutOK && isDigits(cc) && len(cc) <= 4 && strings.TrimSpace(num) != "" && !strings.Contains(num, "@") {
			return cc, strings.TrimSpace(num)
		}
	}
	return "", s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// directSignInLocked authenticates via POST /userservice/signin/researcher,
// handling AUTH_FORCE_VERIFY_2FA via internal/totp and header data-otp.
// Caller must hold c.authMu.
func (c *Client) directSignInLocked(ctx context.Context) error {
	cc, loginID := splitLoginID(c.email)
	// #nosec G117 -- the password is required in the outbound sign-in body, never logged or returned.
	payload, err := json.Marshal(signInReq{
		PhoneCountryCode: cc,
		LoginID:          loginID,
		Password:         c.password,
	})
	if err != nil {
		return err
	}

	var otpCode string
	for attempt := range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+"/userservice/signin/researcher", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		c.attachWebOrigin(req)
		if otpCode != "" {
			req.Header.Set("data-otp", otpCode)
		}

		res, err := c.action.Do(ctx, req)
		if err != nil {
			return err
		}

		if res.StatusCode >= 200 && res.StatusCode < 300 {
			var out signInResp
			if len(bytes.TrimSpace(res.Body)) > 0 {
				_ = json.Unmarshal(res.Body, &out)
			}
			if tok := normalizeAccessToken(out.AccessToken); tok != "" {
				c.seedToken(tok)
				var exp *time.Time
				if expIn := out.TokenExpiresIn.Int(); expIn > 0 {
					t := c.now().Add(time.Duration(expIn) * time.Second).UTC()
					c.setTokenExpiry(t)
					exp = &t
				}
				c.cred.SignedIn(exp)
				return nil
			}
			if c.hasAnyJarCookie() {
				return c.refreshTokenLocked(ctx)
			}
			return errors.New("cyberbay: signin succeeded without accessToken or refresh cookie")
		}

		ae := decodeStatusError(res)
		msg := strings.ToUpper(firstNonEmpty(ae.Message, ae.ErrorMsg))

		if strings.Contains(msg, "AUTH_FORCE_VERIFY_2FA") && attempt == 0 {
			if c.totpSecret == "" {
				rej := &weblogin.Rejection{Who: who, Msg: "2FA required (AUTH_FORCE_VERIFY_2FA); set CB_TOTP_SECRET"}
				c.setDirectStuck(rej)
				c.cred.Refused(rej.Error(), true)
				return rej
			}
			var code string
			if c.account != nil {
				code, err = c.account.Code(ctx)
			} else {
				code, err = totp.Code(c.totpSecret, c.now())
			}
			if err != nil {
				rej := &weblogin.Rejection{Who: who, Msg: err.Error()}
				c.setDirectStuck(rej)
				c.cred.Refused(rej.Error(), true)
				return rej
			}
			otpCode = code
			continue
		}

		if strings.Contains(msg, "CAPTCHA") || strings.Contains(msg, "RECAPTCHA") || strings.Contains(msg, "BOT") {
			return fmt.Errorf("%w: %s", errCaptchaRequired, ae.Error())
		}

		if res.StatusCode == http.StatusBadRequest || res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
			rej := &weblogin.Rejection{Who: who, Msg: ae.Error()}
			c.setDirectStuck(rej)
			c.cred.Refused(rej.Error(), true)
			return rej
		}

		return ae
	}

	return ErrSessionExpired
}
