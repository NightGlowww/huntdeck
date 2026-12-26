package gobugfree

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

type fakePageEval struct {
	expr           string
	err            error
	returnedLabels bool
}

func (f *fakePageEval) Eval(_ context.Context, expr string, result any) error {
	f.expr = expr
	if f.err != nil {
		return f.err
	}
	if result != nil {
		f.returnedLabels = true
	}
	return nil
}

func TestChooseOTPCredentialHelper(t *testing.T) {
	script := chooseOTPCredentialScript(`Hunt"Deck]'\`)
	if !strings.Contains(script, `const want = "hunt\"deck]'\\"`) {
		t.Errorf("expected JSON-escaped target in script, got:\n%s", script)
	}
	if strings.Contains(script, `'label[for="'`) {
		t.Error("script must not interpolate el.id into querySelector")
	}
	if !strings.Contains(script, `l.getAttribute('for') === el.id`) {
		t.Error("expected safe string comparison for label[for] lookup")
	}
	if strings.Count(script, `dispatchEvent(new Event('change'`) < 2 {
		t.Error("expected change event dispatch in both radio pick and select choose helpers")
	}

	c := newTestClient(t, Options{Email: "sample@example.com", Password: "secret"})

	// Eval error must never fail sign-in.
	if err := c.chooseOTPCredentialOn(context.Background(), &fakePageEval{err: errors.New("detached")}); err != nil {
		t.Fatalf("expected nil on Eval error, got %v", err)
	}

	// Normal Eval captures script and returns nil.
	fp := &fakePageEval{}
	if err := c.chooseOTPCredentialOn(context.Background(), fp); err != nil {
		t.Fatalf("chooseOTPCredentialOn: %v", err)
	}
	if fp.returnedLabels {
		t.Fatal("device labels must stay in the login page")
	}
	if !strings.Contains(fp.expr, `const want = "huntdeck"`) {
		t.Errorf("unexpected script passed to Eval: %s", fp.expr)
	}
}

func TestChooseOTPCredentialDOM(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}

	var bodyHTML atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, bodyHTML.Load())
	}))
	defer srv.Close()

	ctx := context.Background()
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	bp, _, err := host.Tab(ctx, "gbf-otp-test")
	if err != nil {
		t.Fatalf("host.Tab: %v", err)
	}
	p := weblogin.Page{Page: bp}
	c := newTestClient(t, Options{Email: "sample@example.com", Password: "secret"})

	tests := []struct {
		name      string
		html      string
		wantVal   string
		wantEvent bool
		vault     bool
	}{
		{
			name:    "vault code skips the old local authenticator",
			vault:   true,
			html:    `<form><label><input type="radio" name="selectedCredentialId" value="primary" checked>Primary</label><label><input type="radio" name="selectedCredentialId" value="old">HuntDeck</label></form>`,
			wantVal: "primary",
		}, {
			name:  "vault code picks a named option instead of the legacy device",
			vault: true,
			html: `<form><select name="selectedCredentialId"><option selected value="old">HuntDeck</option><option value="backup">Backup</option><option value="new">1Password</option></select></form>
    <script>document.querySelector('select').onchange=()=>window.__changed=true;</script>`,
			wantVal: "new", wantEvent: true,
		}, {
			name:    "vault code with multiple unlabelled options leaves selection alone",
			vault:   true,
			html:    `<form><select name="selectedCredentialId"><option selected value="default">Primary</option><option value="other">Backup</option></select></form>`,
			wantVal: "default",
		}, {
			name:  "vault only alternate can be second",
			vault: true,
			html: `<form><label><input type="radio" name="selectedCredentialId" value="old" checked>HuntDeck</label><label><input type="radio" name="selectedCredentialId" value="alt">Primary</label></form>
    <script>document.querySelector('form').onchange=()=>window.__changed=true;</script>`,
			wantVal: "alt", wantEvent: true,
		}, {
			name:    "only one authenticator selected",
			vault:   true,
			html:    `<form><label><input type="radio" name="selectedCredentialId" value="only" checked>HuntDeck</label></form>`,
			wantVal: "only",
		}, {
			name: "radio matching HuntDeck with special characters in id",
			html: `<!doctype html><html><body><form>
				<input type="radio" name="selectedCredentialId" id="otp-0" value="phone" checked>
				<label for="otp-0">Phone App</label>
				<input type="radio" name="selectedCredentialId" id='otp-"1"[]' value="hd">
				<label for='otp-"1"[]'>HuntDeck</label>
			</form><script>
				window.__changed = false;
				document.querySelectorAll('input[type=radio]').forEach(el => {
					el.addEventListener('change', () => { window.__changed = true; });
				});
			</script></body></html>`,
			wantVal:   "hd",
			wantEvent: true,
		},
		{
			name: "radio fallback picks last and dispatches change",
			html: `<!doctype html><html><body><form>
				<input type="radio" name="selectedCredentialId" id="c1" value="first" checked>
				<label for="c1">Primary</label>
				<input type="radio" name="selectedCredentialId" id="c2" value="second">
				<label for="c2">Newest</label>
			</form><script>
				window.__changed = false;
				document.getElementById('c2').addEventListener('change', () => { window.__changed = true; });
			</script></body></html>`,
			wantVal:   "second",
			wantEvent: true,
		},
		{
			name: "select matching HuntDeck dispatches change",
			html: `<!doctype html><html><body><form>
				<select name="selectedCredentialId" id="sel">
					<option value="a" selected>Other</option>
					<option value="b">HuntDeck</option>
				</select>
			</form><script>
				window.__changed = false;
				document.getElementById('sel').addEventListener('change', () => { window.__changed = true; });
			</script></body></html>`,
			wantVal:   "b",
			wantEvent: true,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bodyHTML.Store(tc.html)
			c.account.Sources.Code = nil
			if tc.vault {
				c.account.Sources.Code = func(context.Context, time.Time) (string, error) {
					t.Fatal("selection must not fetch a code")
					return "", nil
				}
			}
			if err := p.Navigate(ctx, fmt.Sprintf("%s/?case=%d", srv.URL, i)); err != nil {
				t.Fatalf("Navigate: %v", err)
			}
			ready := fmt.Sprintf(`location.search === '?case=%d' && document.readyState==='complete' && !!document.querySelector('form') ? 'yes' : ''`, i)
			if _, err := bp.WaitFor(ctx, ready, 5*time.Second); err != nil {
				t.Fatal(err)
			}
			if err := c.chooseOTPCredential(ctx, p); err != nil {
				t.Fatalf("chooseOTPCredential: %v", err)
			}
			var res struct {
				Val     string `json:"val"`
				Changed bool   `json:"changed"`
			}
			err := p.Eval(ctx, `(() => {
				const sel = document.querySelector('select[name*=redential]');
				const rad = document.querySelector('input[type=radio][name*=redential]:checked');
				return {val: sel ? sel.value : (rad ? rad.value : ''), changed: !!window.__changed};
			})()`, &res)
			if err != nil {
				t.Fatalf("Eval result: %v", err)
			}
			if res.Val != tc.wantVal || res.Changed != tc.wantEvent {
				t.Errorf("got val=%q changed=%v, want val=%q changed=%v", res.Val, res.Changed, tc.wantVal, tc.wantEvent)
			}
		})
	}
}

func TestKeycloakTimeoutNoticeDoesNotBlockLoginStep(t *testing.T) {
	if !strings.Contains(keycloakTimeoutNoticeJS, "login attempt timed out") {
		t.Fatal("keycloakTimeoutNoticeJS missing timed out pattern")
	}
	c := &Client{email: "hunter@example.com"}
	if err := c.SignInNow(context.Background()); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("SignInNow without browser = %v, want ErrNoWebLogin", err)
	}
}
