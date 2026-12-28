package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/bugcrowd"
	"github.com/mdpsec/huntdeck/internal/platform/custom"
	"github.com/mdpsec/huntdeck/internal/platform/cyberbay"
	"github.com/mdpsec/huntdeck/internal/platform/gobugfree"
	"github.com/mdpsec/huntdeck/internal/platform/hackerone"
	"github.com/mdpsec/huntdeck/internal/platform/inspectiv"
	"github.com/mdpsec/huntdeck/internal/platform/intigriti"
	"github.com/mdpsec/huntdeck/internal/platform/issuehunt"
	"github.com/mdpsec/huntdeck/internal/platform/vulbox"
	"github.com/mdpsec/huntdeck/internal/platform/yeswehack"
	"github.com/mdpsec/huntdeck/internal/scheduler"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
	"github.com/mdpsec/huntdeck/internal/testcreds"
	"github.com/mdpsec/huntdeck/internal/version"
	"github.com/mdpsec/huntdeck/internal/web"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// configured is a platform built from config, plus its polling settings.
// Pass the embedded Platform, not configured itself, to the syncer and
// scheduler: the wrapper hides optional interfaces such as
// platform.KeepAliver and platform.StatsFetcher.
type configured struct {
	platform.Platform
	fullInterval, quickInterval time.Duration
	concurrency                 int
	autoAccept                  bool // accept invitations as they come
}

// newOnePasswordClient constructs a 1Password Service Account or Connect
// client from configuration, stamping HuntDeck's integration version.
func newOnePasswordClient(ctx context.Context, cfg config.OnePassword) (onepassword.Client, error) {
	return onepassword.New(ctx, onepassword.Options{
		Provider:           cfg.Provider,
		Token:              cfg.Token.Reveal(),
		URL:                cfg.URL,
		Vault:              cfg.Vault,
		Proxy:              cfg.Proxy.Reveal(),
		IntegrationVersion: version.Display(),
	})
}

const onePasswordResolveTimeout = 15 * time.Second

type opField struct {
	str    *string
	secret *config.Secret
	// Leave a live OTP reference for clients that can fetch it at sign-in.
	deferOTP bool
}

func (f opField) value() string {
	if f.str != nil {
		return *f.str
	}
	return f.secret.Reveal()
}

func (f opField) set(v string) {
	if f.str != nil {
		*f.str = v
		return
	}
	*f.secret = config.Secret(v)
}

func redactOnePasswordErr(err error, cfg config.OnePassword, refs ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, s := range []string{cfg.Token.Reveal(), cfg.Proxy.Reveal()} {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	for _, r := range refs {
		if r != "" {
			msg = strings.ReplaceAll(msg, r, "[REDACTED]")
		}
	}
	return firstLine(msg)
}

// unresolvedProxyHost is assigned when HUNTDECK_PROXY is an op:// reference
// that fails to resolve, ensuring traffic fails closed instead of bypassing the proxy.
const unresolvedProxyHost = "1password-unresolved.invalid:1"

type opNamedRef struct {
	group string
	field string
	ref   string
}

// collectConfigOnePasswordRefs returns all op:// references configured across
// platforms and integrations in cfg.
func collectConfigOnePasswordRefs(cfg config.Config) []opNamedRef {
	var out []opNamedRef
	add := func(group, field, v string) {
		if onepassword.IsReference(v) {
			out = append(out, opNamedRef{group: group, field: field, ref: strings.TrimSpace(v)})
		}
	}
	add(hackerone.Name, "H1_USERNAME", cfg.HackerOne.Username)
	add(hackerone.Name, "H1_TOKEN", cfg.HackerOne.Token.Reveal())
	add(hackerone.Name, "H1_EMAIL", cfg.HackerOne.Email)
	add(hackerone.Name, "H1_PASSWORD", cfg.HackerOne.Password.Reveal())
	add(hackerone.Name, "H1_TOTP_SECRET", cfg.HackerOne.TOTPSecret.Reveal())

	add(bugcrowd.Name, "BC_EMAIL", cfg.Bugcrowd.Email)
	add(bugcrowd.Name, "BC_PASSWORD", cfg.Bugcrowd.Password.Reveal())
	add(bugcrowd.Name, "BC_TOTP_SECRET", cfg.Bugcrowd.TOTPSecret.Reveal())
	add(bugcrowd.Name, "BC_SESSION", cfg.Bugcrowd.Session.Reveal())

	add(intigriti.Name, "IT_TOKEN", cfg.Intigriti.Token.Reveal())
	add(intigriti.Name, "IT_EMAIL", cfg.Intigriti.Email)
	add(intigriti.Name, "IT_PASSWORD", cfg.Intigriti.Password.Reveal())
	add(intigriti.Name, "IT_TOTP_SECRET", cfg.Intigriti.TOTPSecret.Reveal())

	add(yeswehack.Name, "YWH_EMAIL", cfg.YesWeHack.Email)
	add(yeswehack.Name, "YWH_PASSWORD", cfg.YesWeHack.Password.Reveal())
	add(yeswehack.Name, "YWH_TOTP_SECRET", cfg.YesWeHack.TOTPSecret.Reveal())
	add(yeswehack.Name, "YWH_TOKEN", cfg.YesWeHack.Token.Reveal())

	add(vulbox.Name, "VB_ACCOUNT", cfg.VulBox.Account)
	add(vulbox.Name, "VB_PASSWORD", cfg.VulBox.Password.Reveal())
	add(vulbox.Name, "VB_TOTP_SECRET", cfg.VulBox.TOTPSecret.Reveal())
	add(vulbox.Name, "VB_SESSION", cfg.VulBox.Session.Reveal())

	add(issuehunt.Name, "IH_API_KEY", cfg.IssueHunt.APIKey.Reveal())

	add(gobugfree.Name, "GBF_EMAIL", cfg.GObugfree.Email)
	add(gobugfree.Name, "GBF_PASSWORD", cfg.GObugfree.Password.Reveal())
	add(gobugfree.Name, "GBF_TOTP_SECRET", cfg.GObugfree.TOTPSecret.Reveal())
	add(gobugfree.Name, "GBF_TOKEN", cfg.GObugfree.Token.Reveal())

	add(inspectiv.Name, "INS_EMAIL", cfg.Inspectiv.Email)
	add(inspectiv.Name, "INS_PASSWORD", cfg.Inspectiv.Password.Reveal())
	add(inspectiv.Name, "INS_TOKEN", cfg.Inspectiv.Token.Reveal())

	add(cyberbay.Name, "CB_EMAIL", cfg.CyberBay.Email)
	add(cyberbay.Name, "CB_PASSWORD", cfg.CyberBay.Password.Reveal())
	add(cyberbay.Name, "CB_TOTP_SECRET", cfg.CyberBay.TOTPSecret.Reveal())
	add(cyberbay.Name, "CB_TOKEN", cfg.CyberBay.Token.Reveal())

	add(config.GroupHuntMail, "HUNTMAIL_URL", cfg.HuntMail.URL.Reveal())
	add(config.GroupHuntMail, "HUNTMAIL_API_KEY", cfg.HuntMail.Key.Reveal())
	add(config.GroupNetwork, "HUNTDECK_PROXY", cfg.ProxyRef.Reveal())
	add(config.GroupAI, "HUNTDECK_AI_KEY", cfg.AIKey.Reveal())
	add(config.GroupPojia, "HUNTDECK_POJIA_KEY", cfg.PojiaKey.Reveal())
	add(config.GroupScan, "HUNTDECK_SCAN_KEY", cfg.ScanKey.Reveal())
	add(config.GroupJev, "HUNTDECK_JEV_KEY", cfg.JevKey.Reveal())
	add(config.GroupJev, "HUNTDECK_JEV_PROXY", cfg.JevProxy)
	return out
}

// applyOnePasswordEnvironment loads allowed variables from a configured
// 1Password Environment (Service Account mode) as fallbacks beneath explicit
// app_settings values without ever overriding bootstrap, access-gate, or
// 1Password settings. Errors are redacted and returned without failing startup.
func applyOnePasswordEnvironment(ctx context.Context, client onepassword.Client, saved *overrides.Saved, cfg config.Config, log *slog.Logger) (config.Config, string) {
	if cfg.OnePassword.Environment == "" || cfg.ReadOnly {
		return cfg, ""
	}
	ec, ok := client.(onepassword.EnvironmentClient)
	if !ok {
		return cfg, "1Password Environments require Service Account mode"
	}
	rctx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	secrets, err := ec.ListEnvironmentSecrets(rctx, cfg.OnePassword.Environment, true)
	if err != nil {
		return cfg, redactOnePasswordErr(err, cfg.OnePassword)
	}
	envMap := make(map[string]string, len(secrets))
	var secretValues []string
	ignored := 0
	for _, s := range secrets {
		name := strings.TrimSpace(s.Name)
		if !config.IsOnePasswordEnvironmentField(name) {
			ignored++
			continue
		}
		if strings.TrimSpace(s.Value) == "" {
			continue
		}
		envMap[name] = s.Value
		secretValues = append(secretValues, s.Value)
	}
	if ignored > 0 && log != nil {
		log.Warn("1Password Environment ignored disallowed variables", "count", ignored)
	}
	if len(envMap) == 0 {
		return cfg, ""
	}
	if saved == nil {
		return cfg, "application settings unavailable"
	}
	baseSrc, _, err := saved.Source(ctx)
	if err != nil {
		return cfg, redactOnePasswordErr(err, cfg.OnePassword, secretValues...)
	}
	merged, err := config.Load(baseSrc.Fallback(envMap))
	if err != nil {
		return cfg, redactOnePasswordErr(err, cfg.OnePassword, secretValues...)
	}
	// Defensive safety: keep bootstrap, access-gate, and 1Password config unchanged.
	merged.OnePassword = cfg.OnePassword
	merged.DataDir = cfg.DataDir
	merged.Listen = cfg.Listen
	merged.Password = cfg.Password
	merged.AllowedHosts = cfg.AllowedHosts
	merged.ReadOnly = cfg.ReadOnly
	return merged, ""
}

// resolveOnePasswordVaultID selects a vault by explicit override, CredsVault,
// Vault (matching ID or case-insensitive title), or the first accessible vault.
func resolveOnePasswordVaultID(ctx context.Context, client onepassword.Client, explicit string, opCfg config.OnePassword) (string, error) {
	if client == nil {
		return "", errors.New("1Password client unavailable")
	}
	vaults, err := client.ListVaults(ctx)
	if err != nil {
		return "", err
	}
	pref := strings.TrimSpace(explicit)
	if pref == "" {
		pref = strings.TrimSpace(opCfg.CredsVault)
	}
	if pref == "" {
		pref = strings.TrimSpace(opCfg.Vault)
	}
	if pref != "" {
		for _, v := range vaults {
			if v.ID == pref || strings.EqualFold(v.Title, pref) {
				return v.ID, nil
			}
		}
		return "", fmt.Errorf("1Password vault %q not found", pref)
	}
	if len(vaults) == 0 {
		return "", errors.New("no accessible 1Password vaults found")
	}
	return vaults[0].ID, nil
}

// newTestCredSyncer returns a testcreds.Options.OnCredentialReady callback that
// lazily resolves the target vault ID and upserts held program test credentials
// into 1Password without ever logging secret values.
func newTestCredSyncer(client onepassword.Client, opCfg config.OnePassword, log *slog.Logger) func(ctx context.Context, platformName, handle, programName, programURL string, cred testcreds.Credential) {
	var (
		mu      sync.Mutex
		vaultID string
	)
	return func(ctx context.Context, platformName, handle, programName, programURL string, cred testcreds.Credential) {
		mu.Lock()
		vid := vaultID
		mu.Unlock()
		if vid == "" {
			resolved, err := resolveOnePasswordVaultID(ctx, client, "", opCfg)
			if err != nil {
				if log != nil {
					log.Warn("1Password test credential sync skipped", "platform", platformName, "handle", handle, "scope", cred.Scope, "err", redactOnePasswordErr(err, opCfg))
				}
				return
			}
			mu.Lock()
			vaultID = resolved
			vid = resolved
			mu.Unlock()
		}
		params, syncTag, secrets := onepassword.BuildTestCredentialItem(vid, onepassword.TestCredentialItemInput{
			Platform:     platformName,
			Handle:       handle,
			ProgramName:  programName,
			ProgramURL:   programURL,
			ScopeID:      cred.ScopeID,
			Scope:        cred.Scope,
			Username:     cred.Username,
			Password:     cred.Password,
			Details:      cred.Details,
			Instructions: cred.Instructions,
			Values:       cred.Values,
			ClaimedAt:    cred.ClaimedAt,
			ChangedAt:    cred.ChangedAt,
		})
		_, created, err := onepassword.UpsertItem(ctx, client, params, syncTag)
		if err != nil {
			if log != nil {
				log.Warn("1Password test credential sync failed", "platform", platformName, "handle", handle, "scope", cred.Scope, "err", redactOnePasswordErr(err, opCfg, secrets...))
			}
			return
		}
		if log != nil {
			log.Info("1Password test credential synced", "platform", platformName, "handle", handle, "scope", cred.Scope, "created", created)
		}
	}
}

// resolveOnePasswordPlatforms resolves any op:// secret references across all
// nine platforms and six integration groups into a copy of cfg.
func resolveOnePasswordPlatforms(ctx context.Context, client onepassword.Client, cfg config.Config, log *slog.Logger) (config.Config, map[string]string) {
	return resolveOnePasswordConfig(ctx, client, cfg, log)
}

// resolveOnePasswordConfig resolves any op:// secret references across all
// nine platforms and six integration groups in one batched pass without
// mutating cfg. Failures are isolated per group; proxy failures fail closed.
func resolveOnePasswordConfig(ctx context.Context, client onepassword.Client, cfg config.Config, log *slog.Logger) (config.Config, map[string]string) {
	runtimeCfg := cfg
	type opGroup struct {
		name     string
		fields   []opField
		validate func() error
		clear    func()
	}
	groups := []opGroup{
		{
			name: hackerone.Name,
			fields: []opField{
				{str: &runtimeCfg.HackerOne.Username},
				{secret: &runtimeCfg.HackerOne.Token},
				{str: &runtimeCfg.HackerOne.Email},
				{secret: &runtimeCfg.HackerOne.Password},
				{secret: &runtimeCfg.HackerOne.TOTPSecret, deferOTP: true},
			},
			clear: func() {
				runtimeCfg.HackerOne.Username = ""
				runtimeCfg.HackerOne.Token = ""
				runtimeCfg.HackerOne.Email = ""
				runtimeCfg.HackerOne.Password = ""
				runtimeCfg.HackerOne.TOTPSecret = ""
			},
		},
		{
			name: bugcrowd.Name,
			fields: []opField{
				{str: &runtimeCfg.Bugcrowd.Email},
				{secret: &runtimeCfg.Bugcrowd.Password},
				{secret: &runtimeCfg.Bugcrowd.TOTPSecret, deferOTP: true},
				{secret: &runtimeCfg.Bugcrowd.Session},
			},
			clear: func() {
				runtimeCfg.Bugcrowd.Email = ""
				runtimeCfg.Bugcrowd.Password = ""
				runtimeCfg.Bugcrowd.TOTPSecret = ""
				runtimeCfg.Bugcrowd.Session = ""
				runtimeCfg.Bugcrowd.PublicOnly = false
			},
		},
		{
			name: intigriti.Name,
			fields: []opField{
				{secret: &runtimeCfg.Intigriti.Token},
				{str: &runtimeCfg.Intigriti.Email},
				{secret: &runtimeCfg.Intigriti.Password},
				{secret: &runtimeCfg.Intigriti.TOTPSecret, deferOTP: true},
			},
			clear: func() {
				runtimeCfg.Intigriti.Token = ""
				runtimeCfg.Intigriti.Email = ""
				runtimeCfg.Intigriti.Password = ""
				runtimeCfg.Intigriti.TOTPSecret = ""
			},
		},
		{
			name: yeswehack.Name,
			fields: []opField{
				{str: &runtimeCfg.YesWeHack.Email},
				{secret: &runtimeCfg.YesWeHack.Password},
				{secret: &runtimeCfg.YesWeHack.TOTPSecret, deferOTP: true},
				{secret: &runtimeCfg.YesWeHack.Token},
			},
			clear: func() {
				runtimeCfg.YesWeHack.Email = ""
				runtimeCfg.YesWeHack.Password = ""
				runtimeCfg.YesWeHack.TOTPSecret = ""
				runtimeCfg.YesWeHack.Token = ""
				runtimeCfg.YesWeHack.PublicOnly = false
			},
		},
		{
			name: vulbox.Name,
			fields: []opField{
				{str: &runtimeCfg.VulBox.Account},
				{secret: &runtimeCfg.VulBox.Password},
				{secret: &runtimeCfg.VulBox.TOTPSecret, deferOTP: true},
				{secret: &runtimeCfg.VulBox.Session},
			},
			clear: func() {
				runtimeCfg.VulBox.Account = ""
				runtimeCfg.VulBox.Password = ""
				runtimeCfg.VulBox.TOTPSecret = ""
				runtimeCfg.VulBox.Session = ""
				runtimeCfg.VulBox.PublicOnly = false
			},
		},
		{
			name: issuehunt.Name,
			fields: []opField{
				{secret: &runtimeCfg.IssueHunt.APIKey},
			},
			clear: func() {
				runtimeCfg.IssueHunt.APIKey = ""
				runtimeCfg.IssueHunt.PublicOnly = false
			},
		},
		{
			name: gobugfree.Name,
			fields: []opField{
				{str: &runtimeCfg.GObugfree.Email},
				{secret: &runtimeCfg.GObugfree.Password},
				{secret: &runtimeCfg.GObugfree.TOTPSecret, deferOTP: true},
				{secret: &runtimeCfg.GObugfree.Token},
			},
			clear: func() {
				runtimeCfg.GObugfree.Email = ""
				runtimeCfg.GObugfree.Password = ""
				runtimeCfg.GObugfree.TOTPSecret = ""
				runtimeCfg.GObugfree.Token = ""
				runtimeCfg.GObugfree.PublicOnly = false
			},
		},
		{
			name: inspectiv.Name,
			fields: []opField{
				{str: &runtimeCfg.Inspectiv.Email},
				{secret: &runtimeCfg.Inspectiv.Password},
				{secret: &runtimeCfg.Inspectiv.Token},
			},
			clear: func() {
				runtimeCfg.Inspectiv.Email = ""
				runtimeCfg.Inspectiv.Password = ""
				runtimeCfg.Inspectiv.Token = ""
			},
		},
		{
			name: cyberbay.Name,
			fields: []opField{
				{str: &runtimeCfg.CyberBay.Email},
				{secret: &runtimeCfg.CyberBay.Password},
				{secret: &runtimeCfg.CyberBay.TOTPSecret, deferOTP: true},
				{secret: &runtimeCfg.CyberBay.Token},
			},
			clear: func() {
				runtimeCfg.CyberBay.Email = ""
				runtimeCfg.CyberBay.Password = ""
				runtimeCfg.CyberBay.TOTPSecret = ""
				runtimeCfg.CyberBay.Token = ""
			},
		},
		{
			name: config.GroupHuntMail,
			fields: []opField{
				{secret: &runtimeCfg.HuntMail.URL},
				{secret: &runtimeCfg.HuntMail.Key},
			},
			validate: func() error {
				if runtimeCfg.HuntMail.URL == "" {
					return nil
				}
				return config.ValidateHuntMailURL(runtimeCfg.HuntMail.URL.Reveal())
			},
			clear: func() {
				runtimeCfg.HuntMail.URL = ""
				runtimeCfg.HuntMail.Key = ""
			},
		},
		{
			name: config.GroupNetwork,
			fields: []opField{
				{secret: &runtimeCfg.ProxyRef},
			},
			validate: func() error {
				raw := runtimeCfg.ProxyRef.Reveal()
				if raw == "" {
					return nil
				}
				u, err := config.ParseProxyURL(raw)
				if err != nil {
					return err
				}
				runtimeCfg.Proxy = u
				runtimeCfg.ProxyRef = ""
				return nil
			},
			clear: func() {
				// Fail closed so traffic never silently leaks over direct egress.
				runtimeCfg.Proxy = &url.URL{Scheme: "http", Host: unresolvedProxyHost}
				runtimeCfg.ProxyRef = ""
			},
		},
		{
			name: config.GroupAI,
			fields: []opField{
				{secret: &runtimeCfg.AIKey},
			},
			clear: func() {
				runtimeCfg.AIBaseURL = ""
				runtimeCfg.AIModel = ""
				runtimeCfg.AIKey = ""
			},
		},
		{
			name: config.GroupPojia,
			fields: []opField{
				{secret: &runtimeCfg.PojiaKey},
			},
			clear: func() {
				runtimeCfg.PojiaKey = ""
			},
		},
		{
			name: config.GroupScan,
			fields: []opField{
				{secret: &runtimeCfg.ScanKey},
			},
			clear: func() {
				runtimeCfg.ScanKey = ""
			},
		},
		{
			name: config.GroupJev,
			fields: []opField{
				{secret: &runtimeCfg.JevKey},
				{str: &runtimeCfg.JevProxy},
			},
			validate: func() error {
				if runtimeCfg.JevProxy == "" {
					return nil
				}
				_, err := config.ParseProxyURL(runtimeCfg.JevProxy)
				return err
			},
			clear: func() {
				// Fail closed so decision requests never bypass a configured proxy.
				runtimeCfg.JevKey = ""
				runtimeCfg.JevProxy = ""
			},
		},
	}

	type pendingRef struct {
		field opField
		ref   string
	}
	pendingByGroup := make([][]pendingRef, len(groups))
	var allRefs []string
	for i, g := range groups {
		for _, f := range g.fields {
			v := f.value()
			if onepassword.IsReference(v) {
				if f.deferOTP && client != nil && onepassword.IsOTPReference(v) {
					f.set("") // loginSources owns the reference; no startup code or seed
					continue
				}
				ref := strings.TrimSpace(v)
				pendingByGroup[i] = append(pendingByGroup[i], pendingRef{field: f, ref: ref})
				allRefs = append(allRefs, ref)
			}
		}
	}
	if len(allRefs) == 0 {
		return runtimeCfg, nil
	}

	var opErrors map[string]string
	recordError := func(g opGroup, msg string) {
		g.clear()
		if opErrors == nil {
			opErrors = make(map[string]string)
		}
		opErrors[g.name] = msg
		if log != nil {
			log.Warn("1Password credential resolution failed; group disabled", "group", g.name, "err", msg)
		}
	}

	if client == nil {
		for i, g := range groups {
			if len(pendingByGroup[i]) > 0 {
				recordError(g, "1Password client unavailable")
			}
		}
		return runtimeCfg, opErrors
	}

	rctx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	resolvedMap, errMap := onepassword.ResolveAll(rctx, client, allRefs)

	for i, g := range groups {
		refs := pendingByGroup[i]
		if len(refs) == 0 {
			continue
		}
		var failMsg string
		vals := make([]string, len(refs))
		for j, item := range refs {
			if err, failed := errMap[item.ref]; failed {
				failMsg = redactOnePasswordErr(err, cfg.OnePassword, item.ref)
				break
			}
			val, ok := resolvedMap[item.ref]
			if !ok {
				failMsg = "1Password reference did not return a value"
				break
			}
			vals[j] = val
		}
		if failMsg != "" {
			recordError(g, failMsg)
			continue
		}
		for j, item := range refs {
			item.field.set(vals[j])
		}
		if g.validate != nil {
			if err := g.validate(); err != nil {
				recordError(g, redactOnePasswordErr(err, cfg.OnePassword, vals...))
			}
		}
	}
	return runtimeCfg, opErrors
}

// resolveOnePasswordForCLI opens a temporary 1Password client only when cfg
// actually contains op:// references, resolves them into a copy of cfg, and
// closes the client immediately.
func resolveOnePasswordForCLI(ctx context.Context, cfg config.Config, log *slog.Logger) (config.Config, map[string]string) {
	if cfg.ReadOnly || len(collectConfigOnePasswordRefs(cfg)) == 0 {
		return cfg, nil
	}
	runtimeCfg, client, opErrors := prepareOnePasswordRuntime(ctx, cfg, log)
	if client != nil {
		_ = client.Close()
	}
	return runtimeCfg, opErrors
}

// prepareOnePasswordRuntime opens a 1Password client and resolves op://
// credentials for CLI commands. When 1Password is disabled or the install is
// read-only it returns cfg immediately with zero network I/O.
func prepareOnePasswordRuntime(ctx context.Context, cfg config.Config, log *slog.Logger) (config.Config, onepassword.Client, map[string]string) {
	if !cfg.OnePassword.Enabled() || cfg.ReadOnly {
		return cfg, nil, nil
	}
	opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	client, opErr := newOnePasswordClient(opCtx, cfg.OnePassword)
	cancel()
	runtimeCfg, opErrors := resolveOnePasswordConfig(ctx, client, cfg, log)
	if opErr != nil {
		msg := redactOnePasswordErr(opErr, cfg.OnePassword)
		if log != nil {
			log.Warn("1Password client unavailable", "err", msg)
		}
		if opErrors == nil {
			opErrors = make(map[string]string)
		}
		opErrors["onepassword"] = msg
	}
	return runtimeCfg, client, opErrors
}

// buildPlatforms returns every platform that has credentials configured.
// Website logins run in host's tabs.
func buildPlatforms(cfg config.Config, host *weblogin.Host, logins map[string]weblogin.Sources) ([]configured, error) {
	var out []configured
	if h := cfg.HackerOne; h.Enabled() {
		o := hackerone.Options{
			LoginSources: logins[hackerone.Name],
			Username:     h.Username,
			Token:        h.Token.Reveal(),
			HTTP:         httpclient.New(httpclient.Options{RatePerSecond: h.RatePerSecond, Burst: 2, Proxy: cfg.Proxy}),
		}
		if h.Email != "" {
			// The website login keeps its session in this jar, saved in the
			// data directory so a restart reuses it; the login browser's
			// profile keeps the remembered login. A changed H1_EMAIL starts
			// afresh, the browser's profile too (others' logins in it are
			// remembered again at their next login).
			jarPath := filepath.Join(cfg.DataDir, "sessions", "hackerone.json")
			profile := host.Chrome().Profile
			loginState := filepath.Join(cfg.DataDir, "sessions", "hackerone-login.json")
			if _, err := sessionjar.Claim(filepath.Join(cfg.DataDir, "sessions", "hackerone-account"), h.Email,
				jarPath, profile, loginState); err != nil {
				return nil, fmt.Errorf("hackerone: %w", err)
			}
			jar, err := sessionjar.Open(jarPath, "hackerone.com")
			if err != nil {
				return nil, err
			}
			o.Email, o.Password, o.TOTPSecret = h.Email, h.Password.Reveal(), h.TOTPSecret.Reveal()
			o.Jar, o.WebHTTP = jar, httpclient.New(httpclient.Options{RatePerSecond: 1, Burst: 2, Proxy: cfg.Proxy, Jar: jar})
			o.Browser, o.LoginState = host, loginState
			host.Register(hackerone.Name, hackerone.WebHome, jar)
		}
		c, err := hackerone.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: h.FullInterval, quickInterval: h.QuickInterval, concurrency: h.Concurrency, autoAccept: h.AutoAccept})
	}
	if b := cfg.Bugcrowd; b.Enabled() {
		o := bugcrowd.Options{
			LoginSources: logins[bugcrowd.Name],
			Session:      b.Session.Reveal(),
			Email:        b.Email,
			Password:     b.Password.Reveal(),
			TOTPSecret:   b.TOTPSecret.Reveal(),
			HTTP:         httpclient.Options{RatePerSecond: b.RatePerSecond, Proxy: cfg.Proxy},
		}
		if b.Email != "" {
			// The login runs in the login browser; its session (bugcrowd.com,
			// the identity service and Okta's cookies) is saved so a restart
			// carries on with it. A changed BC_EMAIL starts afresh. The
			// shared browser profile isn't the account's alone, so it stays.
			dir := filepath.Join(cfg.DataDir, "sessions")
			jarPath, loginState := filepath.Join(dir, "bugcrowd.json"), filepath.Join(dir, "bugcrowd-login.json")
			if _, err := sessionjar.Claim(filepath.Join(dir, "bugcrowd-account"), b.Email, jarPath, loginState); err != nil {
				return nil, fmt.Errorf("bugcrowd: %w", err)
			}
			jar, err := sessionjar.Open(jarPath, "bugcrowd.com", "identity.bugcrowd.com", "login.hackers.bugcrowd.com")
			if err != nil {
				return nil, err
			}
			o.Browser, o.Jar, o.LoginState = host, jar, loginState
			host.Register(bugcrowd.Name, bugcrowd.WebHome, jar)
		}
		c, err := bugcrowd.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: b.FullInterval, quickInterval: b.QuickInterval, concurrency: b.Concurrency, autoAccept: b.AutoAccept})
	}
	if it := cfg.Intigriti; it.Enabled() {
		// The web login keeps its session in this jar, saved in the data
		// directory so a restart reuses it rather than logging in again;
		// redirects may go to the login site and back, and never carry the
		// API token.
		jarPath := filepath.Join(cfg.DataDir, "sessions", "intigriti.json")
		profile := host.Chrome().Profile
		loginState := filepath.Join(cfg.DataDir, "sessions", "intigriti-login.json")
		if it.Email != "" {
			// A saved session is the account's that signed in: a changed
			// IT_EMAIL starts the web login afresh.
			if _, err := sessionjar.Claim(filepath.Join(cfg.DataDir, "sessions", "intigriti-account"), it.Email,
				jarPath, profile, loginState); err != nil {
				return nil, fmt.Errorf("intigriti: %w", err)
			}
		}
		jar, err := sessionjar.Open(jarPath, "login.intigriti.com", "app.intigriti.com")
		if err != nil {
			return nil, err
		}
		c, err := intigriti.New(intigriti.Options{
			LoginSources: logins[intigriti.Name],
			Token:        it.Token.Reveal(),
			HTTP: httpclient.New(httpclient.Options{RatePerSecond: it.RatePerSecond, Burst: 2, Proxy: cfg.Proxy, Jar: jar,
				RedirectHosts: []string{"login.intigriti.com", "app.intigriti.com"}}),
			Email: it.Email, Password: it.Password.Reveal(), TOTPSecret: it.TOTPSecret.Reveal(),
			Browser: host, Jar: jar, LoginState: loginState,
		})
		if err != nil {
			return nil, err
		}
		if it.Email != "" {
			host.Register(intigriti.Name, intigriti.WebHome, jar)
		}
		out = append(out, configured{Platform: c, fullInterval: it.FullInterval, quickInterval: it.QuickInterval, concurrency: it.Concurrency, autoAccept: it.AutoAccept})
	}
	if y := cfg.YesWeHack; y.Enabled() {
		o := yeswehack.Options{
			LoginSources: logins[yeswehack.Name],
			Email:        y.Email,
			Password:     y.Password.Reveal(),
			TOTPSecret:   y.TOTPSecret.Reveal(),
			Token:        y.Token.Reveal(),
			HTTP:         httpclient.New(httpclient.Options{RatePerSecond: y.RatePerSecond, Burst: 2, Proxy: cfg.Proxy}),
		}
		if y.Email != "" {
			// The login runs in the login browser, and the web app's token is
			// saved so a restart carries on with it. A changed YWH_EMAIL
			// starts afresh (the shared profile stays, as for Bugcrowd).
			dir := filepath.Join(cfg.DataDir, "sessions")
			tokenFile, loginState := filepath.Join(dir, "yeswehack-token"), filepath.Join(dir, "yeswehack-login.json")
			if _, err := sessionjar.Claim(filepath.Join(dir, "yeswehack-account"), y.Email, tokenFile, loginState); err != nil {
				return nil, fmt.Errorf("yeswehack: %w", err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
			o.Browser, o.TokenFile, o.LoginState = host, tokenFile, loginState
		}
		c, err := yeswehack.New(o)
		if err != nil {
			return nil, err
		}
		if y.Email != "" {
			host.Register(yeswehack.Name, yeswehack.WebHome, c.BrowserSession())
		}
		out = append(out, configured{Platform: c, fullInterval: y.FullInterval, quickInterval: y.QuickInterval, concurrency: y.Concurrency})
	}
	var proxyURL string
	if cfg.Proxy != nil {
		proxyURL = cfg.Proxy.String()
	}
	if vb := cfg.VulBox; vb.Enabled() {
		o := vulbox.Options{
			LoginSources: logins[vulbox.Name],
			Account:      vb.Account,
			Password:     vb.Password.Reveal(),
			TOTPSecret:   vb.TOTPSecret.Reveal(),
			Session:      vb.Session.Reveal(),
			AutoJoin:     vb.AutoJoin,
			PublicOnly:   vb.PublicOnly,
			Rate:         vb.Rate,
			Concurrency:  vb.Concurrency,
			ProxyURL:     proxyURL,
			Log:          slog.Default(),
		}
		if !vb.PublicOnly && vb.Account != "" {
			// The login runs in the login browser; its cookies across the
			// VulBox origins are saved so a restart carries on with them. A
			// changed VB_ACCOUNT starts afresh (the shared profile stays, as
			// for Bugcrowd).
			jar, loginState, err := openPlatformSession(cfg.DataDir, vulbox.Name, vb.Account,
				"vulbox.com", "www.vulbox.com", "user.vulbox.com", "vapi.vulbox.com")
			if err != nil {
				return nil, err
			}
			o.WebHost, o.Jar, o.LoginState = host, jar, loginState
			if host != nil {
				host.Register(vulbox.Name, vulbox.WebHome, jar)
			}
		}
		c, err := vulbox.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: vb.FullInterval, quickInterval: vb.QuickInterval, concurrency: vb.Concurrency})
	}
	if ih := cfg.IssueHunt; ih.Enabled() {
		c, err := issuehunt.New(issuehunt.Options{
			APIKey:      ih.APIKey.Reveal(),
			PublicOnly:  ih.PublicOnly,
			Rate:        ih.Rate,
			Concurrency: ih.Concurrency,
			ProxyURL:    proxyURL,
			Log:         slog.Default(),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: ih.FullInterval, quickInterval: ih.QuickInterval, concurrency: ih.Concurrency})
	}
	if gbf := cfg.GObugfree; gbf.Enabled() {
		o := gobugfree.Options{
			LoginSources: logins[gobugfree.Name],
			Email:        gbf.Email,
			Password:     gbf.Password.Reveal(),
			TOTPSecret:   gbf.TOTPSecret.Reveal(),
			Token:        gbf.Token.Reveal(),
			PublicOnly:   gbf.PublicOnly,
			Rate:         gbf.Rate,
			Concurrency:  gbf.Concurrency,
			ProxyURL:     proxyURL,
			Log:          slog.Default(),
		}
		if !gbf.PublicOnly && gbf.Email != "" {
			jar, loginState, err := openPlatformSession(cfg.DataDir, gobugfree.Name, gbf.Email,
				"app.gobugfree.com", "id.gobugfree.com", "gobugfree.com")
			if err != nil {
				return nil, err
			}
			o.WebHost, o.Jar, o.LoginState = host, jar, loginState
			if host != nil {
				host.Register(gobugfree.Name, gobugfree.WebHome, jar)
			}
		}
		if !gbf.PublicOnly && !cfg.ReadOnly && cfg.DataDir != "" {
			cache, err := sessionjar.NewOAuthFile(cfg.DataDir, gobugfree.Name, gbf.Email, gbf.Token.Reveal())
			if err != nil {
				return nil, fmt.Errorf("gobugfree: open encrypted session: %w", err)
			}
			o.OAuth = cache
		}
		c, err := gobugfree.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: gbf.FullInterval, quickInterval: gbf.QuickInterval, concurrency: gbf.Concurrency})
	}
	if ins := cfg.Inspectiv; ins.Enabled() {
		o := inspectiv.Options{
			LoginSources: logins[inspectiv.Name],
			Email:        ins.Email,
			Password:     ins.Password.Reveal(),
			Token:        ins.Token.Reveal(),
			Rate:         ins.Rate,
			Concurrency:  ins.Concurrency,
			ProxyURL:     proxyURL,
			Log:          slog.Default(),
		}
		if ins.Email != "" {
			jar, loginState, err := openPlatformSession(cfg.DataDir, inspectiv.Name, ins.Email,
				"app.inspectiv.com", "api.bounty.inspectiv.com", "inspectiv.com")
			if err != nil {
				return nil, err
			}
			o.WebHost, o.Jar, o.LoginState = host, jar, loginState
			if host != nil {
				host.Register(inspectiv.Name, inspectiv.WebHome, jar)
			}
		}
		c, err := inspectiv.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: ins.FullInterval, quickInterval: ins.QuickInterval, concurrency: ins.Concurrency})
	}
	if cb := cfg.CyberBay; cb.Enabled() {
		o := cyberbay.Options{
			LoginSources: logins[cyberbay.Name],
			Email:        cb.Email,
			Password:     cb.Password.Reveal(),
			TOTPSecret:   cb.TOTPSecret.Reveal(),
			Token:        cb.Token.Reveal(),
			Rate:         cb.Rate,
			Concurrency:  cb.Concurrency,
			ProxyURL:     proxyURL,
			Log:          slog.Default(),
		}
		accountKey := cmp.Or(cb.Email, "token")
		jar, loginState, err := openPlatformSession(cfg.DataDir, cyberbay.Name, accountKey,
			"api.cyberbay.tech", "community.cyberbay.tech", "cyberbay.tech")
		if err != nil {
			return nil, err
		}
		o.Jar = jar
		if cb.Email != "" {
			o.WebHost, o.LoginState = host, loginState
		}
		if host != nil && (cb.Email != "" || cb.TOTPSecret != "") {
			host.Register(cyberbay.Name, cyberbay.WebHome, jar)
		}
		c, err := cyberbay.New(o)
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: cb.FullInterval, quickInterval: cb.QuickInterval, concurrency: cb.Concurrency})
	}
	// Custom sources: platforms HuntDeck has no client for, read from a
	// document a script of the user's writes. New programs are picked up
	// every quarter of the full interval.
	for _, src := range cfg.Sources.List {
		var client *httpclient.Client
		if !filepath.IsAbs(src.Location) {
			client = httpclient.New(httpclient.Options{RatePerSecond: 1, Burst: 1, Proxy: cfg.Proxy})
		}
		c, err := custom.New(custom.Options{Name: src.Name, Location: src.Location, HTTP: client})
		if err != nil {
			return nil, err
		}
		out = append(out, configured{Platform: c, fullInterval: cfg.Sources.Interval, quickInterval: cfg.Sources.Interval / 4, concurrency: 4})
	}
	return out, nil
}

// openPlatformSession claims the persisted session jar and login-state path
// for a platform account without wiping the shared browser profile.
func openPlatformSession(dataDir, name, account string, hosts ...string) (*sessionjar.Jar, string, error) {
	dir := filepath.Join(dataDir, "sessions")
	jarPath := filepath.Join(dir, name+".json")
	loginState := filepath.Join(dir, name+"-login.json")
	if _, err := sessionjar.Claim(filepath.Join(dir, name+"-account"), account, jarPath, loginState); err != nil {
		return nil, "", fmt.Errorf("%s: %w", name, err)
	}
	jar, err := sessionjar.Open(jarPath, hosts...)
	if err != nil {
		return nil, "", err
	}
	return jar, loginState, nil
}

// loginBrowser is the one Chrome website logins share, a tab each,
// through the same proxy as the platforms' API calls, shown on display
// ("": a display of its own). Its profile is kept in the data directory.
func loginBrowser(cfg config.Config, display string, log *slog.Logger) *weblogin.Host {
	dir := filepath.Join(cfg.DataDir, "chrome")
	profile := filepath.Join(dir, "browser")
	// Each platform had a browser of its own until November 2026. Intigriti's
	// profile carries on as the shared one: its login page scores the
	// browser's history (reCAPTCHA). HackerOne's remembered login is
	// typed again at its next login.
	if _, err := os.Stat(profile); errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(filepath.Join(dir, "intigriti"), profile); err == nil {
			log.Info("login browser: Intigriti's profile is now the shared one")
		}
		if err := os.RemoveAll(filepath.Join(dir, "hackerone")); err != nil {
			log.Warn("login browser: old HackerOne profile not removed", "err", err)
		}
	}
	// The profile holds live platform sessions, so it is kept to this user only:
	// a renderer runs unsandboxed in a container (measured: Chrome aborts here
	// without --no-sandbox), and this directory is the part of the data
	// directory it actually writes to.
	if err := os.MkdirAll(profile, 0o700); err != nil {
		log.Warn("login browser: cannot create the profile directory", "err", err)
	} else if info, err := os.Stat(profile); err == nil && info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(profile, 0o700); err != nil { //nolint:gosec // a directory needs its execute bit; 0700 is the tightest that works
			log.Warn("login browser: profile directory is readable by others", "mode", info.Mode().Perm())
		}
	}
	proxy := "direct"
	if cfg.Proxy != nil {
		proxy = cfg.Proxy.Host
	}
	pruneBrowserCache(profile, log)
	log.Info("login browser", "profile", profile, "headless", cfg.ChromeHeadless, "proxy", proxy,
		"sandbox", "off (a container without user namespaces aborts Chrome with it on)")
	return weblogin.NewHost(weblogin.Chrome{Path: cfg.Chrome, Headless: cfg.ChromeHeadless, Proxy: cfg.Proxy,
		TimeZone: cfg.ChromeTimezone, Profile: profile, Display: display,
		Enable1PasswordExtension: cfg.Chrome1PasswordExt})
}

// scheduleJobs turns configured platforms into scheduler jobs.
func scheduleJobs(ps []configured) []scheduler.Job {
	var jobs []scheduler.Job
	for _, p := range ps {
		jobs = append(jobs,
			scheduler.Job{Platform: p.Platform, Mode: syncer.ModeFull, Concurrency: p.concurrency},
			scheduler.Job{Platform: p.Platform, Mode: syncer.ModeQuick, Concurrency: p.concurrency},
		)
		if ws, ok := p.Platform.(platform.WebSyncer); ok && ws.WebSyncConfigured() {
			jobs = append(jobs, scheduler.Job{Platform: p.Platform, Mode: syncer.ModeWeb})
		}
	}
	return jobs
}

// openSchedule loads application polling preferences over product defaults.
func openSchedule(ctx context.Context, st *store.Store, ps []configured) (*scheduler.Schedule, error) {
	defaults := map[string]scheduler.Settings{}
	for _, p := range ps {
		defaults[p.Name()] = scheduler.Settings{Enabled: true, Quick: p.quickInterval, Full: p.fullInterval}
	}
	return scheduler.NewSchedule(ctx, st, defaults)
}

// platformAliases maps short names users may type to platform names.
var platformAliases = map[string]string{
	"h1": hackerone.Name, "bc": bugcrowd.Name, "it": intigriti.Name, "ywh": yeswehack.Name, "vb": vulbox.Name,
	"ih": issuehunt.Name, "gbf": gobugfree.Name, "ins": inspectiv.Name, "cb": cyberbay.Name,
}

func canonicalPlatform(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if a, ok := platformAliases[n]; ok {
		return a
	}
	return n
}

// pickPlatforms filters configured platforms by name ("" means all).
func pickPlatforms(ps []configured, name string) ([]configured, error) {
	if name == "" {
		if len(ps) == 0 {
			return nil, fmt.Errorf("no platforms configured; connect a platform in Settings > Accounts")
		}
		return ps, nil
	}
	want := canonicalPlatform(name)
	for _, p := range ps {
		if p.Name() == want {
			return []configured{p}, nil
		}
	}
	return nil, fmt.Errorf("platform %q is not configured", name)
}

// heldPlatforms is a read-only copy's platforms: those its seed has
// programs of (it has no credentials), in the order a full install lists
// them, then any others by name.
func heldPlatforms(ctx context.Context, s *store.Store) ([]web.PlatformInfo, error) {
	held, err := s.HeldPlatforms(ctx)
	if err != nil {
		return nil, err
	}
	rank := func(name string) int {
		if i := slices.Index([]string{hackerone.Name, bugcrowd.Name, intigriti.Name, yeswehack.Name, vulbox.Name, issuehunt.Name, gobugfree.Name, inspectiv.Name, cyberbay.Name}, name); i >= 0 {
			return i
		}
		return 99
	}
	slices.SortStableFunc(held, func(a, b store.HeldPlatform) int { return cmp.Compare(rank(a.Name), rank(b.Name)) })
	out := make([]web.PlatformInfo, 0, len(held))
	for _, h := range held {
		if h.Name == store.Independent {
			continue // not a platform: lists add it as a filter where it has programs
		}
		out = append(out, web.PlatformInfo{Name: h.Name, Discloses: h.Discloses})
	}
	return out, nil
}

// browserCaches are the profile's directories a login does not need: Chrome
// downloads components and models for browsing, not for signing in, and they are
// 218 MiB of the 218 MiB the profile held. "Default" stays - it is the cookies
// and the session the login exists for.
var browserCaches = []string{
	"component_crx_cache", "optimization_guide_model_store",
	"WasmTtsEngine", "Safe Browsing", "CertificateRevocation", "OnDeviceHeadSuggestModel",
	"Crashpad", "ShaderCache", "GrShaderCache", "GraphiteDawnCache", "DawnCache", "DawnGraphiteCache",
	"Segmentation Platform", "OptimizationHints", "BrowserMetrics-spare.pma",
}

// pruneBrowserCache deletes those directories. It runs at start-up, before the
// browser opens: a profile that only ever logs in does not need them, and on an
// instance that restarts often they accumulate without a bound.
func pruneBrowserCache(profile string, log *slog.Logger) {
	var freed int64
	for _, name := range browserCaches {
		path := filepath.Join(profile, name)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.IsDir() {
			_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d != nil && !d.IsDir() {
					if fi, serr := d.Info(); serr == nil {
						freed += fi.Size()
					}
				}
				return nil
			})
		} else {
			freed += info.Size()
		}
		if err := os.RemoveAll(path); err != nil {
			log.Debug("browser cache not removed", "path", path, "err", err)
		}
	}
	if freed > 0 {
		log.Info("login browser: cache cleared", "freed_mb", freed>>20)
	}
}
