package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/testcreds"
)

const onePasswordCLIUsage = `usage: huntdeck onepassword <subcommand> [flags]

Subcommands:
  status        [--data DIR] [--json]
  verify        [--data DIR] [--json]
  vaults        [--data DIR] [--json]
  environments  [--name ENV] [--data DIR] [--json]
  sync-creds    [--vault ID] [--program P/H] [--data DIR] [--json]
`

type onePasswordClientFactory func(ctx context.Context, cfg config.OnePassword) (onepassword.Client, error)

var opPlatformGroups = []string{
	"hackerone", "bugcrowd", "intigriti", "yeswehack",
	"vulbox", "issuehunt", "gobugfree", "inspectiv", "cyberbay",
}

var opIntegrationGroups = []string{
	config.GroupHuntMail, config.GroupNetwork, config.GroupAI,
	config.GroupPojia, config.GroupScan, config.GroupJev,
}

func onepasswordCmd(args []string, stdout, stderr io.Writer) int {
	ctx, stop := readOnlyContext(stderr)
	defer stop()
	return runOnePassword(ctx, args, stdout, stderr, newOnePasswordClient)
}

func runOnePassword(ctx context.Context, args []string, stdout, stderr io.Writer, factory onePasswordClientFactory) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, onePasswordCLIUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, onePasswordCLIUsage)
		return 0
	case "status":
		return opStatusCmd(ctx, rest, stdout, stderr)
	case "verify":
		return opVerifyCmd(ctx, rest, stdout, stderr, factory)
	case "vaults":
		return opVaultsCmd(ctx, rest, stdout, stderr, factory)
	case "environments":
		return opEnvironmentsCmd(ctx, rest, stdout, stderr, factory)
	case "sync-creds":
		return opSyncCredsCmd(ctx, rest, stdout, stderr, factory)
	default:
		fmt.Fprintf(stderr, "onepassword: unknown subcommand %q\n\n%s", sub, onePasswordCLIUsage)
		return 2
	}
}

type opReadOnlyHandle struct {
	dataDir string
	cfg     config.Config
	saved   *overrides.Saved
	store   *store.Store
	db      *db.DB
}

func (h *opReadOnlyHandle) close() {
	if h != nil && h.db != nil {
		_ = h.db.Close()
	}
}

// openOnePasswordReadOnly resolves configuration and opens the database
// strictly read-only: no migrations, seeds, key creation, or poll repairs.
func openOnePasswordReadOnly(ctx context.Context, dataDir string) (*opReadOnlyHandle, error) {
	cfg, err := loadReadOnlyConfig(ctx, dataDir)
	if err != nil {
		return nil, err
	}
	source := config.OSSource
	if dataDir != "" {
		source = source.Overlay(map[string]string{"HUNTDECK_DATA_DIR": dataDir})
	}
	if dataDir == "" {
		dataDir = cfg.DataDir
	}
	d, err := db.OpenReadOnly(ctx, filepath.Join(dataDir, "huntdeck.db"))
	if err != nil {
		return nil, err
	}
	st := store.New(d, nil)
	saved := overrides.New(st, dataDir, source)
	return &opReadOnlyHandle{dataDir: dataDir, cfg: cfg, saved: saved, store: st, db: d}, nil
}

type opBindingCounts struct {
	Platforms     int `json:"platforms"`
	Integrations  int `json:"integrations"`
	Notifications int `json:"notifications"`
	Total         int `json:"total"`
}

type opStatusSummary struct {
	Configured           bool            `json:"configured"`
	ReadOnly             bool            `json:"read_only"`
	Provider             string          `json:"provider"`
	EnvironmentSet       bool            `json:"environment_set"`
	VaultSet             bool            `json:"vault_set"`
	CredsVaultSet        bool            `json:"creds_vault_set"`
	AutoSyncCreds        bool            `json:"auto_sync_creds"`
	BrowserExtension     bool            `json:"browser_extension"`
	Bindings             opBindingCounts `json:"bindings"`
	LocalSecretGroups    int             `json:"local_secret_groups"`
	HeldTestCredPrograms int             `json:"held_test_cred_programs"`
}

func collectOnePasswordStatus(ctx context.Context, cfg config.Config, saved *overrides.Saved, st *store.Store) (opStatusSummary, error) {
	sum := opStatusSummary{
		Configured:       cfg.OnePassword.Enabled(),
		ReadOnly:         cfg.ReadOnly,
		EnvironmentSet:   cfg.OnePassword.Environment != "",
		VaultSet:         cfg.OnePassword.Vault != "",
		CredsVaultSet:    cfg.OnePassword.CredsVault != "",
		AutoSyncCreds:    cfg.OnePassword.AutoSyncCreds,
		BrowserExtension: cfg.Chrome1PasswordExt,
	}
	if sum.Configured {
		sum.Provider = cfg.OnePassword.Provider
	}
	if saved != nil && !cfg.ReadOnly {
		src, _, err := saved.Source(ctx)
		if err != nil {
			return sum, err
		}
		countGroup := func(groups []string) int {
			bound := 0
			for _, g := range groups {
				hasLocal := false
				for _, fieldName := range onepassword.GroupBindableFields(g) {
					mf, exists := config.ManagedField(fieldName)
					if !exists {
						continue
					}
					val, found := src.Lookup(mf)
					if !found || strings.TrimSpace(val) == "" {
						continue
					}
					if onepassword.IsReference(val) {
						bound++
					} else {
						hasLocal = true
					}
				}
				if hasLocal {
					sum.LocalSecretGroups++
				}
			}
			return bound
		}
		sum.Bindings.Platforms = countGroup(opPlatformGroups)
		sum.Bindings.Integrations = countGroup(opIntegrationGroups)
	}
	if st != nil && !cfg.ReadOnly {
		if chans, err := st.NotifyChannels(ctx); err == nil {
			for _, ch := range chans {
				if ch.ConfigUnreadable {
					continue
				}
				sum.Bindings.Notifications += len(notify.ParseConfig(ch.Config).OnePasswordRefs(ch.Kind))
			}
		}
		if held, err := st.HeldTestCredentialPrograms(ctx); err == nil {
			sum.HeldTestCredPrograms = len(held)
		}
	}
	sum.Bindings.Total = sum.Bindings.Platforms + sum.Bindings.Integrations + sum.Bindings.Notifications
	return sum, nil
}

func opStatusCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("onepassword status", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	asJSON := fs.Bool("json", false, "print JSON output")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "onepassword status: unexpected arguments: %v\n", pos)
		return 2
	}
	h, err := openOnePasswordReadOnly(ctx, *data)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword status: configuration is unavailable")
		return 1
	}
	defer h.close()
	sum, err := collectOnePasswordStatus(ctx, h.cfg, h.saved, h.store)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword status: could not inspect settings")
		return 1
	}
	if *asJSON {
		return writeCLIJSON(stdout, stderr, sum)
	}
	provider := sum.Provider
	if provider == "" {
		provider = "none"
	}
	fmt.Fprintf(stdout, "Configured:           %s\n", yesNo(sum.Configured))
	if sum.ReadOnly {
		fmt.Fprintln(stdout, "Read-only:            yes")
	}
	fmt.Fprintf(stdout, "Provider:             %s\n", provider)
	fmt.Fprintf(stdout, "Environment set:      %s\n", yesNo(sum.EnvironmentSet))
	fmt.Fprintf(stdout, "Default vault set:    %s\n", yesNo(sum.VaultSet))
	fmt.Fprintf(stdout, "Creds vault set:      %s\n", yesNo(sum.CredsVaultSet))
	fmt.Fprintf(stdout, "Auto-sync creds:      %s\n", onOff(sum.AutoSyncCreds))
	fmt.Fprintf(stdout, "Browser extension:    %s\n", onOff(sum.BrowserExtension))
	fmt.Fprintf(stdout, "op:// bindings:       %d (platforms: %d, integrations: %d, notifications: %d)\n",
		sum.Bindings.Total, sum.Bindings.Platforms, sum.Bindings.Integrations, sum.Bindings.Notifications)
	fmt.Fprintf(stdout, "Local secret groups:  %d\n", sum.LocalSecretGroups)
	fmt.Fprintf(stdout, "Held cred programs:   %d\n", sum.HeldTestCredPrograms)
	return 0
}

type opVerifyItem struct {
	Scope string `json:"scope"`
	Group string `json:"group"`
	Field string `json:"field"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type opVerifyReport struct {
	OK      bool           `json:"ok"`
	Passed  int            `json:"passed"`
	Failed  int            `json:"failed"`
	Results []opVerifyItem `json:"results"`
}

func opVerifyCmd(ctx context.Context, args []string, stdout, stderr io.Writer, factory onePasswordClientFactory) int {
	fs := flag.NewFlagSet("onepassword verify", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	asJSON := fs.Bool("json", false, "print JSON output")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "onepassword verify: unexpected arguments: %v\n", pos)
		return 2
	}
	h, err := openOnePasswordReadOnly(ctx, *data)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword verify: configuration is unavailable")
		return 1
	}
	defer h.close()
	if h.cfg.ReadOnly {
		fmt.Fprintln(stderr, "onepassword verify: disabled in read-only mode")
		return 1
	}
	if !h.cfg.OnePassword.Enabled() {
		fmt.Fprintln(stderr, "onepassword verify: 1Password is not configured")
		return 1
	}

	type target struct {
		scope, group, field, ref string
	}
	var targets []target
	src, _, err := h.saved.Source(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword verify: could not load settings")
		return 1
	}
	allGroups := append(append([]string(nil), opPlatformGroups...), opIntegrationGroups...)
	for _, g := range allGroups {
		for _, fieldName := range onepassword.GroupBindableFields(g) {
			mf, exists := config.ManagedField(fieldName)
			if !exists {
				continue
			}
			val, found := src.Lookup(mf)
			if found && onepassword.IsReference(val) {
				targets = append(targets, target{scope: "settings", group: g, field: fieldName, ref: strings.TrimSpace(val)})
			}
		}
	}
	if chans, err := h.store.NotifyChannels(ctx); err == nil {
		for _, ch := range chans {
			if ch.ConfigUnreadable {
				continue
			}
			for _, nr := range notify.ParseConfig(ch.Config).OnePasswordRefs(ch.Kind) {
				targets = append(targets, target{scope: "notify", group: ch.Name, field: nr.Field, ref: nr.Ref})
			}
		}
	}

	report := opVerifyReport{OK: true, Results: []opVerifyItem{}}
	if len(targets) == 0 {
		if *asJSON {
			return writeCLIJSON(stdout, stderr, report)
		}
		fmt.Fprintln(stdout, "No op:// bindings configured.")
		return 0
	}

	opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	client, err := factory(opCtx, h.cfg.OnePassword)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword verify: %s\n", redactOnePasswordErr(err, h.cfg.OnePassword))
		return 1
	}
	defer func() { _ = client.Close() }()

	refs := make([]string, len(targets))
	for i, t := range targets {
		refs[i] = t.ref
	}
	vals, errs := onepassword.ResolveAll(opCtx, client, refs)
	redactBase := make([]string, 0, len(vals)+1)
	for _, v := range vals {
		if v != "" {
			redactBase = append(redactBase, v)
		}
	}
	for _, t := range targets {
		if rerr, failed := errs[t.ref]; failed {
			report.Failed++
			report.OK = false
			redacts := append(append([]string(nil), redactBase...), t.ref)
			report.Results = append(report.Results, opVerifyItem{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: redactOnePasswordErr(rerr, h.cfg.OnePassword, redacts...),
			})
			continue
		}
		if _, hasVal := vals[t.ref]; !hasVal {
			report.Failed++
			report.OK = false
			report.Results = append(report.Results, opVerifyItem{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: "1Password reference did not return a value",
			})
			continue
		}
		report.Passed++
		report.Results = append(report.Results, opVerifyItem{
			Scope: t.scope,
			Group: t.group,
			Field: t.field,
			OK:    true,
		})
	}

	if *asJSON {
		code := writeCLIJSON(stdout, stderr, report)
		if code != 0 {
			return code
		}
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		for _, r := range report.Results {
			status := "PASS"
			if !r.OK {
				status = "FAIL"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", status, r.Scope, r.Group, r.Field, r.Error)
		}
		_ = tw.Flush()
		fmt.Fprintf(stdout, "\nPassed: %d, Failed: %d\n", report.Passed, report.Failed)
	}
	if report.Failed > 0 {
		return 1
	}
	return 0
}

func opVaultsCmd(ctx context.Context, args []string, stdout, stderr io.Writer, factory onePasswordClientFactory) int {
	fs := flag.NewFlagSet("onepassword vaults", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	asJSON := fs.Bool("json", false, "print JSON output")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "onepassword vaults: unexpected arguments: %v\n", pos)
		return 2
	}
	cfg, err := loadReadOnlyConfig(ctx, *data)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword vaults: configuration is unavailable")
		return 1
	}
	if cfg.ReadOnly {
		fmt.Fprintln(stderr, "onepassword vaults: disabled in read-only mode")
		return 1
	}
	if !cfg.OnePassword.Enabled() {
		fmt.Fprintln(stderr, "onepassword vaults: 1Password is not configured")
		return 1
	}
	opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	client, err := factory(opCtx, cfg.OnePassword)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword vaults: %s\n", redactOnePasswordErr(err, cfg.OnePassword))
		return 1
	}
	defer func() { _ = client.Close() }()
	vaults, err := client.ListVaults(opCtx)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword vaults: %s\n", redactOnePasswordErr(err, cfg.OnePassword))
		return 1
	}
	if vaults == nil {
		vaults = []onepassword.Vault{}
	}
	if *asJSON {
		return writeCLIJSON(stdout, stderr, struct {
			Vaults []onepassword.Vault `json:"vaults"`
		}{Vaults: vaults})
	}
	if len(vaults) == 0 {
		fmt.Fprintln(stdout, "No accessible vaults.")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTITLE")
	for _, v := range vaults {
		fmt.Fprintf(tw, "%s\t%s\n", v.ID, v.Title)
	}
	_ = tw.Flush()
	return 0
}

type opEnvSecretInfo struct {
	Name       string `json:"name"`
	Recognized bool   `json:"recognized"`
	Group      string `json:"group,omitempty"`
	Concealed  bool   `json:"concealed"`
}

func opEnvironmentsCmd(ctx context.Context, args []string, stdout, stderr io.Writer, factory onePasswordClientFactory) int {
	fs := flag.NewFlagSet("onepassword environments", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	envName := fs.String("name", "", "list variable metadata for this environment (never reveals values)")
	asJSON := fs.Bool("json", false, "print JSON output")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "onepassword environments: unexpected arguments: %v\n", pos)
		return 2
	}
	cfg, err := loadReadOnlyConfig(ctx, *data)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword environments: configuration is unavailable")
		return 1
	}
	if cfg.ReadOnly {
		fmt.Fprintln(stderr, "onepassword environments: disabled in read-only mode")
		return 1
	}
	if !cfg.OnePassword.Enabled() {
		fmt.Fprintln(stderr, "onepassword environments: 1Password is not configured")
		return 1
	}
	opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	client, err := factory(opCtx, cfg.OnePassword)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword environments: %s\n", redactOnePasswordErr(err, cfg.OnePassword))
		return 1
	}
	defer func() { _ = client.Close() }()
	ec, ok := client.(onepassword.EnvironmentClient)
	if !ok {
		fmt.Fprintln(stderr, "onepassword environments: Environments require Service Account mode")
		return 1
	}

	target := strings.TrimSpace(*envName)
	if target == "" {
		envs, err := ec.ListEnvironments(opCtx)
		if err != nil {
			fmt.Fprintf(stderr, "onepassword environments: %s\n", redactOnePasswordErr(err, cfg.OnePassword))
			return 1
		}
		if envs == nil {
			envs = []onepassword.Environment{}
		}
		if *asJSON {
			return writeCLIJSON(stdout, stderr, struct {
				Environments []onepassword.Environment `json:"environments"`
			}{Environments: envs})
		}
		if len(envs) == 0 {
			fmt.Fprintln(stdout, "No accessible environments.")
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tVERSION\tUPDATED")
		for _, e := range envs {
			updated := ""
			if !e.UpdatedAt.IsZero() {
				updated = e.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC")
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", e.ID, e.Name, e.ContentVersion, updated)
		}
		_ = tw.Flush()
		return 0
	}

	// Never reveal secret values when listing environment variables from the CLI.
	secrets, err := ec.ListEnvironmentSecrets(opCtx, target, false)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword environments: %s\n", redactOnePasswordErr(err, cfg.OnePassword))
		return 1
	}
	infos := make([]opEnvSecretInfo, 0, len(secrets))
	for _, s := range secrets {
		recognized := config.IsOnePasswordEnvironmentField(s.Name)
		group := ""
		if recognized {
			if f, ok := config.EditableField(s.Name); ok {
				group = f.Group
			}
		}
		infos = append(infos, opEnvSecretInfo{
			Name:       s.Name,
			Recognized: recognized,
			Group:      group,
			Concealed:  s.Concealed,
		})
	}
	if *asJSON {
		return writeCLIJSON(stdout, stderr, struct {
			Environment string            `json:"environment"`
			Variables   []opEnvSecretInfo `json:"variables"`
		}{Environment: target, Variables: infos})
	}
	if len(infos) == 0 {
		fmt.Fprintln(stdout, "No variables in environment.")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tRECOGNIZED\tGROUP\tCONCEALED")
	for _, info := range infos {
		group := info.Group
		if group == "" {
			group = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", info.Name, yesNo(info.Recognized), group, yesNo(info.Concealed))
	}
	_ = tw.Flush()
	return 0
}

type opSyncCredsSummary struct {
	Total   int      `json:"total"`
	Created int      `json:"created"`
	Updated int      `json:"updated"`
	Failed  int      `json:"failed"`
	Errors  []string `json:"errors,omitempty"`
}

func opSyncCredsCmd(ctx context.Context, args []string, stdout, stderr io.Writer, factory onePasswordClientFactory) int {
	fs := flag.NewFlagSet("onepassword sync-creds", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	vaultFlag := fs.String("vault", "", "target vault ID or name (default: CredsVault, then Vault, then first accessible)")
	progFlag := fs.String("program", "", "only sync this program (platform/handle)")
	asJSON := fs.Bool("json", false, "print JSON output")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "onepassword sync-creds: unexpected arguments: %v\n", pos)
		return 2
	}

	var filterPlatform, filterHandle string
	if raw := strings.TrimSpace(*progFlag); raw != "" {
		p, handle, hasSlash := strings.Cut(raw, "/")
		p = canonicalPlatform(p)
		handle = strings.TrimSpace(handle)
		if !hasSlash || p == "" || handle == "" || strings.Contains(handle, "/") {
			fmt.Fprintf(stderr, "onepassword sync-creds: --program must be platform/handle, got %q\n", raw)
			return 2
		}
		filterPlatform, filterHandle = p, handle
	}

	h, err := openOnePasswordReadOnly(ctx, *data)
	if err != nil {
		fmt.Fprintln(stderr, "onepassword sync-creds: configuration is unavailable")
		return 1
	}
	defer h.close()
	if h.cfg.ReadOnly {
		fmt.Fprintln(stderr, "onepassword sync-creds: disabled in read-only mode")
		return 1
	}
	if !h.cfg.OnePassword.Enabled() {
		fmt.Fprintln(stderr, "onepassword sync-creds: 1Password is not configured")
		return 1
	}

	opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
	defer cancel()
	client, err := factory(opCtx, h.cfg.OnePassword)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword sync-creds: %s\n", redactOnePasswordErr(err, h.cfg.OnePassword))
		return 1
	}
	defer func() { _ = client.Close() }()

	vaultID, err := resolveOnePasswordVaultID(opCtx, client, *vaultFlag, h.cfg.OnePassword)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword sync-creds: %s\n", redactOnePasswordErr(err, h.cfg.OnePassword))
		return 1
	}

	held, err := h.store.HeldTestCredentialPrograms(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "onepassword sync-creds: could not list held test credentials: %v\n", err)
		return 1
	}
	keeper := testcreds.New(h.store, slog.New(slog.DiscardHandler), testcreds.Options{
		KeyPath: filepath.Join(h.dataDir, secretbox.KeyFile),
	})

	var sum opSyncCredsSummary
	for _, prog := range held {
		if filterPlatform != "" && (prog.Platform != filterPlatform || prog.Handle != filterHandle) {
			continue
		}
		view, err := keeper.Stored(ctx, prog.Platform, prog.Handle)
		if err != nil {
			sum.Total++
			sum.Failed++
			sum.Errors = append(sum.Errors, fmt.Sprintf("%s/%s: %s", prog.Platform, prog.Handle, redactOnePasswordErr(err, h.cfg.OnePassword)))
			continue
		}
		for _, cred := range view.Credentials {
			if !cred.Held || cred.Revoked || len(cred.Values) == 0 {
				continue
			}
			sum.Total++
			params, syncTag, secrets := onepassword.BuildTestCredentialItem(vaultID, onepassword.TestCredentialItemInput{
				Platform:     prog.Platform,
				Handle:       prog.Handle,
				ProgramName:  prog.Name,
				ProgramURL:   prog.URL,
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
			_, created, err := onepassword.UpsertItem(opCtx, client, params, syncTag)
			if err != nil {
				sum.Failed++
				sum.Errors = append(sum.Errors, fmt.Sprintf("%s/%s (%s): %s", prog.Platform, prog.Handle, cred.Scope, redactOnePasswordErr(err, h.cfg.OnePassword, secrets...)))
				continue
			}
			if created {
				sum.Created++
			} else {
				sum.Updated++
			}
		}
	}

	if *asJSON {
		if code := writeCLIJSON(stdout, stderr, sum); code != 0 {
			return code
		}
	} else {
		fmt.Fprintf(stdout, "Total: %d, Created: %d, Updated: %d, Failed: %d\n", sum.Total, sum.Created, sum.Updated, sum.Failed)
		for _, e := range sum.Errors {
			fmt.Fprintf(stderr, "  failed: %s\n", e)
		}
	}
	if sum.Failed > 0 {
		return 1
	}
	return 0
}

func writeCLIJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "onepassword: encode json: %v\n", err)
		return 1
	}
	return 0
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}
