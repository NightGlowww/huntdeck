package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/web"
)

func sessionCmd(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signalContext()
	defer stop()
	// Finish before the Docker transport's 30-second deadline so a timed-out
	// client cannot leave a session file created later by an orphaned issuer.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return runSessionCommand(ctx, args, stdout, stderr, loadReadOnlyConfig)
}

// The injected reader makes the no-migration/no-polling boundary observable in
// tests without mutable package state or opening a second application instance.
func runSessionCommand(ctx context.Context, args []string, _ io.Writer, stderr io.Writer, readConfig func(context.Context, string) (config.Config, error)) int {
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default deployment data directory)")
	base := fs.String("url", "http://127.0.0.1:8080", "HTTP(S) origin the private session file will authenticate")
	to := fs.String("to", "", "new private Netscape cookie file; never stdout or an existing file")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	u, err := url.Parse(*base)
	if len(pos) != 0 || *to == "" || *to == "-" || err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(u.Hostname(), "\t\r\n ") {
		fmt.Fprintln(stderr, "session: give --to a new file and --url an HTTP(S) origin without credentials, a query or a path")
		return 2
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			fmt.Fprintln(stderr, "session: invalid origin port")
			return 2
		}
	}
	// The shared read-only resolver owns bootstrap defaults and *_FILE inputs.
	cfg, err := readConfig(ctx, *data)
	if err != nil || ctx.Err() != nil {
		// A decryption/configuration error may contain an input value. Never
		// repeat it, and never turn a failed read into an anonymous session.
		fmt.Fprintln(stderr, "session: configuration is unavailable; no session file was written")
		return 1
	}
	cookie := web.NewAccessSessionCookie(cfg.Password.Reveal(), time.Now())
	// O_EXCL also refuses a final-component symlink. The caller chooses the
	// file; it must never replace a credential file or another session.
	//nolint:gosec // local operator-chosen output path, exclusively created
	f, err := os.OpenFile(*to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "session: cannot create the output file; it must not already exist")
		return 1
	}
	written := false
	defer func() {
		_ = f.Close()
		if !written {
			_ = os.Remove(*to)
		}
	}()
	if err = f.Chmod(0o600); err == nil {
		_, err = io.WriteString(f, "# Netscape HTTP Cookie File\n# Private HuntDeck access session; do not share or commit.\n")
	}
	if err == nil && cookie == nil {
		_, err = io.WriteString(f, "# HuntDeck-Auth-Required: no\n")
	}
	if err == nil && cookie != nil {
		secure := "FALSE"
		if u.Scheme == "https" {
			secure = "TRUE"
		}
		_, err = fmt.Fprintf(f, "# HuntDeck-Auth-Required: yes\n#HttpOnly_%s\tFALSE\t/\t%s\t%d\t%s\t%s\n", u.Hostname(), secure, cookie.Expires.Unix(), cookie.Name, cookie.Value)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		fmt.Fprintln(stderr, "session: could not finish the private session file")
		return 1
	}
	written = true
	return 0
}
