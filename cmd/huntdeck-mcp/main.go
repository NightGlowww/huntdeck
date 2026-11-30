// Command huntdeck-mcp serves HuntDeck over the Model Context Protocol on
// stdio, so an agent can ask a running instance what it knows.
//
//	huntdeck-mcp --url http://127.0.0.1:8080 --cookie-file /private/session.cookies
//
// It talks to the instance's REST and MCP APIs and signs in with the access password
// the way a browser does; it adds no accounts of its own.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/mdpsec/huntdeck/internal/mcpserver"
	"github.com/mdpsec/huntdeck/internal/version"
)

const clientUsage = `Usage: huntdeck-mcp [options]

  --url URL             HuntDeck HTTP(S) origin (default http://127.0.0.1:8080)
  --cookie-file PATH    Private session file from huntdeck session; no credential fallback
  --read-only[=BOOL]    Offer only tools that do not change data (default false)
  --help, -h           Show this help without connecting

Flags override matching client compatibility inputs: HUNTDECK_URL,
HUNTDECK_COOKIE_FILE and HUNTDECK_MCP_READONLY. HUNTDECK_TOKEN or
HUNTDECK_PASSWORD remain supported only when no cookie file is supplied.
No plaintext password command-line argument is accepted.

These are client transport inputs only. Application features, including model
settings, use the running server's saved configuration.
`

func main() {
	fs := flag.NewFlagSet("huntdeck-mcp", flag.ContinueOnError)
	// Flag parse errors may quote a supplied value. Emit a fixed diagnostic
	// instead, and never let help display values inherited from the environment.
	fs.SetOutput(io.Discard)
	flagURL := fs.String("url", "", "HuntDeck origin")
	flagCookie := fs.String("cookie-file", "", "private session file")
	flagReadOnly := fs.Bool("read-only", false, "offer only read-only tools")
	showHelp := fs.Bool("help", false, "show help")
	fs.Usage = func() {} // only explicit help may write non-JSON text to stdout
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(os.Stdout, clientUsage)
			return
		}
		fmt.Fprintln(os.Stderr, "huntdeck-mcp: invalid arguments; use --help")
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "huntdeck-mcp: unexpected arguments; use --help")
		os.Exit(2)
	}
	if *showHelp {
		_, _ = fmt.Fprint(os.Stdout, clientUsage)
		return
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	base := os.Getenv("HUNTDECK_URL")
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	if given["url"] {
		base = *flagURL
	}
	if !validClientOrigin(base) {
		fmt.Fprintln(os.Stderr, "huntdeck-mcp: --url must be an HTTP(S) origin without credentials, a path, query or fragment")
		os.Exit(2)
	}
	readOnly := os.Getenv("HUNTDECK_MCP_READONLY") == "1"
	if given["read-only"] {
		readOnly = *flagReadOnly
	}
	cookieFile, fileProvided := os.LookupEnv("HUNTDECK_COOKIE_FILE")
	if given["cookie-file"] {
		cookieFile, fileProvided = *flagCookie, true
	}
	password, token := "", ""
	if !fileProvided {
		password, token = os.Getenv("HUNTDECK_PASSWORD"), os.Getenv("HUNTDECK_TOKEN")
	}
	s := mcpserver.New(base, password, version.Version, readOnly)
	s.Token = token
	if fileProvided {
		if err := s.UseSessionFile(cookieFile); err != nil {
			fmt.Fprintln(os.Stderr, "huntdeck-mcp:", err)
			os.Exit(1)
		}
	}
	// Application features use the instance's saved and applied configuration.
	// Only the transport URL and its access credentials belong to this client.
	s.RemoteDecisions = true
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := s.Run(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "huntdeck-mcp:", err)
		os.Exit(1)
	}
}

func validClientOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535
	}
	return true
}
