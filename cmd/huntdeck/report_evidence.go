package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/mcpserver"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/version"
)

// reportEvidenceCmd is a fixed local reader. No platform client, credentials,
// migrations, network request, login or synchronization is involved.
func reportEvidenceCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reports evidence", flag.ContinueOnError)
	id := fs.Int64("id", 0, "one positive HuntDeck report ID")
	format := fs.String("format", "json", "json, markdown or mcp")
	dir := fs.String("data", os.Getenv("HUNTDECK_DATA_DIR"), "HuntDeck data directory")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 || *id < 1 || (*format != "json" && *format != "markdown" && *format != "mcp") {
		fmt.Fprintln(stderr, "reports evidence: provide --id N and --format json, markdown or mcp")
		return 2
	}
	if *dir == "" {
		*dir = "data"
	}
	ctx, cancel := readOnlyContext(stderr)
	defer cancel()
	d, err := db.OpenReadOnly(ctx, filepath.Join(*dir, "huntdeck.db"))
	if err != nil {
		fmt.Fprintln(stderr, "reports evidence: cannot open the report store")
		return 1
	}
	data, err := store.New(d, time.Now).ReportEvidence(ctx, *id)
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "reports evidence: report unavailable")
		return 1
	}
	e := reports.RedactedEvidence(data)
	if *format == "mcp" {
		var b []byte
		if b, err = json.Marshal(e); err == nil {
			err = mcpserver.ServeEvidence(context.Background(), version.Version, b, os.Stdin, stdout)
		}
	} else if *format == "markdown" {
		_, err = io.WriteString(stdout, e.Markdown())
	} else {
		err = json.NewEncoder(stdout).Encode(e)
	}
	if err != nil {
		fmt.Fprintln(stderr, "reports evidence: write failed")
		return 1
	}
	return 0
}
