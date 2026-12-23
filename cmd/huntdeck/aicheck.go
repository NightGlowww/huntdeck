package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/mdpsec/huntdeck/internal/ai"
)

// aiCheckCmd asks the configured endpoint one question and reports whether the
// key, the model and the endpoint agree. It is the first thing to run after
// saving the optional model in the application.
func aiCheckCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai-check", flag.ContinueOnError)
	data := fs.String("data", "", "application data directory")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fmt.Fprintln(stderr, "ai-check: unexpected positional arguments")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := loadReadOnlyConfig(ctx, *data)
	if err != nil {
		fmt.Fprintf(stderr, "huntdeck ai-check: %v\n", err)
		return 1
	}
	cfg, _ = resolveOnePasswordForCLI(ctx, cfg, nil)
	client := &ai.Client{BaseURL: cfg.AIBaseURL, APIKey: cfg.AIKey.Reveal(), Model: cfg.AIModel}
	if !client.Configured() {
		fmt.Fprintln(stderr, "huntdeck ai-check: configure the optional model in Integrations > AI policy extraction")
		return 2
	}
	var out struct {
		Answer string `json:"answer"`
	}
	start := time.Now()
	if err := client.CompleteJSON(ctx,
		"You answer with JSON only.",
		`Reply with {"answer":"ok"} and nothing else.`, &out); err != nil {
		fmt.Fprintf(stderr, "huntdeck ai-check: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s · %s answered in %s: %q\n", cfg.AIBaseURL, cfg.AIModel, time.Since(start).Round(time.Millisecond), out.Answer)
	return 0
}
