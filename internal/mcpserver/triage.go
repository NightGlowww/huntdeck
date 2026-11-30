package mcpserver

import (
	"context"
	"fmt"

	"github.com/mdpsec/huntdeck/internal/jev"
	"github.com/mdpsec/huntdeck/internal/triage"
)

// triage asks the decision model about a finding that is about to be submitted.
// HTTP runs it with the applied configuration; stdio delegates to that same
// endpoint. The finding is not stored, so the tool remains read-only.
func (s *Server) triage(ctx context.Context, args map[string]any) (string, error) {
	if s.RemoteDecisions {
		return s.remoteDecision(ctx, "huntdeck_triage", args)
	}
	if s.JevKey == "" {
		return "", fmt.Errorf("no decision model configured: open Settings > Accounts > Decision model")
	}
	f := triage.Finding{
		Title:    stringArg(args, "title"),
		Target:   stringArg(args, "target"),
		InScope:  stringArg(args, "in_scope"),
		Impact:   stringArg(args, "impact"),
		Evidence: stringArg(args, "evidence"),
		Steps:    stringArg(args, "steps"),
	}
	if f.Title == "" || f.Impact == "" {
		return "", fmt.Errorf("title and impact are both needed: the model judges what it is given, and nothing else")
	}
	client := &jev.Client{BaseURL: s.JevURL, Key: s.JevKey, Model: s.JevModel, Proxy: s.JevProxy, Provider: s.JevProvider, AccountID: s.JevAccountID, WorkspaceID: s.JevWorkspaceID}
	v, err := triage.Judge(ctx, client, f)
	if err != nil {
		return "", s.decisionError(err)
	}
	out := fmt.Sprintf("%s\naccepted %.2f · evidence %.2f · severity %.2f (%s) · %s\n%s", v.Call, v.Accept, v.Evidence, v.Severity, triage.SeverityName(v.Severity), v.Model, v.Why)
	if v.Advice != "" {
		out += fmt.Sprintf("\nwhat would move it: %s (%.2f)", v.Advice, v.AdviceConfidence)
	}
	return s.redactDecisionText(out), nil
}
