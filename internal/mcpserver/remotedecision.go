package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type remoteDecisionResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

// remoteDecision uses the existing stateless MCP protocol. It forwards finding
// or plan arguments only, never local model configuration or server-side keys.
func (s *Server) remoteDecision(ctx context.Context, name string, args map[string]any) (string, error) {
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		return "", fmt.Errorf("encode decision request: %w", err)
	}
	raw, err := s.postText(ctx, "/mcp/rpc", "application/json", string(payload))
	if err != nil {
		return "", err
	}
	var reply struct {
		JSONRPC string                `json:"jsonrpc"`
		ID      json.RawMessage       `json:"id"`
		Result  *remoteDecisionResult `json:"result"`
		Error   *rpcError             `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &reply); err != nil || reply.JSONRPC != "2.0" || strings.TrimSpace(string(reply.ID)) != "1" {
		return "", errors.New("the instance returned an invalid MCP decision response")
	}
	if reply.Error != nil {
		return "", fmt.Errorf("the instance refused the decision: %s", reply.Error.Message)
	}
	if reply.Result == nil {
		return "", errors.New("the instance returned no decision result")
	}
	var texts []string
	for _, content := range reply.Result.Content {
		if content.Type == "text" && content.Text != "" {
			texts = append(texts, content.Text)
		}
	}
	if len(texts) == 0 {
		return "", errors.New("the instance returned no decision text")
	}
	text := strings.Join(texts, "\n")
	if reply.Result.IsError {
		return "", errors.New(text)
	}
	return text, nil
}

// A provider error or model label must not echo the configured secret into an
// MCP answer. The model key stays exclusively on the running HTTP instance.
func (s *Server) redactDecisionText(text string) string {
	if s.JevKey != "" {
		text = strings.ReplaceAll(text, s.JevKey, "[redacted]")
	}
	return text
}

func (s *Server) decisionError(err error) error {
	return errors.New(s.redactDecisionText(err.Error()))
}
