package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// The same local append as the report form. There is deliberately no
// external destination or task runner argument.
func reportRetestTool() tool {
	return tool{
		Name:        "huntdeck_report_retest",
		Write:       true,
		Description: "Append one local retest record to an existing report. Read its retest_revision first. A stale revision returns 409. This never starts a task or changes the platform decision.",
		Schema: object(map[string]any{
			"id":               map[string]any{"type": "integer", "minimum": 1, "description": "Local report ID from huntdeck_report"},
			"retest_revision":  map[string]any{"type": "integer", "minimum": 0, "description": "Current retest_revision, zero for the first record"},
			"retest_status":    map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "blocked", "completed", "skipped"}, "description": "Local review status"},
			"retest_outcome":   map[string]any{"type": "string", "enum": []string{"not_reproduced", "verified", "inconclusive", "overturned", "upheld"}, "description": "Required for completed records only. Use overturned or upheld only for an explicit platform decision."},
			"last_retested_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "RFC 3339 completion time. Send null for an unknown time. Omit for now."},
			"artex_finding_id": prop("string", "Existing ARTEX finding ID"),
			"artex_task_id":    prop("string", "Existing ARTEX task ID"),
			"target_version":   prop("string", "Version recorded for this review"),
			"evidence_ref":     prop("string", "Reference to the existing evidence"),
			"blocked_reason":   prop("string", "Required for blocked records"),
			"hours_spent":      map[string]any{"type": "number", "minimum": 0, "maximum": 100000, "description": "Hours spent in this entry"},
			"result_summary":   prop("string", "Summary for this report, up to 1000 characters"),
		}, "id", "retest_revision", "retest_status"),
		Call: saveReportRetest,
	}
}

func reviewInteger(value any, min int64) (int64, bool) {
	// The wire decoder uses float64. Never truncate a fractional ID or
	// accept a value whose identity may already have been rounded.
	b, err := json.Marshal(value)
	if err != nil {
		return 0, false
	}
	i, err := strconv.ParseInt(string(b), 10, 64)
	return i, err == nil && i >= min && i <= 1<<53-1
}

func saveReportRetest(ctx context.Context, s *Server, args map[string]any) (string, error) {
	id, ok := reviewInteger(args["id"], 1)
	if !ok {
		return "", fmt.Errorf("id must be a positive integer")
	}
	rev, ok := reviewInteger(args["retest_revision"], 0)
	if !ok {
		return "", fmt.Errorf("retest_revision must be a non-negative integer")
	}
	status, _ := args["retest_status"].(string)
	outcome, _ := args["retest_outcome"].(string)
	switch status {
	case "pending", "in_progress", "skipped", "blocked":
		if outcome != "" || args["last_retested_at"] != nil {
			return "", fmt.Errorf("only completed reviews have a result and time")
		}
		if v, _ := args["blocked_reason"].(string); status == "blocked" && strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("blocked_reason is required")
		}
	case "completed":
		switch outcome {
		case "not_reproduced", "verified", "inconclusive", "overturned", "upheld":
		default:
			return "", fmt.Errorf("a completed review needs a valid retest_outcome")
		}
	default:
		return "", fmt.Errorf("unknown retest_status")
	}
	input := map[string]any{"retest_revision": rev, "retest_status": status}
	for k, v := range args {
		switch k {
		case "id", "retest_revision", "retest_status":
			continue
		case "retest_outcome", "artex_finding_id", "artex_task_id", "target_version", "evidence_ref", "blocked_reason", "result_summary":
			if _, ok := v.(string); !ok {
				return "", fmt.Errorf("invalid review text field")
			}
		case "last_retested_at":
			if v != nil {
				stamp, _ := v.(string)
				if _, err := time.Parse(time.RFC3339, stamp); err != nil {
					return "", fmt.Errorf("last_retested_at must be RFC 3339 or null")
				}
			}
		case "hours_spent":
			raw, err := json.Marshal(v)
			var h float64
			if err != nil || v == nil || json.Unmarshal(raw, &h) != nil || math.IsNaN(h) || h < 0 || h > 100000 {
				return "", fmt.Errorf("invalid hours_spent")
			}
		default:
			return "", fmt.Errorf("unexpected review argument")
		}
		input[k] = v
	}
	body, err := json.Marshal(input)
	if err != nil || len(body) > 32<<10 {
		return "", fmt.Errorf("invalid or oversized review")
	}
	return s.postText(ctx, "/api/v1/reports/"+strconv.FormatInt(id, 10)+"/retest", "application/json", string(body))
}
