package vulbox

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

const statsBatch = 25

// FetchProgramStats implements platform.StatsFetcher.
// It reads authenticated /hacker/project/detail records in read-only mode
// (never calling maybeAutoJoin) to extract CNY reward tables, requirements,
// start timestamps, and structured profile sections.
func (c *Client) FetchProgramStats(ctx context.Context, handles []string, save platform.StatsSaver) error {
	if !c.authenticated() {
		return nil
	}
	if err := c.ensureSession(ctx); err != nil {
		return fmt.Errorf("vulbox: program stats: %w", err)
	}

	for start := 0; start < len(handles); start += statsBatch {
		batch := handles[start:min(start+statsBatch, len(handles))]
		out := make(map[string]platform.ProgramStats, len(batch))

		for _, h := range batch {
			projectID, err := parseProjectID(h, "")
			if err != nil {
				continue
			}
			if meta, ok := c.getMeta(h); ok && meta.State == platform.StateClosed && !meta.IsJoined {
				continue
			}
			detail, ok := c.getCachedDetail(projectID)
			if !ok {
				detail, err = c.fetchProjectDetail(ctx, projectID)
				if err != nil {
					if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
						return fmt.Errorf("vulbox: program stats for %s: %w", h, err)
					}
					if isSoftStatsErr(err) {
						continue
					}
					return fmt.Errorf("vulbox: program stats for %s: %w", h, err)
				}
			}
			if st, ok := convertProgramStats(detail); ok {
				out[h] = st
			}
		}

		if err := save(batch, out); err != nil {
			return err
		}
	}
	return nil
}

func convertProgramStats(detail projectDetailJSON) (platform.ProgramStats, bool) {
	sd := buildScopeDetail(detail, nil)

	cur := ""
	if len(sd.Rewards) > 0 {
		cur = currencyCNY
	}

	profile := platform.ProgramProfile{
		Introduction: htmlToMarkdown(firstNonEmpty(detail.TaskFirm, detail.TaskDesc)),
		InScope:      htmlToMarkdown(detail.TaskRange),
		OutScope:     htmlToMarkdown(detail.AttackRules),
		FAQ:          htmlToMarkdown(detail.TaskRequirement),
	}

	st := platform.ProgramStats{
		Currency:     cur,
		Rewards:      sd.Rewards,
		Requirements: sd.Requirements,
		Facts:        sd.Facts,
		Profile:      profile,
	}

	req := sd.Requirements
	hasReq := req != nil && (req.Application || req.Terms || req.IDVerified)
	hasProfile := profile.Introduction != "" || profile.InScope != "" || profile.OutScope != "" || profile.FAQ != ""
	hasData := len(st.Rewards) > 0 || st.Facts != nil || hasReq || hasProfile
	return st, hasData
}

func isSoftStatsErr(err error) bool {
	if isAPICode(err, 403, 404, 400001) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "HTTP 403") || strings.Contains(msg, "HTTP 404")
}
