package platform

import (
	"regexp"
	"strings"
)

// Reports closed as duplicates or spam may receive routine closure notices.
// Keep the raw transitions, but exclude such reports from automatic review.
func ExcludedFromReview(state string) bool {
	switch stateKey(state) {
	case "duplicate", "duplicates", "unresolved_(duplicate)", "spam", "unresolved_(spam)":
		return true
	}
	return false
}

// Match a direct request for a concrete piece of information in a public
// program reply. Do not infer intent from a question mark, an assignment,
// a request to file a different report, quoted text, or elapsed time.
var followupRequest = regexp.MustCompile(`(?i)(?:^|[,:，：]\s*)(?:(?:(?:can|could|would|will) you(?: please)?|please|kindly) (?:provide|share|send|attach|include|clarify|confirm|add|supply|upload|update|explain|specify)\b|we (?:need|require|request)(?: some| your)? (?:more|additional|further)\b)[^.!?;\n]{0,105}\b(?:information|info|details?|evidence|documentation|logs?|screenshots?|video|versions?|steps|clarification|examples?|poc|proof of concept|recording|timestamps?|files?|context|impact)\b|(?:^|[，：、]\s*)(?:请|麻烦|能否|可否|需要你|需要您)(?:你|您)?(?:再|进一步|帮忙)?(?:提供|补充|上传|确认|说明|提交)[^。！？；\n]{0,34}(?:信息|材料|证据|详情|版本|步骤|截图|录屏|日志|时间|附件|说明|示例|证明|影响|细节|视频)`)

func requestsSupplement(e ReportEvent) bool {
	if e.Kind != EventCommentProgram || e.From == CommentAutomated {
		return false
	}
	switch e.AuthorRole {
	case EventRoleStaff, EventRoleTriage, EventRoleProgram, "":
	default:
		return false
	}
	text := strings.ToLower(strings.TrimSpace(e.Body))
	if text == "" || text == "message" {
		return false
	}
	for _, bad := range []string{"new report", "another report", "new submission", "another submission", "separate report", "file again", "resubmit", "重新提交", "新报告", "另行提交", "无需补充", "无需提供", "不需要", "do not provide", "no further action", "automated message", "automatic notification", "自动通知"} {
		if strings.Contains(text, bad) {
			return false
		}
	}
	inCode := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "\x60\x60\x60") || strings.HasPrefix(line, "~~~") {
			inCode = !inCode
			continue
		}
		if inCode || strings.HasPrefix(line, ">") || strings.HasPrefix(line, "\"") || strings.HasPrefix(line, "“") {
			continue
		}
		for _, sentence := range strings.FieldsFunc(line, func(c rune) bool { return strings.ContainsRune(".!?;。！？；", c) }) {
			sentence = strings.Join(strings.Fields(sentence), " ")
			if strings.HasPrefix(sentence, "if ") || strings.HasPrefix(sentence, "如果") {
				continue
			}
			if followupRequest.MatchString(sentence) {
				return true
			}
		}
	}
	return false
}

// ForReview filters the projection only. The source timeline and dated
// decisions remain available, including real exits from duplicate or spam.
func (d ReportDecisions) ForReview(state, raw string) ReportDecisions {
	if ExcludedFromReview(state) || ExcludedFromReview(raw) {
		d.ReopenedAt, d.FirstReopenedAt, d.RejectedAgainAt, d.FirstRejectedAgainAt = nil, nil, nil, nil
		d.ReopenedReason, d.ReopenedSource = "", ""
	}
	return d
}
