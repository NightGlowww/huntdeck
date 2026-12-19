package testability

import "regexp"

// HunterProfile summarizes a hunter's valid report history to distinguish
// auth/access-control/API-oriented testing preferences.
type HunterProfile struct {
	ValidCount           int  `json:"valid_count"`
	AuthAccessCount      int  `json:"auth_access_count"`
	PrefersAuthAccessAPI bool `json:"prefers_auth_access_api"`
}

var reAuthAccessReport = regexp.MustCompile(
	`(?i)(?:\b(?:idor|bola|bfla|ato|auth(?:entication|orization)?|access control|broken access|privilege escalation|priv[- ]?esc|session|account takeover|password (?:reset )?bypass|verification bypass|hard[- ]?coded (?:credentials?|secrets?|tokens?|passwords?|api[- ]?keys?)|api[- ]?(?:tokens?|secrets?|keys?)|business[- ]?(?:flow|logic)|unauthorized access|unauthenticated access)\b|越权|未授权|鉴权|权限绕过|权限控制|访问控制|垂直越权|水平越权|提权|认证绕过|登录绕过|密码绕过|验证码绕过|会话|账号接管|账户接管|凭据|凭证|硬编码|密钥|令牌|接口密钥|业务逻辑|业务流程)`,
)

// ClassifyHunterReports classifies a slice of valid report descriptions
// (title and/or VRT text) into a HunterProfile.
func ClassifyHunterReports(texts []string) HunterProfile {
	var p HunterProfile
	p.ValidCount = len(texts)
	for _, text := range texts {
		if reAuthAccessReport.MatchString(text) {
			p.AuthAccessCount++
		}
	}
	p.PrefersAuthAccessAPI = p.ValidCount >= 3 && float64(p.AuthAccessCount)/float64(p.ValidCount) >= 0.5
	return p
}
