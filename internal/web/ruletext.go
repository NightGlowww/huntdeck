package web

import "regexp"

// Legacy rule sentences also serve the API and decision model. Extract data for
// localized templates without translating or changing the original policy text.
type ruleMessageView struct {
	Key, A, B string
	Args      int
}

var ruleMessageShapes = []struct {
	pattern *regexp.Regexp
	key     string
}{
	{regexp.MustCompile(`^([\d.]+) or higher past-year Signal on (.+)$`), "Past-year Signal threshold: %s on %s"},
	{regexp.MustCompile(`^Identity-verified hackers only \(ID verification on (.+)\)$`), "Identity verification is required on %s"},
	{regexp.MustCompile(`^You accepted the program's rules of engagement on (.+)$`), "You accepted the program's rules of engagement on %s"},
	{regexp.MustCompile(`^You must accept the program's rules of engagement on (.+) first$`), "You must accept the program's rules of engagement on %s first"},
	{regexp.MustCompile(`^Sign up with your (.+) address$`), "Test account email: %s"},
	{regexp.MustCompile(`^Test credentials for (\d+) assets?$`), "Assets with test credentials: %s"},
	{regexp.MustCompile(`^At most ([\d.]+) requests? a second$`), "Requests allowed per second: %s"},
	{regexp.MustCompile(`^At most ([\d.]+) requests? a minute$`), "Requests allowed per minute: %s"},
	{regexp.MustCompile(`^Policy forbids: (.+)$`), "Policy forbids: %s"},
	{regexp.MustCompile(`^Opts out of (\d+) platform standards?$`), "Opted-out platform standards: %s"},
	{regexp.MustCompile(`^On request on (.+), up to (\d+) accounts? each\.$`), "On %s, request up to %s test accounts"},
	{regexp.MustCompile(`^On request on (.+), up to (\d+) accounts? each; none left right now\.$`), "On %s, up to %s test accounts each; none available now"},
	{regexp.MustCompile(`^On request on (.+); none left right now\.$`), "Test credentials on %s are currently unavailable"},
	{regexp.MustCompile(`^On request on (.+)\.$`), "Request test credentials on %s"},
}

func ruleMessage(text string) ruleMessageView {
	for _, shape := range ruleMessageShapes {
		if groups := shape.pattern.FindStringSubmatch(text); groups != nil {
			out := ruleMessageView{Key: shape.key, A: groups[1], Args: len(groups) - 1}
			if len(groups) > 2 {
				out.B = groups[2]
			}
			return out
		}
	}
	return ruleMessageView{Key: text}
}
