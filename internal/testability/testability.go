// Package testability provides deterministic pre-flight policy assessment,
// deduplicated attack-surface sizing, and hunter-profile classification for
// HuntDeck programs.
package testability

import (
	"regexp"
	"strings"
)

// AccountAccess classification values returned in Assessment.AccountAccess.
const (
	AccountAuthBanned      = "auth_banned"
	AccountHeldMulti       = "held_multi"
	AccountHeldSingle      = "held_single"
	AccountCouponOrRequest = "coupon_or_request"
	AccountPhoneOrOTP      = "phone_or_otp"
	AccountPaidOnly        = "paid_only"
	AccountSelfSignup      = "self_signup"
	AccountUnknown         = "unknown"
)

// TwoAccountReady classification values returned in Assessment.TwoAccountReady.
const (
	TwoAccountConfirmed  = "confirmed"
	TwoAccountLikely     = "likely"
	TwoAccountBlocked    = "blocked"
	TwoAccountUnverified = "unverified"
)

// Verdict classification values returned in Assessment.Verdict.
const (
	VerdictNoGo        = "no_go"
	VerdictLowPriority = "low_priority"
	VerdictGo          = "go"
	VerdictVerifyFirst = "verify_first"
)

// ProgramInput carries the program metadata, policy text, and credential state
// used to evaluate whether a program is ready to test.
type ProgramInput struct {
	Platform             string
	OffersBounty         bool
	TopTableUSD          float64
	TableKnown           bool
	PolicyText           string
	NoAutomationFlag     bool
	HeldCredAccounts     int
	OfferedCreds         bool
	HasSandboxOrAPIScope bool
	NewRoots90d          int
	Fortress             bool
	HardReqUnmet         bool
}

// Assessment is the deterministic Go/No-Go pre-flight result for a program.
type Assessment struct {
	PolicyKnown           bool   `json:"policy_known"`
	AuthTestingBanned     bool   `json:"auth_testing_banned"`
	AIAgentsBanned        bool   `json:"ai_agents_banned"`
	PolicyNoAutomation    bool   `json:"policy_no_automation"`
	TemporaryBountyPause  bool   `json:"temporary_bounty_pause"`
	SelfSignupMentioned   bool   `json:"self_signup_mentioned"`
	PhoneOrOTPRequired    bool   `json:"phone_or_otp_required"`
	ManualCouponOrRequest bool   `json:"manual_coupon_or_request"`
	PaidPlanRequired      bool   `json:"paid_plan_required"`
	SandboxOrAPIDocs      bool   `json:"sandbox_or_api_docs"`
	AccountAccess         string `json:"account_access"`
	TwoAccountReady       string `json:"two_account_ready"`
	Verdict               string `json:"verdict"`
	Ready                 bool   `json:"ready"`
}

var (
	reAuthTestingBanned = regexp.MustCompile(
		`(?i)\b(?:authenticated testing (?:is (?:currently )?(?:not (?:in scope|supported|allowed|permitted)|prohibited|forbidden|out of scope|banned)|not (?:in scope|supported|allowed|permitted))|(?:do|does) not support authenticated testing|unauthenticated testing only|only unauthenticated testing|no authenticated testing|(?:account registration|self-registration|creating (?:an )?accounts?|registering (?:an )?accounts?) is (?:currently )?not (?:allowed|permitted|in scope))\b`,
	)

	reAIAgentsBanned = regexp.MustCompile(
		`(?i)\b(?:prohibits? (?:any )?(?:the use of )?ai agents|ai agents (?:are |is )?(?:strictly )?(?:prohibited|forbidden|not allowed|not permitted|banned)|no ai[- ]driven (?:testing|scanning|agents))\b`,
	)

	rePolicyNoAutomation = regexp.MustCompile(
		`(?i)\b(?:do not (?:use|run) (?:any )?automated (?:scanners?|scanning|tools?)|automated (?:scanners?|scanning|tools?) (?:are |is )?(?:strictly )?(?:prohibited|forbidden|not allowed|not permitted|banned))\b`,
	)

	reAutomationRateLimitTail = regexp.MustCompile(`(?i)^[\s,]*(?:above|over|exceeding|faster than|beyond|at (?:more|greater|higher) than|more than|higher than)\b`)

	reTemporaryPause = regexp.MustCompile(
		`(?i)\b(?:temporarily paused (?:our|the|this) (?:program|bount(?:y|ies))|temporary (?:program|bounty) pause)\b`,
	)

	// Note: platform email aliases (@bugcrowdninja.com, @wearehackerone.com,
	// @intigriti.me, @yeswehack.ninja) match self-signup and are never treated
	// as account barriers.
	reSelfSignup = regexp.MustCompile(
		`(?i)(?:\b(?:self[- ]register|register a (?:new )?account|sign up for a (?:free )?account|create your own (?:test )?accounts?|create (?:two|2|multiple|separate|test) accounts?|open registration)\b|\b(?:sign up|register) (?:with|using) your @[a-z0-9.-]+)`,
	)

	rePhoneOrOTP = regexp.MustCompile(
		`(?i)\b(?:use your own [^.\n]{0,40}phone numbers?|phone number (?:is )?required|sms (?:otp(?: verification)?|verification) (?:is )?required|telegram mini app|sign(?:ing)? up with your telegram account|whatsapp account)\b`,
	)

	reManualCoupon = regexp.MustCompile(
		`(?i)\b(?:(?:claim|ask for|request|obtain) (?:your |a )?coupon|(?:email|contact) (?:[^\n.!?]|\.[a-z0-9]){0,60} for (?:a )?(?:coupon|voucher|trial|test accounts?|(?:test )?credentials)|request test credentials)\b`,
	)

	rePaidPlan = regexp.MustCompile(
		`(?i)\b(?:paid (?:plan|subscription) (?:is )?required|must purchase a (?:plan|subscription))\b`,
	)

	reSandboxOrAPIDocs = regexp.MustCompile(
		`(?i)\b(?:sandbox|staging environment|test environment|swagger|openapi|graphql|postman collection|api documentation|api docs|developer portal)\b`,
	)
)

// Assess evaluates a program's policy text, credential availability, and flags
// to produce a deterministic testability Assessment.
func Assess(in ProgramInput) Assessment {
	text := in.PolicyText

	var a Assessment
	a.PolicyKnown = strings.TrimSpace(text) != "" || in.HeldCredAccounts > 0 || in.OfferedCreds || in.NoAutomationFlag

	a.AuthTestingBanned = reAuthTestingBanned.MatchString(text)
	a.AIAgentsBanned = reAIAgentsBanned.MatchString(text)
	a.PolicyNoAutomation = in.NoAutomationFlag || matchesPolicyNoAutomation(text)
	a.TemporaryBountyPause = reTemporaryPause.MatchString(text) ||
		(in.OffersBounty && in.TableKnown && in.TopTableUSD > 0 && in.TopTableUSD <= 100)

	a.SelfSignupMentioned = !a.AuthTestingBanned && reSelfSignup.MatchString(text)
	a.PhoneOrOTPRequired = rePhoneOrOTP.MatchString(text)
	a.ManualCouponOrRequest = reManualCoupon.MatchString(text) || (in.OfferedCreds && in.HeldCredAccounts == 0)
	a.PaidPlanRequired = rePaidPlan.MatchString(text)
	a.SandboxOrAPIDocs = in.HasSandboxOrAPIScope || reSandboxOrAPIDocs.MatchString(text)

	a.AccountAccess = classifyAccountAccess(in, a)
	a.TwoAccountReady = classifyTwoAccountReady(a)
	a.Verdict = classifyVerdict(in, a)
	a.Ready = a.Verdict == VerdictGo || (a.Verdict == VerdictVerifyFirst && a.SandboxOrAPIDocs)

	return a
}

func matchesPolicyNoAutomation(text string) bool {
	for _, m := range rePolicyNoAutomation.FindAllStringIndex(text, -1) {
		if !reAutomationRateLimitTail.MatchString(text[m[1]:]) {
			return true
		}
	}
	return false
}

func classifyAccountAccess(in ProgramInput, a Assessment) string {
	switch {
	case a.AuthTestingBanned:
		return AccountAuthBanned
	case in.HeldCredAccounts >= 2:
		return AccountHeldMulti
	case in.HeldCredAccounts == 1:
		return AccountHeldSingle
	case a.ManualCouponOrRequest:
		return AccountCouponOrRequest
	case a.PhoneOrOTPRequired:
		return AccountPhoneOrOTP
	case a.PaidPlanRequired:
		return AccountPaidOnly
	case a.SelfSignupMentioned:
		return AccountSelfSignup
	default:
		return AccountUnknown
	}
}

func classifyTwoAccountReady(a Assessment) string {
	switch a.AccountAccess {
	case AccountHeldMulti:
		return TwoAccountConfirmed
	case AccountSelfSignup:
		return TwoAccountLikely
	case AccountHeldSingle:
		if a.SelfSignupMentioned && !a.PhoneOrOTPRequired && !a.ManualCouponOrRequest {
			return TwoAccountLikely
		}
		return TwoAccountUnverified
	case AccountAuthBanned, AccountCouponOrRequest, AccountPhoneOrOTP, AccountPaidOnly:
		return TwoAccountBlocked
	default:
		return TwoAccountUnverified
	}
}

func classifyVerdict(in ProgramInput, a Assessment) string {
	if a.AuthTestingBanned || a.AIAgentsBanned || a.PolicyNoAutomation || a.TemporaryBountyPause || in.HardReqUnmet {
		return VerdictNoGo
	}
	switch a.AccountAccess {
	case AccountCouponOrRequest, AccountPhoneOrOTP, AccountPaidOnly:
		return VerdictLowPriority
	}
	if in.Fortress {
		return VerdictLowPriority
	}
	if a.TwoAccountReady == TwoAccountConfirmed || a.TwoAccountReady == TwoAccountLikely ||
		(a.SandboxOrAPIDocs && a.AccountAccess != AccountUnknown) {
		return VerdictGo
	}
	return VerdictVerifyFirst
}
