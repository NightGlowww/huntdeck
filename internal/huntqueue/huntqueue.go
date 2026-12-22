// Package huntqueue answers a different question from HuntScore: not "is this
// program worth it?" but "which eligible target deserves attention next?".
// It is an evidence-based priority, not an estimate of money earned per hour.
//
// It is deterministic and offline on purpose (docs/design/ai-layer.md §3): the
// inputs are numbers HuntDeck already stores, the formula is written down, and
// the tests pin the behaviour. A model that changes with a vendor's snapshot
// could not be trusted with a ranking a hunter uses every morning.
package huntqueue

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/humanize"
)

// Weights of the geometric mean. They read as "how much a factor costs when it
// is ten times worse": w=0.15 means 0.1^0.15 ≈ 0.71, a 29% cut.
const (
	wReadiness = 0.22
	wDup       = 0.20
	wQuality   = 0.18
	wMoney     = 0.14
	wFresh     = 0.11
	wSurface   = 0.09
	wSpeed     = 0.06
)

// ModelVersion identifies the evidence and normalization contract of this ranking.
const ModelVersion = "huntqueue-v7"

// PayoutCapUSD is where the money factor saturates: $10,000 scores 1.0.
const PayoutCapUSD = 10000

// Gate is why a target is not in the queue today.
type Gate string

const (
	GateNone         Gate = ""
	GateInvite       Gate = "invite_pending"     // an invitation to accept first
	GateRequirements Gate = "requirements_unmet" // signal, EEA, application
	GatePaused       Gate = "paused_or_closed"
	GateIgnored      Gate = "ignored"
	GateNoScope      Gate = "scope_unavailable"
	GateRemoved      Gate = "removed"
	GateAuthBanned   Gate = "auth_testing_banned"
)

// Inputs is one target on one program, as the store already has it.
type Inputs struct {
	Kind                 string
	ProgramValue         float64 // HuntScore without the freshness part, 0..100
	PayoutUSD            float64 // supported best case for this target, in USD
	TypicalPayoutUSD     float64 // typical/average payout for this target or program, in USD
	HighOnlyTiers        bool    // only High/Critical severities pay bounties
	ZeroRecentPayout     bool    // mature paying program with zero recent payouts recorded
	ProgramKnown         bool
	PayoutKnown          bool // true includes a documented zero payout
	BountyKnown          bool
	BountyEligible       bool
	PayoutBasis          string // target, program, unknown_currency, or unknown
	SpeedKnown           bool   // zero days is a known same-day acceptance, not missing
	SpeedBasis           string // accepted, triage, validation, first_response, or ""
	DisclosuresKnown     bool   // a complete, recent disclosure history was fetched
	DupKnown             bool   // at least one fresh duplicate/competition signal is known
	PersonalKnown        bool
	AccessKnown          bool
	NeedsAccessReview    bool
	ReqMinSignal         float64
	ReqIDVerified        bool
	ReqCleared           bool
	ReqApplication       bool
	ReqEEA               bool
	IDVerifiedMet        bool
	IDVerifiedUnmet      bool
	SignalMet            bool
	SignalUnmet          bool
	ReportQuotaExhausted bool
	StandardsExclusions  int
	MedianDays           float64 // median days to accept (or fallback response/triage days); 0 when unknown
	Disclosed365         int     // disclosed reports in the last year
	Reports90d           int     // reports submitted in the last 90 days
	HuntersCount         int     // active/thanked hunters on the program
	KnownIssuesUnique    int     // distinct known issues (saturation)
	InScope              int     // assets in scope in this program
	AddedAt              time.Time
	Now                  time.Time
	Flips                int    // pause/reopen flips in the window
	NeedsCreds           bool   // credentials must be requested
	NoAutomation         bool   // automation banned: hand testing only
	HandedOff            bool   // the scanner already has this target
	ScanState            string // what it said last: running, done, failed, gone, or "" unread

	// Platform ranks, 0..1, when the caller has them (1 = cleanest / fastest).
	// Zero means "no rank": the absolute value is used instead.
	DupRank        float64
	SpeedRank      float64
	DupRankKnown   bool
	SpeedRankKnown bool
	DupSamples     int
	SpeedSamples   int

	// Personal record on this program.
	ValidReports   int
	SubmittedTotal int

	// v5 policy, account friction, surface, saturation, and archetype inputs.
	AccountPolicyKnown    bool
	AuthTestingBanned     bool
	AIAgentsBanned        bool
	TemporaryBountyPause  bool
	HeldCredAccounts      int
	SelfSignup            bool
	PhoneOrOTPRequired    bool
	ManualCouponOrRequest bool
	PaidPlanRequired      bool
	SandboxOrAPIDocs      bool
	NewRoot               bool
	CoveredByWildcard     bool
	RegionalShard         bool
	RichBusinessSurface   bool
	EffectiveInScope      int
	Fortress              bool
	LowAcceptanceYield    bool
	HunterPrefersAuthAPI  bool
	InternalNetwork       bool
	ThirdPartySurface     bool

	// v7 execution-readiness, surface quality, and payout verification inputs.
	CaptchaOrBotBlock  bool
	StaticOrContent    bool
	StagingOrTestnet   bool
	StagingOnlyProgram bool
	WebSocketOnly      bool
	VerifiedPayout90d  bool
}

// Reason is one line of why a target scored as it did: a message key and its
// arguments, so every surface (page, API, CLI) renders it in its own language
// instead of storing English sentences.
type Reason struct {
	Key  string
	Args []string
}

// Result is one row of the queue.
type Result struct {
	Score   float64
	Gate    Gate
	Reasons []Reason
	Factors []Factor
}

// personalPrior is the hit rate assumed before anyone has reported here.
const personalPrior = 0.25

// shrinkage: four reports weigh as much as the prior.
const priorWeight = 4

// Score ranks one target. A gated target gets Gate set and Score 0: it is
// listed with its reason instead of being ranked.
func Score(in Inputs) Result {
	if gate := gateOf(in); gate != GateNone {
		return Result{Gate: gate, Reasons: []Reason{{Key: "gate " + string(gate)}}}
	}

	score, factors := evaluate(in)
	return Result{Score: score, Reasons: reasons(in), Factors: factors}
}

func gateOf(in Inputs) Gate {
	// Gate when there is nothing in scope, when personal platform gates
	// (exhausted report quota or unmet mandatory ID verification) block submission,
	// or when auth testing is banned on non-source/smart-contract targets.
	if in.InScope <= 0 {
		return GateNoScope
	}
	if in.ReportQuotaExhausted || in.IDVerifiedUnmet {
		return GateRequirements
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if in.AuthTestingBanned && kind != "source" && kind != "smart_contract" {
		return GateAuthBanned
	}
	return GateNone
}

// IsReady reports whether the target can be tested immediately without unmet
// gates, hard policy bans, or unheld account friction.
func IsReady(in Inputs) bool {
	if gateOf(in) != GateNone ||
		in.NoAutomation ||
		in.AIAgentsBanned ||
		in.TemporaryBountyPause ||
		in.NeedsCreds ||
		(in.PhoneOrOTPRequired && in.HeldCredAccounts <= 0) ||
		(in.ManualCouponOrRequest && in.HeldCredAccounts <= 0) ||
		(in.PaidPlanRequired && in.HeldCredAccounts <= 0) ||
		(in.CaptchaOrBotBlock && in.HeldCredAccounts <= 0) ||
		in.RegionalShard ||
		in.LowAcceptanceYield ||
		in.InternalNetwork ||
		in.ThirdPartySurface ||
		hasUnmetSpecificAccessReqs(in) {
		return false
	}
	freshOnFortress := in.NewRoot || (!in.AddedAt.IsZero() && !in.Now.IsZero() && !in.AddedAt.After(in.Now) && in.Now.Sub(in.AddedAt) <= 14*24*time.Hour)
	if in.Fortress && !freshOnFortress {
		return false
	}
	if in.HeldCredAccounts > 0 || in.SelfSignup {
		return true
	}
	if !in.AccessKnown || in.NeedsAccessReview {
		return false
	}
	if in.AccountPolicyKnown {
		kind := strings.ToLower(strings.TrimSpace(in.Kind))
		return in.SandboxOrAPIDocs || kind == "cidr" || kind == "ip"
	}
	return true
}

// IsArtexReady reports whether a target is strictly execution-ready for automated
// ARTEX runs: immediately testable, 2-account automatable without bot blocks,
// clean production HTTP/Web/API surface, active paying rewards, healthy
// competition, and no 0-valid personal track record.
func IsArtexReady(in Inputs) bool {
	if !IsReady(in) {
		return false
	}
	automatableAccess := in.HeldCredAccounts >= 2 ||
		(in.SelfSignup && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest && !in.PaidPlanRequired && !in.NeedsCreds && !in.CaptchaOrBotBlock)
	if !automatableAccess || in.NoAutomation || in.AIAgentsBanned || in.AuthTestingBanned {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case "wildcard", "domain", "url", "api":
	default:
		return false
	}
	if in.InternalNetwork || in.ThirdPartySurface || in.RegionalShard || in.StaticOrContent || in.WebSocketOnly || in.StagingOnlyProgram {
		return false
	}
	if in.StagingOrTestnet && (!in.PayoutKnown || in.HighOnlyTiers) {
		return false
	}
	if !in.BountyKnown || !in.BountyEligible || !in.PayoutKnown || in.PayoutUSD <= 0 || in.ZeroRecentPayout || in.TemporaryBountyPause {
		return false
	}
	if in.Fortress || in.LowAcceptanceYield {
		return false
	}
	eff := max(1, max(in.EffectiveInScope, in.InScope))
	if in.Reports90d >= 100 && float64(in.Reports90d)/float64(eff) >= 12.0 {
		return false
	}
	if in.HuntersCount >= 100 && float64(in.HuntersCount)/float64(eff) >= 10.0 {
		return false
	}
	if in.SubmittedTotal > 0 && in.ValidReports == 0 {
		return false
	}
	return true
}

// money saturates at PayoutCapUSD and is 0.5 at $100.
func money(usd float64) float64 {
	if usd <= 0 {
		return 0.35 // a program without a published bounty still pays sometimes
	}
	return clamp01(math.Log10(1+usd) / math.Log10(1+PayoutCapUSD))
}

// speed is 1.0 at 30 days or faster, 0.5 when nothing is known.
func speed(in Inputs) float64 {
	if in.SpeedRankKnown || in.SpeedRank > 0 {
		return clamp01(in.SpeedRank)
	}
	if !in.SpeedKnown && in.MedianDays <= 0 {
		return 0.5
	}
	if math.IsNaN(in.MedianDays) || math.IsInf(in.MedianDays, 0) || in.MedianDays < 0 {
		return 0.5
	}
	return clamp01(30 / math.Max(in.MedianDays, 1))
}

// duplicates: 30 disclosures over 120 assets is a crowded program.
func duplicates(in Inputs) float64 {
	if in.DupRankKnown || in.DupRank > 0 {
		return clamp01(in.DupRank)
	}
	if !in.DisclosuresKnown && in.Disclosed365 <= 0 {
		return 0.5
	}
	effAssets := in.InScope
	if in.EffectiveInScope > 0 {
		effAssets = in.EffectiveInScope
	}
	assets := math.Max(10, float64(effAssets))
	rate := 100 * float64(in.Disclosed365) / assets
	value := clamp01(1 / (1 + rate/2))
	if !in.DisclosuresKnown {
		return math.Min(0.5, value)
	}
	return value
}

// freshness halves every 21 days.
func freshness(in Inputs) float64 {
	if in.AddedAt.IsZero() || in.Now.IsZero() || in.AddedAt.After(in.Now) {
		return 0.5
	}
	days := in.Now.Sub(in.AddedAt).Hours() / 24
	if days < 0 {
		days = 0
	}
	base := math.Pow(0.5, days/21)
	if in.NewRoot && !in.CoveredByWildcard && !in.InternalNetwork && !in.ThirdPartySurface {
		return clamp01(math.Min(1.0, base*1.20))
	}
	return clamp01(base)
}

// surface scores target kinds by attack-surface breadth.
func surface(kind string) (float64, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "wildcard":
		return 1.0, true
	case "cidr":
		return 0.85, true
	case "android", "ios":
		return 0.75, true
	case "domain":
		return 0.65, true
	case "ip":
		return 0.55, true
	case "url":
		return 0.50, true
	default:
		return 0.65, false
	}
}

// KindPriority breaks score ties in favour of broader attack surface.
func KindPriority(kind string) int {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "wildcard":
		return 0
	case "cidr":
		return 1
	case "android":
		return 2
	case "ios":
		return 3
	case "domain":
		return 4
	case "ip":
		return 5
	case "url":
		return 6
	default:
		return 7
	}
}

func hasSpecificAccessReqs(in Inputs) bool {
	return in.ReqIDVerified || in.ReqCleared || in.ReqApplication || in.ReqEEA ||
		(in.ReqMinSignal > 0 && !math.IsInf(in.ReqMinSignal, 0))
}

func hasUnmetSpecificAccessReqs(in Inputs) bool {
	return (in.ReqIDVerified && !in.IDVerifiedMet) ||
		in.ReqCleared ||
		in.ReqApplication ||
		in.ReqEEA ||
		(in.ReqMinSignal > 0 && !math.IsInf(in.ReqMinSignal, 0) && !in.SignalMet)
}

// readiness applies multiplicative blockers floored at 0.15 (or 0.06 when a
// hard v5 policy/friction blocker applies), keeping confirmed requirements,
// account policy, and unmet standing distinct from uncertain access metadata.
func readiness(in Inputs) float64 {
	r := 1.0
	unmetReq := false
	if in.ReqIDVerified && !in.IDVerifiedMet {
		r *= 0.70
		unmetReq = true
	}
	if in.ReqCleared {
		r *= 0.65
		unmetReq = true
	}
	if in.ReqApplication {
		r *= 0.65
		unmetReq = true
	}
	if in.ReqEEA {
		r *= 0.70
		unmetReq = true
	}
	if in.ReqMinSignal > 0 && !math.IsInf(in.ReqMinSignal, 0) && !in.SignalMet {
		if in.SignalUnmet {
			r *= 0.35
		} else {
			r *= 0.70
		}
		unmetReq = true
	}
	if in.AccountPolicyKnown {
		switch {
		case in.HeldCredAccounts >= 2 || (in.SelfSignup && in.SandboxOrAPIDocs && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest && !in.PaidPlanRequired):
			// ×1.00
		case (in.SelfSignup && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest && !in.PaidPlanRequired) || in.HeldCredAccounts == 1:
			r *= 0.92
		case !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest && !in.PaidPlanRequired && !in.NeedsCreds:
			r *= 0.68
		}
	} else {
		appliedReview := false
		if !unmetReq && !in.IDVerifiedMet && !in.SignalMet && in.NeedsAccessReview {
			r *= 0.70
			appliedReview = true
		}
		if !unmetReq && !appliedReview && !in.AccessKnown {
			r *= 0.85
		}
	}
	if in.NeedsCreds {
		r *= 0.70
	}
	if in.NoAutomation {
		r *= 0.50
	}
	if in.Flips >= 4 {
		r *= 0.80
	}
	if in.StandardsExclusions > 0 {
		r *= 0.75
	}
	if in.AIAgentsBanned {
		r *= 0.25
	}
	if in.TemporaryBountyPause {
		r *= 0.25
	}
	if in.PhoneOrOTPRequired && in.HeldCredAccounts <= 0 {
		r *= 0.38
	}
	if in.ManualCouponOrRequest && in.HeldCredAccounts <= 0 {
		if in.NeedsCreds {
			r *= 0.45 / 0.70
		} else {
			r *= 0.45
		}
	}
	if in.PaidPlanRequired && in.HeldCredAccounts <= 0 {
		r *= 0.35
	}
	if in.CaptchaOrBotBlock && in.HeldCredAccounts <= 0 {
		r *= 0.45
	}
	if in.InternalNetwork {
		r *= 0.30
	}
	floor := 0.15
	if in.AIAgentsBanned || in.TemporaryBountyPause || in.PhoneOrOTPRequired || in.PaidPlanRequired || in.CaptchaOrBotBlock {
		floor = 0.06
	}
	return math.Max(floor, r)
}

func matchesHunterAuthAPIProfile(in Inputs) bool {
	if !in.HunterPrefersAuthAPI ||
		in.NoAutomation || in.AIAgentsBanned || in.AuthTestingBanned ||
		in.RegionalShard || in.HighOnlyTiers ||
		in.InternalNetwork || in.ThirdPartySurface ||
		in.StaticOrContent || in.WebSocketOnly || in.CaptchaOrBotBlock ||
		(in.SubmittedTotal > 0 && in.ValidReports == 0) {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case "wildcard", "domain", "url", "api", "android", "ios":
	default:
		return false
	}
	return in.HeldCredAccounts >= 2 ||
		(in.SelfSignup && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest && !in.PaidPlanRequired) ||
		in.RichBusinessSurface ||
		(in.SandboxOrAPIDocs && (in.HeldCredAccounts >= 1 || kind == "api"))
}

// personal is a multiplier that is constant until the hunter has a record
// here: with no history every program gets the same p, so the ordering is the
// global one. When HunterPrefersAuthAPI is set, targets fitting or clashing
// with the auth/access-control/API profile shift p accordingly.
func personal(in Inputs) float64 {
	n := max(0, in.SubmittedTotal)
	valid := max(0, min(in.ValidReports, n))
	rate := (float64(valid) + priorWeight*personalPrior) / (float64(n) + priorWeight)
	p := 0.50 + 0.50*(rate/(rate+personalPrior))
	if n > 0 && valid == 0 {
		if n == 1 {
			p *= 0.82
		} else {
			p *= 0.70
		}
	}
	if in.HunterPrefersAuthAPI {
		if matchesHunterAuthAPIProfile(in) {
			p = math.Min(0.95, p*1.06)
		} else if in.PhoneOrOTPRequired || in.ManualCouponOrRequest || in.PaidPlanRequired || in.RegionalShard || (in.HighOnlyTiers && !in.SandboxOrAPIDocs) {
			p = math.Max(0.45, p*0.90)
		}
	}
	return p
}

func reasons(in Inputs) []Reason {
	out := make([]Reason, 0, 5)
	// First, so the two-reason row still shows it: a target the scanner already
	// holds is the thing a reader needs to know before anything else.
	if in.HandedOff {
		switch in.ScanState {
		case "done":
			out = append(out, Reason{Key: "already scanned: the scanner finished it"})
		case "failed":
			out = append(out, Reason{Key: "the scanner failed on it: hand it over again"})
		case "gone":
			out = append(out, Reason{Key: "the scanner no longer has it: hand it over again"})
		case "running", "queued", "paused":
			out = append(out, Reason{Key: "the scanner is on it now"})
		default:
			out = append(out, Reason{Key: "already handed to the scanner"})
		}
	}
	// Constraints precede attractive payout reasons in the compact rows. The
	// scanner state remains first, so neither fact disappears in a two-line view.
	if in.NoAutomation {
		out = append(out, Reason{Key: "automation banned: hand testing only"})
	}
	if in.NeedsCreds {
		out = append(out, Reason{Key: "credentials have to be requested"})
	}
	if in.AIAgentsBanned {
		out = append(out, Reason{Key: "AI agents prohibited by program policy"})
	}
	if in.TemporaryBountyPause {
		out = append(out, Reason{Key: "bounties temporarily paused or capped at token amounts"})
	}
	if in.PhoneOrOTPRequired && in.HeldCredAccounts <= 0 {
		out = append(out, Reason{Key: "phone number, SMS OTP or messenger login required"})
	}
	if in.ManualCouponOrRequest && in.HeldCredAccounts <= 0 {
		out = append(out, Reason{Key: "coupon or manual credential request required"})
	}
	if in.PaidPlanRequired && in.HeldCredAccounts <= 0 {
		out = append(out, Reason{Key: "paid subscription required to test"})
	}
	if in.InternalNetwork {
		out = append(out, Reason{Key: "internal or private-network address: VPN or lab access required"})
	}
	if in.ThirdPartySurface {
		out = append(out, Reason{Key: "third-party store or repository listing: narrow host scope"})
	}
	if in.CaptchaOrBotBlock && in.HeldCredAccounts <= 0 {
		out = append(out, Reason{Key: "CAPTCHA, Turnstile or bot challenge in login flow"})
	}
	if in.StaticOrContent {
		out = append(out, Reason{Key: "static content or marketing path: narrow business logic surface"})
	}
	if in.StagingOrTestnet && (in.StagingOnlyProgram || !in.PayoutKnown || in.HighOnlyTiers) {
		out = append(out, Reason{Key: "staging or testnet target: check impact and bounty cap"})
	}
	if in.WebSocketOnly {
		out = append(out, Reason{Key: "WebSocket-only endpoint: check HTTP evidence support"})
	}
	hasUnmetReq := hasUnmetSpecificAccessReqs(in)
	if in.ReqIDVerified && !in.IDVerifiedMet {
		out = append(out, Reason{Key: "identity verification required"})
	}
	if in.ReqApplication {
		out = append(out, Reason{Key: "application required before testing"})
	}
	if in.ReqEEA {
		out = append(out, Reason{Key: "EEA residency required"})
	}
	if in.ReqCleared {
		out = append(out, Reason{Key: "background check required"})
	}
	if in.ReqMinSignal > 0 && !math.IsInf(in.ReqMinSignal, 0) && !in.SignalMet {
		sig := strconv.FormatFloat(in.ReqMinSignal, 'f', -1, 64)
		if in.SignalUnmet {
			out = append(out, Reason{Key: "below minimum signal %s: trial reports only", Args: []string{sig}})
		} else {
			out = append(out, Reason{Key: "minimum signal %s required", Args: []string{sig}})
		}
	}
	hasV5AccountPositive := false
	if in.HeldCredAccounts >= 2 {
		out = append(out, Reason{Key: "2+ test accounts held"})
		hasV5AccountPositive = true
	}
	if in.SelfSignup && in.SandboxOrAPIDocs && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest {
		out = append(out, Reason{Key: "self-service signup and sandbox/API available"})
		hasV5AccountPositive = true
	} else if in.SelfSignup && !in.PhoneOrOTPRequired && !in.ManualCouponOrRequest {
		out = append(out, Reason{Key: "self-service account registration"})
		hasV5AccountPositive = true
	}
	hasV5AccessBlock := in.AIAgentsBanned || in.TemporaryBountyPause ||
		(in.PhoneOrOTPRequired && in.HeldCredAccounts <= 0) ||
		(in.ManualCouponOrRequest && in.HeldCredAccounts <= 0) ||
		(in.PaidPlanRequired && in.HeldCredAccounts <= 0) ||
		(in.CaptchaOrBotBlock && in.HeldCredAccounts <= 0)
	if !in.NoAutomation && !in.NeedsCreds && !hasUnmetReq && !hasV5AccessBlock && !hasV5AccountPositive {
		switch {
		case in.NeedsAccessReview && !in.IDVerifiedMet && !in.SignalMet:
			out = append(out, Reason{Key: "check the program's access requirements before testing"})
		case !in.AccessKnown:
			out = append(out, Reason{Key: "access requirements are unknown: check the program first"})
		default:
			out = append(out, Reason{Key: "no additional access requirements are recorded"})
		}
	}
	if in.StandardsExclusions > 0 {
		out = append(out, Reason{Key: "opted out of %s platform standards", Args: []string{fmt.Sprint(in.StandardsExclusions)}})
	}
	switch {
	case in.BountyKnown && !in.BountyEligible:
		out = append(out, Reason{Key: "this target is not bounty-eligible"})
	case in.PayoutKnown && in.PayoutUSD == 0:
		out = append(out, Reason{Key: "no monetary reward is documented for this target"})
	case in.PayoutUSD > 0 && !math.IsInf(in.PayoutUSD, 0) && !math.IsNaN(in.PayoutUSD):
		key := "pays up to $%s"
		if in.PayoutBasis == "program" {
			key = "program-wide ceiling $%s: target reward unconfirmed"
		}
		out = append(out, Reason{Key: key, Args: []string{moneyText(in.PayoutUSD)}})
	case in.PayoutBasis == "unknown_currency":
		out = append(out, Reason{Key: "reward currency is unsupported: no USD estimate"})
	default:
		out = append(out, Reason{Key: "target reward is unknown"})
	}
	if in.BountyKnown && in.BountyEligible && in.PayoutKnown &&
		in.PayoutUSD > 0 && in.TypicalPayoutUSD > 0 &&
		!math.IsNaN(in.PayoutUSD) && !math.IsInf(in.PayoutUSD, 0) &&
		!math.IsNaN(in.TypicalPayoutUSD) && !math.IsInf(in.TypicalPayoutUSD, 0) &&
		in.PayoutUSD >= 15*in.TypicalPayoutUSD {
		out = append(out, Reason{Key: "typical payout $%s despite $%s ceiling", Args: []string{moneyText(in.TypicalPayoutUSD), moneyText(in.PayoutUSD)}})
	}
	if in.VerifiedPayout90d && in.BountyKnown && in.BountyEligible && in.PayoutKnown && in.PayoutUSD > 0 && !in.ZeroRecentPayout && !in.TemporaryBountyPause {
		out = append(out, Reason{Key: "verified payouts in the last 90 days"})
	}
	if in.HighOnlyTiers {
		out = append(out, Reason{Key: "only high and critical severities pay bounties"})
	}
	if in.ZeroRecentPayout {
		out = append(out, Reason{Key: "no payouts recorded in the last 90 days"})
	}
	switch {
	case (in.SpeedKnown || in.MedianDays > 0) && !math.IsNaN(in.MedianDays) && !math.IsInf(in.MedianDays, 0) && in.MedianDays >= 0:
		key := "accepted in a median of %s days"
		switch in.SpeedBasis {
		case "triage":
			key = "triaged in about %s days"
		case "validation":
			key = "validated in about %s days"
		case "first_response":
			key = "first response in about %s days"
		}
		out = append(out, Reason{Key: key, Args: []string{fmt.Sprintf("%.0f", in.MedianDays)}})
	case in.SpeedRank > 0:
		out = append(out, Reason{Key: "acceptance speed not published: platform median used"})
	}
	if in.InScope > 0 {
		switch {
		case in.Disclosed365 > 0:
			out = append(out, Reason{Key: "%s disclosures over %s assets: expect duplicates", Args: []string{fmt.Sprint(in.Disclosed365), fmt.Sprint(in.InScope)}})
		case in.Reports90d > 0:
			out = append(out, Reason{Key: "%s reports in 90 days over %s assets", Args: []string{fmt.Sprint(in.Reports90d), fmt.Sprint(in.InScope)}})
		case in.HuntersCount > 0:
			out = append(out, Reason{Key: "%s hunters over %s assets", Args: []string{fmt.Sprint(in.HuntersCount), fmt.Sprint(in.InScope)}})
		}
	}
	if in.Fortress {
		out = append(out, Reason{Key: "mature heavily hunted program"})
	}
	if in.LowAcceptanceYield {
		out = append(out, Reason{Key: "low report acceptance rate: high duplicate risk"})
	}
	if !in.AddedAt.IsZero() && !in.Now.IsZero() && in.AddedAt.After(in.Now) {
		out = append(out, Reason{Key: "target date is in the future: freshness is unknown"})
	} else if !in.AddedAt.IsZero() && !in.Now.IsZero() {
		days := int(in.Now.Sub(in.AddedAt).Hours() / 24)
		out = append(out, Reason{Key: "target added %s days ago", Args: []string{fmt.Sprint(max(days, 0))}})
	}
	if in.NewRoot && !in.CoveredByWildcard && !in.InternalNetwork && !in.ThirdPartySurface {
		out = append(out, Reason{Key: "new root domain: edge or acquired surface"})
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if in.RegionalShard {
		out = append(out, Reason{Key: "regional gateway shard"})
	} else if in.CoveredByWildcard && (kind == "domain" || kind == "url") {
		out = append(out, Reason{Key: "covered by program wildcard"})
	}
	if !in.DisclosuresKnown && !in.DupKnown {
		out = append(out, Reason{Key: "disclosure coverage is incomplete: absence is not low competition"})
	}
	if in.SubmittedTotal > 0 {
		valid := max(0, min(in.ValidReports, in.SubmittedTotal))
		out = append(out, Reason{Key: "your history here: %s valid of %s reports", Args: []string{fmt.Sprint(valid), fmt.Sprint(in.SubmittedTotal)}})
	}
	if matchesHunterAuthAPIProfile(in) {
		out = append(out, Reason{Key: "matches your valid report profile: auth, access control & API"})
	}
	return out
}

// moneyText is the amount inside a queue reason: the page's own formatting, with
// the currency sign dropped because the reason says "pays up to $%s" itself.
//
// It used to have its own ladder - everything over a thousand became "%.1fk" -
// which rendered a three-million-dollar top bounty as "$3000.0k": correct
// arithmetic, and a number a reader has to divide to understand. One formatter
// now, so the queue and the pages cannot disagree again.
func moneyText(usd float64) string {
	return strings.TrimPrefix(humanize.Money(usd, "USD"), "$")
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0.5
	}
	return math.Max(0.01, math.Min(1, v))
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// Render turns reasons into sentences: pass the page's translator, or English
// for the API, the CLI and MCP.
func Render(reasons []Reason, tr func(msg string, args ...string) string) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		out = append(out, tr(r.Key, r.Args...))
	}
	return out
}

// English renders reasons in English, for the surfaces that have no page
// language: the REST API, the CLI and MCP.
func English(reasons []Reason) []string {
	return Render(reasons, func(msg string, args ...string) string {
		out := msg
		for _, a := range args {
			out = strings.Replace(out, "%s", a, 1)
		}
		return out
	})
}

// Factor is one input's part in the score, for `huntdeck queue --explain`: the
// value the factor took (0..1) and how many of the score's points it carried.
// The weighted parts multiply, so "carried" is the share of the final score
// each factor is responsible for: contributions sum to the score.
type Factor struct {
	Name   string
	Value  float64 // the input, 0..1
	Weight float64
	// Effect is what the factor multiplied the score by (v^weight, 0..1): the
	// effects multiply back to the score, and 1-Effect is what it cost. They
	// are not added — a score is a product.
	Effect float64
	// Known distinguishes evidence from a neutral prior. Samples is the size
	// of the platform comparison cohort (or personal report history).
	Known   bool
	Samples int
}

// Explain breaks a score into its factors. A gated target has none.
func Explain(in Inputs) (float64, []Factor) {
	if gateOf(in) != GateNone {
		return 0, nil
	}
	return evaluate(in)
}

// evaluate is shared by Score and Explain, so input wiring cannot make the
// stored score disagree with its factor breakdown.
func evaluate(in Inputs) (float64, []Factor) {
	m := money(in.PayoutUSD)
	if in.TypicalPayoutUSD > 0 && !math.IsNaN(in.TypicalPayoutUSD) && !math.IsInf(in.TypicalPayoutUSD, 0) {
		if in.TypicalPayoutUSD <= 150 && in.PayoutUSD >= 40*in.TypicalPayoutUSD {
			m = (0.15*m + 0.85*money(in.TypicalPayoutUSD)) * 0.75
		} else if in.PayoutUSD >= 15*in.TypicalPayoutUSD {
			m = 0.35*m + 0.65*money(in.TypicalPayoutUSD)
		} else {
			m = 0.50*m + 0.50*money(in.TypicalPayoutUSD)
		}
	}
	if in.PayoutBasis == "program" {
		m = 0.35
	}
	if (in.BountyKnown && !in.BountyEligible) || (in.PayoutKnown && in.PayoutUSD == 0) {
		m = 0.01
	}
	if m > 0.01 {
		if in.HighOnlyTiers {
			m *= 0.85
		}
		if in.ZeroRecentPayout {
			m *= 0.65
		}
		if in.TemporaryBountyPause {
			m *= 0.25
		}
	}
	if in.VerifiedPayout90d && in.BountyKnown && in.BountyEligible && in.PayoutKnown && in.PayoutUSD > 0 && !in.ZeroRecentPayout && !in.TemporaryBountyPause {
		m = math.Min(1.0, m*1.08)
	}
	dup := duplicates(in)
	if in.Fortress {
		dup *= 0.72
	}
	if in.LowAcceptanceYield {
		dup *= 0.75
	}
	quality := in.ProgramValue
	if !in.ProgramKnown && quality == 0 {
		quality = 45
	}
	surf, surfKnown := surface(in.Kind)
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if in.RegionalShard {
		surf *= 0.45
	} else if in.CoveredByWildcard && (kind == "domain" || kind == "url") {
		surf *= 0.65
	} else if in.RichBusinessSurface && kind != "wildcard" && !in.InternalNetwork && !in.ThirdPartySurface && !in.StaticOrContent && !in.WebSocketOnly {
		surf = math.Min(0.92, surf*1.15)
	}
	if in.ThirdPartySurface {
		surf *= 0.45
	}
	if in.InternalNetwork {
		surf *= 0.55
	}
	if in.StaticOrContent {
		surf *= 0.55
	}
	if in.WebSocketOnly {
		surf *= 0.65
	}
	if in.StagingOrTestnet && (in.StagingOnlyProgram || !in.PayoutKnown || in.HighOnlyTiers) {
		surf *= 0.72
	}
	readinessKnown := in.AccessKnown || in.AccountPolicyKnown || in.NoAutomation || in.NeedsCreds ||
		in.AIAgentsBanned || in.TemporaryBountyPause || in.PhoneOrOTPRequired ||
		in.ManualCouponOrRequest || in.PaidPlanRequired || in.CaptchaOrBotBlock || in.SelfSignup ||
		in.SandboxOrAPIDocs || in.HeldCredAccounts > 0 || in.InternalNetwork ||
		hasSpecificAccessReqs(in) || in.StandardsExclusions > 0
	factors := []Factor{
		{Name: "quality", Value: clamp01(quality / 100), Weight: wQuality, Known: in.ProgramKnown},
		{Name: "money", Value: m, Weight: wMoney, Known: in.PayoutKnown || (in.PayoutUSD > 0 && in.PayoutBasis == "") || (in.BountyKnown && !in.BountyEligible)},
		{Name: "speed", Value: speed(in), Weight: wSpeed, Known: in.SpeedKnown || in.SpeedRankKnown || in.MedianDays > 0, Samples: in.SpeedSamples},
		{Name: "duplicates", Value: dup, Weight: wDup, Known: in.DupKnown || in.DisclosuresKnown || in.DupRankKnown, Samples: in.DupSamples},
		{Name: "freshness", Value: freshness(in), Weight: wFresh, Known: !in.AddedAt.IsZero() && !in.Now.IsZero() && !in.AddedAt.After(in.Now)},
		{Name: "surface", Value: surf, Weight: wSurface, Known: surfKnown},
		{Name: "readiness", Value: readiness(in), Weight: wReadiness, Known: readinessKnown},
		{Name: "personal", Value: personal(in), Weight: 1, Known: in.PersonalKnown || in.SubmittedTotal > 0, Samples: max(0, in.SubmittedTotal)},
	}
	score := 100.0
	for i := range factors {
		factors[i].Value = clamp01(factors[i].Value)
		factors[i].Effect = math.Pow(factors[i].Value, factors[i].Weight)
		score *= factors[i].Effect
	}
	return round1(math.Max(0, math.Min(100, score))), factors
}
