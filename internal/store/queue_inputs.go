package store

import (
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

// QueueInput is one target and the evidence used to rank it. Use ScoringInputs
// on every entry point; assembling another partial Inputs silently drops facts.
type QueueInput struct {
	ProgramID                                              int64
	ProgramPays                                            bool
	Platform, Handle, Name, Kind, Value, Apex              string
	TargetScore                                            float64
	ProgramValue, PayoutUSD, TypicalPayoutUSD, SpeedDays   float64
	HighOnlyTiers, ZeroRecentPayout                        bool
	Disclosed365, Reports90d, HuntersCount                 int
	KnownIssuesUnique, InScope, Flips                      int
	AddedAt                                                time.Time
	HandedOff                                              bool
	ScanState                                              string
	NeedsCreds, NoAutomation                               bool
	ProgramKnown, PayoutKnown, BountyKnown, BountyEligible bool
	PayoutBasis, SpeedBasis                                string
	SpeedKnown, DisclosuresKnown, DupKnown, PersonalKnown  bool
	AccessKnown, NeedsAccessReview                         bool
	ReqMinSignal                                           float64
	ReqIDVerified, ReqCleared, ReqApplication, ReqEEA      bool
	IDVerifiedMet, IDVerifiedUnmet                         bool
	SignalMet, SignalUnmet                                 bool
	ReportQuotaExhausted                                   bool
	StandardsExclusions                                    int
	DupRank, SpeedRank                                     float64
	DupRankKnown, SpeedRankKnown                           bool
	DupSamples, SpeedSamples, ValidReports, SubmittedTotal int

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
	Ready                 bool

	// v7/v8 execution-readiness, surface quality, and payout verification inputs.
	CaptchaOrBotBlock  bool
	StaticOrContent    bool
	StagingOrTestnet   bool
	StagingOnlyProgram bool
	WebSocketOnly      bool
	VerifiedPayout90d  bool
	ArtexReady         bool
}

func (in QueueInput) ScoringInputs(now time.Time) huntqueue.Inputs {
	return huntqueue.Inputs{
		Kind: in.Kind, ProgramValue: in.ProgramValue, PayoutUSD: in.PayoutUSD,
		TypicalPayoutUSD: in.TypicalPayoutUSD, HighOnlyTiers: in.HighOnlyTiers, ZeroRecentPayout: in.ZeroRecentPayout,
		MedianDays: in.SpeedDays, Disclosed365: in.Disclosed365, Reports90d: in.Reports90d,
		HuntersCount: in.HuntersCount, KnownIssuesUnique: in.KnownIssuesUnique, InScope: in.InScope,
		AddedAt: in.AddedAt, Now: now, Flips: in.Flips, NeedsCreds: in.NeedsCreds, NoAutomation: in.NoAutomation,
		HandedOff: in.HandedOff, ScanState: in.ScanState, ProgramKnown: in.ProgramKnown,
		PayoutKnown: in.PayoutKnown, BountyKnown: in.BountyKnown, BountyEligible: in.BountyEligible,
		PayoutBasis: in.PayoutBasis, SpeedKnown: in.SpeedKnown, SpeedBasis: in.SpeedBasis,
		DisclosuresKnown: in.DisclosuresKnown, DupKnown: in.DupKnown, PersonalKnown: in.PersonalKnown,
		AccessKnown: in.AccessKnown, NeedsAccessReview: in.NeedsAccessReview,
		ReqMinSignal: in.ReqMinSignal, ReqIDVerified: in.ReqIDVerified, ReqCleared: in.ReqCleared,
		ReqApplication: in.ReqApplication, ReqEEA: in.ReqEEA,
		IDVerifiedMet: in.IDVerifiedMet, IDVerifiedUnmet: in.IDVerifiedUnmet,
		SignalMet: in.SignalMet, SignalUnmet: in.SignalUnmet,
		ReportQuotaExhausted: in.ReportQuotaExhausted, StandardsExclusions: in.StandardsExclusions,
		DupRank: in.DupRank, SpeedRank: in.SpeedRank, DupRankKnown: in.DupRankKnown, SpeedRankKnown: in.SpeedRankKnown,
		DupSamples: in.DupSamples, SpeedSamples: in.SpeedSamples, ValidReports: in.ValidReports, SubmittedTotal: in.SubmittedTotal,
		AccountPolicyKnown: in.AccountPolicyKnown, AuthTestingBanned: in.AuthTestingBanned, AIAgentsBanned: in.AIAgentsBanned,
		TemporaryBountyPause: in.TemporaryBountyPause, HeldCredAccounts: in.HeldCredAccounts, SelfSignup: in.SelfSignup,
		PhoneOrOTPRequired: in.PhoneOrOTPRequired, ManualCouponOrRequest: in.ManualCouponOrRequest, PaidPlanRequired: in.PaidPlanRequired,
		SandboxOrAPIDocs: in.SandboxOrAPIDocs, NewRoot: in.NewRoot, CoveredByWildcard: in.CoveredByWildcard,
		RegionalShard: in.RegionalShard, RichBusinessSurface: in.RichBusinessSurface, EffectiveInScope: in.EffectiveInScope,
		Fortress: in.Fortress, LowAcceptanceYield: in.LowAcceptanceYield, HunterPrefersAuthAPI: in.HunterPrefersAuthAPI,
		InternalNetwork: in.InternalNetwork, ThirdPartySurface: in.ThirdPartySurface,
		CaptchaOrBotBlock: in.CaptchaOrBotBlock, StaticOrContent: in.StaticOrContent,
		StagingOrTestnet: in.StagingOrTestnet, StagingOnlyProgram: in.StagingOnlyProgram,
		WebSocketOnly: in.WebSocketOnly, VerifiedPayout90d: in.VerifiedPayout90d,
	}
}
