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
	ProgramValue, PayoutUSD, SpeedDays                     float64
	Disclosed365, InScope, Flips                           int
	AddedAt                                                time.Time
	HandedOff                                              bool
	ScanState                                              string
	NeedsCreds, NoAutomation                               bool
	ProgramKnown, PayoutKnown, BountyKnown, BountyEligible bool
	PayoutBasis                                            string
	SpeedKnown, DisclosuresKnown, PersonalKnown            bool
	AccessKnown, NeedsAccessReview                         bool
	ReqMinSignal                                           float64
	ReqIDVerified, ReqCleared, ReqApplication, ReqEEA      bool
	DupRank, SpeedRank                                     float64
	DupRankKnown, SpeedRankKnown                           bool
	DupSamples, SpeedSamples, ValidReports, SubmittedTotal int
}

func (in QueueInput) ScoringInputs(now time.Time) huntqueue.Inputs {
	return huntqueue.Inputs{
		Kind: in.Kind, ProgramValue: in.ProgramValue, PayoutUSD: in.PayoutUSD, MedianDays: in.SpeedDays,
		Disclosed365: in.Disclosed365, InScope: in.InScope, AddedAt: in.AddedAt, Now: now,
		Flips: in.Flips, NeedsCreds: in.NeedsCreds, NoAutomation: in.NoAutomation,
		HandedOff: in.HandedOff, ScanState: in.ScanState, ProgramKnown: in.ProgramKnown,
		PayoutKnown: in.PayoutKnown, BountyKnown: in.BountyKnown, BountyEligible: in.BountyEligible,
		PayoutBasis: in.PayoutBasis, SpeedKnown: in.SpeedKnown, DisclosuresKnown: in.DisclosuresKnown,
		PersonalKnown: in.PersonalKnown, AccessKnown: in.AccessKnown, NeedsAccessReview: in.NeedsAccessReview,
		ReqMinSignal: in.ReqMinSignal, ReqIDVerified: in.ReqIDVerified, ReqCleared: in.ReqCleared,
		ReqApplication: in.ReqApplication, ReqEEA: in.ReqEEA,
		DupRank: in.DupRank, SpeedRank: in.SpeedRank, DupRankKnown: in.DupRankKnown, SpeedRankKnown: in.SpeedRankKnown,
		DupSamples: in.DupSamples, SpeedSamples: in.SpeedSamples, ValidReports: in.ValidReports, SubmittedTotal: in.SubmittedTotal,
	}
}
