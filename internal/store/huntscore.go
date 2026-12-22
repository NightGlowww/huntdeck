package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/testability"
)

// HuntDetail is a program's HuntScore and how it was reached (see
// internal/huntscore). It is stored as JSON on the program.
type HuntDetail struct {
	Model          string     `json:"model,omitempty"`
	StatsStatus    string     `json:"stats_status,omitempty"`
	StatsAt        *time.Time `json:"stats_at,omitempty"`
	StatsSourceAt  *time.Time `json:"stats_source_at,omitempty"`
	AcceptedStatus string     `json:"accepted_status,omitempty"`
	AcceptedAt     *time.Time `json:"accepted_at,omitempty"`
	Score          float64    `json:"score"`
	Parts          []HuntPart `json:"parts"`      // fresh, competition, payout, response
	Confidence     string     `json:"confidence"` // "high", "medium" or "low": how much is known
	// Gate, if set, is a known blocker: ignored, paused, closed, state_unknown,
	// invite_pending or scope_unavailable. Its score is kept. An empty gate does
	// not confirm personal eligibility or that policy requirements were checked.
	Gate   string    `json:"gate,omitempty"`
	Preset string    `json:"preset"`
	At     time.Time `json:"at"`
}

// HuntComparison describes a metric's actual comparison cohort, not a currency conversion.
type HuntComparison struct {
	Metric   string `json:"metric"`
	Platform string `json:"platform"`
	Currency string `json:"currency,omitempty"`
	Peers    int    `json:"peers"`
}

// HuntPart is one part of a HuntScore.
type HuntPart struct {
	Comparisons []HuntComparison `json:"comparisons,omitempty"`
	Key         string           `json:"key"` // "fresh", "competition", "payout" or "response"
	Score       float64          `json:"score"`
	Weight      float64          `json:"weight"`
	Known       bool             `json:"known"` // false when the platform gives nothing to judge by
	Reasons     []string         `json:"reasons,omitempty"`
}

// HuntScore is a scored program, to save.
type HuntScore struct {
	ProgramID int64
	Detail    HuntDetail
}

// ScoreProgram is what HuntScore reads about one live program.
type ScoreProgram struct {
	ID               int64
	Platform         string
	Private          bool
	State            string
	OffersBounty     bool
	Ignored          bool // the user ignores it
	InvitePending    bool
	ScopeUnavailable bool
	StartedAt        *time.Time
	JoinedAt         *time.Time // the user accepted its invitation
	InvitedAt        *time.Time // the invitation was sent, where the platform says
	FirstSeenAt      *time.Time
	ScopeHistoryAt   *time.Time
	ScopeSynced      bool
	HasPlatformDates bool
	// NewAt is when HuntDeck recorded the program as new (not part of the
	// platform's first import), and NewPrivate whether it came as private.
	NewAt      *time.Time
	NewPrivate bool
	ResumedAt  *time.Time // last went from paused or closed to open

	InScope, Wildcards, Domains, URLs, IPs, CIDRs int
	DistinctApexes, WildcardApexes                int
	EffectiveInScope                              int
	EarliestScopeAt                               time.Time
	Rewards                                       []platform.RewardRow // nil when unknown

	// Currency labels the listing and reward table. StatsCurrency labels the snapshot amounts.
	Currency       string
	StatsCurrency  string
	StatsAt        *time.Time // captured_at of the snapshot actually read
	StatsSourceAt  *time.Time // programs.stats_at, including a missing referenced snapshot
	AcceptedAt     *time.Time // last complete accepted-reports refresh
	StatsTopBounty *float64
	Reports90d     *int
	Reports7d      *int
	ReportsMonth   *int
	Accepted90d    *int // Bugcrowd CrowdStream, once read
	// Rewarded90d is reports rewarded in 90 days where CrowdStream is kept
	// private (Bugcrowd; see platform.ProgramStats.RewardedLast90d), and
	// RewardedDays the days of saved counts it rests on.
	Rewarded90d        *float64
	RewardedDays       *int
	Paid90d            *float64
	AvgBounty          *float64
	AvgBountyLow       *float64
	TopBounty          *float64 // advertised listing maximum, independent of stats age
	Efficiency         *int
	FirstResponseHours *float64
	ValidationHours    *float64
	TriageHours        *float64
	BountyHours        *float64
	Hunters            *int
	HackersThanked     *int
	Hunters90d         *int
	RewardedReports    *int
	ResolvedReports    *int
	Resolved90d        *int
	AcceptedTotal      *int
	TotalReports       *int
	PaidTotal          *float64
	KnownIssues        *int
	KnownIssuesUnique  *int
	PayableAccepted90d *int
	ShownBounties90d   *float64
	Paid90dEstimated   bool

	AuthTestingBanned    bool
	TemporaryBountyPause bool
	Fortress             bool
	WebOrAPIScope        bool
}

// ScoreEntry is an in-scope entry added recently.
type ScoreEntry struct {
	ID          int64
	ProgramID   int64
	Identifier  string
	AssetType   string
	Bounty      bool
	MaxSeverity string
	AddedAt     time.Time
	NewRoot     bool     // one of its root domains is new to the program
	NewRoots    []string // exact novel apexes, used to deduplicate explanations
	// Joined says the entry was in scope when the user got access to its
	// private program, and AddedAt is when they did.
	Joined              bool
	Apex                string
	CoveredByWildcard   bool
	RegionalShard       bool
	RichBusinessSurface bool
	InternalNetwork     bool
	ThirdPartySurface   bool
	StaticOrContent     bool
	StagingOrTestnet    bool
	Targets             []ScoreTarget
}

// ScoreTarget is one target of a recently added entry. An Android or iOS
// app is one too: its kind is the asset type and its value the identifier.
type ScoreTarget struct {
	Kind, Value, Apex string
	Shared            int // other live programs with the same target in scope
}

// RewardsChange is a recent change of a program's bounty table.
type RewardsChange struct {
	ProgramID int64
	At        time.Time
	Old, New  []platform.RewardRow
}

// ScoreData is everything HuntScore reads.
type ScoreData struct {
	Programs []ScoreProgram
	Recent   []ScoreEntry // in-scope entries added since the window began
	// Joined are the in-scope entries of private programs the user got
	// access to since the window began that were there before (see
	// joinedEntries): new to the user, if not to the program.
	Joined  []ScoreEntry
	Rewards []RewardsChange
}

// ScoreData reads the live programs, and the entries, accepted reports and
// bounty table changes since since (the scoring window's start).
func (s *Store) ScoreData(ctx context.Context, since time.Time) (ScoreData, error) {
	var d ScoreData
	sinceTS := ts(since)
	surfaceAggs, wildcardRules, err := readScopeSurfaceAggs(ctx, s.db.R)
	if err != nil {
		return d, err
	}
	credAggs, err := readCredStateAggs(ctx, s.db.R)
	if err != nil {
		return d, err
	}
	//nolint:gosec // constant fragments; values are bound parameters
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT p.id, p.platform, p.private, p.state, p.offers_bounty, p.ignored, COALESCE(p.invite_pending, 0), p.scope_unavailable_at IS NOT NULL, p.started_at, p.joined_at, p.invited_at,
			(SELECT c.occurred_at || ' ' || c.new_value FROM changes c WHERE c.program_id = p.id AND c.kind = 'program_added' AND c.old_value = ''
				ORDER BY c.occurred_at DESC LIMIT 1),
			`+resumedAt+`,
			p.n_in_scope, p.n_wildcards, p.n_domains, p.n_urls, p.n_ips, p.n_cidrs, p.rewards,
			COALESCE(NULLIF(p.currency, ''), ps.currency, ''), COALESCE(ps.currency, ''), ps.captured_at, p.stats_at, p.accepted_synced_at,
			ps.reports_90d, ps.reports_7d, ps.reports_month,
			CASE WHEN p.accepted_since IS NOT NULL AND p.accepted_since <= ? THEN (SELECT COUNT(*) FROM accepted_reports a WHERE a.before_window = 0 AND a.program_id = p.id AND a.accepted_at >= ?) END,
			`+paidAcceptedExpr+`,
			CASE WHEN p.accepted_since IS NOT NULL AND p.accepted_since <= ? THEN (SELECT SUM(a.bounty) FROM accepted_reports a WHERE a.before_window = 0 AND a.program_id = p.id AND a.accepted_at >= ? AND a.bounty > 0) END,
			CASE WHEN p.resolutions_synced_at IS NOT NULL AND EXISTS (SELECT 1 FROM resolved_reports r0 WHERE r0.program_id = p.id) THEN
				(SELECT COUNT(*) FROM resolved_reports r WHERE r.program_id = p.id AND r.resolved_at >= ?)
				+ (SELECT COUNT(*) FROM disclosed_reports d WHERE d.program_id = p.id AND d.disclosed_at >= ?)
			END,
			ps.bounties_paid, ps.bounties_paid_90d, ps.avg_bounty_low, ps.avg_bounty_high, p.bounty_max, ps.top_bounty_high, ps.response_efficiency, ps.first_response_hours, ps.triage_hours, ps.bounty_hours, ps.validation_hours,
			ps.rewarded_90d, ps.counted_days,
			ps.hunters, ps.hackers_thanked, ps.hunters_90d, ps.rewarded_reports, ps.resolved_reports, ps.accepted_reports, ps.total_reports, ps.known_issues, ps.known_issues_unique,
			p.first_seen_at, p.scope_history_at, p.scope_synced_at IS NOT NULL,
			EXISTS (SELECT 1 FROM scope_entries e WHERE e.program_id = p.id AND e.platform_created_at IS NOT NULL),
			p.policy, p.profile, p.test_no_automation, p.req_cleared, p.req_application, p.req_eea
		FROM programs p
		LEFT JOIN program_public_stats ps ON ps.program_id = p.id AND ps.captured_at = p.stats_at
		WHERE p.removed_at IS NULL
		ORDER BY p.id`, sinceTS, sinceTS, sinceTS, sinceTS, sinceTS, sinceTS, sinceTS, sinceTS)
	if err != nil {
		return d, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var p ScoreProgram
		var started, joined, invited, added, resumed, rewards, statsAt, sourceAt, acceptedAt, firstSeen, scopeHistory sql.NullString
		var r90, r7, rm, acc, payAcc, res90, counted sql.NullInt64
		var hunters, thanked, hunters90, rewardedRep, resolvedRep, accTotal, totalRep, knownIss, knownIssUniq sql.NullInt64
		var shownBounties, paidTotal, paid, avgLow, avg, top, statsTop, frh, triage, bountyH, val, rewarded90 sql.NullFloat64
		var eff sql.NullInt64
		var policy, profileJSON string
		var noAuto, reqCleared, reqApp, reqEEA bool
		if err := rows.Scan(&p.ID, &p.Platform, &p.Private, &p.State, &p.OffersBounty, &p.Ignored, &p.InvitePending, &p.ScopeUnavailable, &started, &joined, &invited,
			&added, &resumed, &p.InScope, &p.Wildcards, &p.Domains, &p.URLs, &p.IPs, &p.CIDRs, &rewards,
			&p.Currency, &p.StatsCurrency, &statsAt, &sourceAt, &acceptedAt, &r90, &r7, &rm, &acc, &payAcc, &shownBounties, &res90,
			&paidTotal, &paid, &avgLow, &avg, &top, &statsTop, &eff, &frh, &triage, &bountyH, &val, &rewarded90, &counted,
			&hunters, &thanked, &hunters90, &rewardedRep, &resolvedRep, &accTotal, &totalRep, &knownIss, &knownIssUniq,
			&firstSeen, &scopeHistory, &p.ScopeSynced, &p.HasPlatformDates,
			&policy, &profileJSON, &noAuto, &reqCleared, &reqApp, &reqEEA); err != nil {
			return d, err
		}
		p.StartedAt, p.JoinedAt, p.InvitedAt, p.ResumedAt = parseTSPtr(started), parseTSPtr(joined), parseTSPtr(invited), parseTSPtr(resumed)
		p.FirstSeenAt, p.ScopeHistoryAt = parseTSPtr(firstSeen), parseTSPtr(scopeHistory)
		if at, vis, ok := strings.Cut(added.String, " "); ok {
			t := parseTS(at)
			p.NewAt, p.NewPrivate = &t, vis == "private"
		}
		if rewards.Valid {
			if err := json.Unmarshal([]byte(rewards.String), &p.Rewards); err != nil {
				return d, fmt.Errorf("program %d rewards: %w", p.ID, err)
			}
			if p.Rewards == nil {
				p.Rewards = []platform.RewardRow{}
			}
		}
		p.StatsAt, p.StatsSourceAt, p.AcceptedAt = parseTSPtr(statsAt), parseTSPtr(sourceAt), parseTSPtr(acceptedAt)
		p.StatsTopBounty = floatPtr(statsTop)
		p.Reports90d, p.Reports7d, p.ReportsMonth, p.Accepted90d = intPtr(r90), intPtr(r7), intPtr(rm), intPtr(acc)
		p.PayableAccepted90d, p.ShownBounties90d = intPtr(payAcc), floatPtr(shownBounties)
		p.Resolved90d = intPtr(res90)
		if rewarded90.Valid {
			p.Rewarded90d, p.RewardedDays = floatPtr(rewarded90), intPtr(counted)
		}
		p.PaidTotal, p.Paid90d, p.AvgBountyLow, p.AvgBounty, p.TopBounty = floatPtr(paidTotal), floatPtr(paid), floatPtr(avgLow), floatPtr(avg), floatPtr(top)
		p.Efficiency, p.FirstResponseHours, p.TriageHours, p.BountyHours, p.ValidationHours = intPtr(eff), floatPtr(frh), floatPtr(triage), floatPtr(bountyH), floatPtr(val)
		p.Hunters, p.HackersThanked, p.Hunters90d = intPtr(hunters), intPtr(thanked), intPtr(hunters90)
		p.RewardedReports, p.ResolvedReports, p.AcceptedTotal, p.TotalReports = intPtr(rewardedRep), intPtr(resolvedRep), intPtr(accTotal), intPtr(totalRep)
		p.KnownIssues, p.KnownIssuesUnique = intPtr(knownIss), intPtr(knownIssUniq)

		surf := surfaceAggs[p.ID]
		p.DistinctApexes = surf.distinctApexes
		p.WildcardApexes = surf.wildcardApexes
		p.EarliestScopeAt = surf.earliestScopeAt
		p.WebOrAPIScope = surf.webOrAPIEntries > 0
		p.EffectiveInScope = testability.EffectiveInScope(p.InScope, surf.distinctApexes, surf.wildcardApexes, surf.webEntries, surf.nonWebEntries)

		now := s.Now()
		statsFresh := p.StatsAt != nil && !p.StatsAt.IsZero() && !p.StatsAt.After(now) && now.Sub(*p.StatsAt) <= 7*24*time.Hour
		if statsFresh {
			validSat := validSaturationCountPtrs(p.RewardedReports, p.ResolvedReports, p.AcceptedTotal, p.KnownIssuesUnique)
			hc := maxIntPtr(p.Hunters, p.HackersThanked, p.Hunters90d)
			r90 := reports90dFromPtrs(p.Reports90d, p.Reports7d, p.ReportsMonth)
			p.Fortress = isFortress(p.Private, validSat, hc, r90, p.EffectiveInScope, p.PaidTotal, p.StatsCurrency)
		}

		cred := credAggs[p.ID]
		offeredCreds := cred.offered || profileOffersCreds(profileJSON)
		topTableUSD, tableKnown := rewardTableTopUSD(p.Rewards, p.Currency)
		assess := testability.Assess(testability.ProgramInput{
			Platform:             p.Platform,
			OffersBounty:         p.OffersBounty,
			TopTableUSD:          topTableUSD,
			TableKnown:           tableKnown,
			PolicyText:           programPolicyText(policy, profileJSON),
			NoAutomationFlag:     noAuto,
			HeldCredAccounts:     cred.heldAccounts,
			OfferedCreds:         offeredCreds,
			HasSandboxOrAPIScope: surf.hasSandboxOrAPIScope,
			Fortress:             p.Fortress,
			HardReqUnmet:         reqCleared || reqApp || reqEEA,
		})
		p.AuthTestingBanned = assess.AuthTestingBanned
		p.TemporaryBountyPause = assess.TemporaryBountyPause
		d.Programs = append(d.Programs, p)
	}
	if err := rows.Err(); err != nil {
		return d, err
	}
	if d.Recent, err = s.recentEntries(ctx, since, wildcardRules); err != nil {
		return d, err
	}
	if d.Joined, err = s.joinedEntries(ctx, since, wildcardRules); err != nil {
		return d, err
	}
	d.Rewards, err = s.rewardsChanges(ctx, since)
	return d, err
}

func (s *Store) rewardsChanges(ctx context.Context, since time.Time) ([]RewardsChange, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT program_id, occurred_at, old_value, new_value FROM changes
		WHERE kind = ? AND occurred_at >= ? ORDER BY occurred_at`, ChangeRewardsChanged, ts(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RewardsChange
	for rows.Next() {
		var c RewardsChange
		var at, oldV, newV string
		if err := rows.Scan(&c.ProgramID, &at, &oldV, &newV); err != nil {
			return nil, err
		}
		c.At = parseTS(at)
		_ = json.Unmarshal([]byte(oldV), &c.Old) // a bad value reads as no table
		_ = json.Unmarshal([]byte(newV), &c.New)
		out = append(out, c)
	}
	return out, rows.Err()
}

// TargetScore is a scored target, to save.
type TargetScore struct {
	ProgramID         int64
	Kind, Value, Apex string
	Bounty            bool
	AddedAt           time.Time
	Joined            bool // AddedAt is when the user got access (ScoreEntry.Joined)
	Score             float64
	Reasons           []string
}

// HuntDay is one day of a program's HuntScore history.
type HuntDay struct {
	Day         time.Time
	Score       float64
	Fresh       float64
	Competition float64
	Payout      float64
	Response    float64
}

// HuntHistory returns a program's daily scores since since, oldest first.
func (s *Store) HuntHistory(ctx context.Context, programID int64, since time.Time) ([]HuntDay, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT day, score, fresh, competition, payout, response FROM hunt_scores
		WHERE program_id = ? AND day >= ? ORDER BY day`, programID, since.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HuntDay
	for rows.Next() {
		var h HuntDay
		var day string
		if err := rows.Scan(&day, &h.Score, &h.Fresh, &h.Competition, &h.Payout, &h.Response); err != nil {
			return nil, err
		}
		if h.Day, err = time.Parse(time.DateOnly, day); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// HuntPick is a program for the hunt board's picks.
type HuntPick struct {
	ProgramRef
	OffersBounty bool
	Detail       *HuntDetail
	Change       float64 // score change over the period, for rising programs
	InScope      int     // in-scope entries
	Wildcards    int
	// TopBounty is the highest amount its bounty table, listing or stats
	// show (TopBounty);
	// AvgBounty the stats' average, for platforms that share only that.
	TopBounty, AvgBounty *float64
	Currency             string
}

// huntPickCols are the columns huntPicks scans, after the score change;
// huntPickFrom joins what they need.
const (
	huntPickCols = `, p.n_in_scope, p.n_wildcards, p.rewards, p.bounty_max, ps.top_bounty_high, ps.avg_bounty_high,
		COALESCE(NULLIF(p.currency, ''), ps.currency, ''), COALESCE(ps.currency, '')`
	huntPickFrom = ` FROM programs p LEFT JOIN program_public_stats ps ON ps.program_id = p.id AND ps.captured_at = p.stats_at`
)

// TopHunts returns the open programs with the highest HuntScores that the
// available facts do not rule out. A missing gate is not proof that personal
// requirements, credentials or policy restrictions have been verified.
func (s *Store) TopHunts(ctx context.Context, limit int) ([]HuntPick, error) {
	return s.huntPicks(ctx, `SELECT p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, p.offers_bounty, p.hunt_detail, NULL`+
		huntPickCols+huntPickFrom+` WHERE p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0
			AND COALESCE(p.invite_pending, 0) = 0 AND p.scope_unavailable_at IS NULL AND p.hunt_score IS NOT NULL
			AND COALESCE(json_extract(p.hunt_detail, '$.gate'), '') = ''
		ORDER BY p.hunt_score DESC, p.id LIMIT ?`, limit)
}

// RisingHunts returns huntable programs whose score rose most since since
// (compared with their latest score on or before that day).
func (s *Store) RisingHunts(ctx context.Context, since time.Time, limit int) ([]HuntPick, error) {
	return s.huntPicks(ctx, `
		WITH before AS (
			SELECT h.program_id, h.score FROM hunt_scores h
			WHERE h.day = (SELECT MAX(h2.day) FROM hunt_scores h2 WHERE h2.program_id = h.program_id AND h2.day <= ?)
		)
		SELECT p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, p.offers_bounty, p.hunt_detail, p.hunt_score - b.score`+
		huntPickCols+huntPickFrom+` JOIN before b ON b.program_id = p.id
		WHERE p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0
			AND COALESCE(p.invite_pending, 0) = 0 AND p.scope_unavailable_at IS NULL AND p.hunt_score IS NOT NULL
			AND COALESCE(json_extract(p.hunt_detail, '$.gate'), '') = '' AND p.hunt_score - b.score >= 1
		ORDER BY p.hunt_score - b.score DESC, p.id LIMIT ?`, since.UTC().Format(time.DateOnly), limit)
}

func (s *Store) huntPicks(ctx context.Context, q string, args ...any) ([]HuntPick, error) {
	rows, err := s.db.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HuntPick
	for rows.Next() {
		var h HuntPick
		var detail string
		var change, listedTop, statsTop, statsAvg sql.NullFloat64
		var rewards, currency, statsCurrency sql.NullString
		if err := rows.Scan(&h.ID, &h.Platform, &h.Handle, &h.Name, &h.URL, &h.Private, &h.State, &h.OffersBounty, &detail, &change,
			&h.InScope, &h.Wildcards, &rewards, &listedTop, &statsTop, &statsAvg, &currency, &statsCurrency); err != nil {
			return nil, err
		}
		var table []platform.RewardRow
		if rewards.Valid {
			_ = json.Unmarshal([]byte(rewards.String), &table) // a bad table reads as none
		}
		h.Currency = strings.ToUpper(strings.TrimSpace(currency.String))
		snapshotCurrency := strings.ToUpper(strings.TrimSpace(statsCurrency.String))
		h.TopBounty = knownPickAmount(topBounty(table, floatPtr(listedTop)), h.Currency)
		if value := knownPickAmount(floatPtr(statsTop), snapshotCurrency); value != nil {
			if h.TopBounty == nil {
				h.TopBounty, h.Currency = value, snapshotCurrency
			} else if h.Currency == snapshotCurrency && *value > *h.TopBounty {
				h.TopBounty = value
			}
		}
		if h.TopBounty == nil {
			h.Currency = snapshotCurrency
		}
		// This legacy summary has one currency field. Do not expose an average
		// denominated in another currency under that same field.
		if h.Currency == snapshotCurrency {
			h.AvgBounty = knownPickAmount(floatPtr(statsAvg), snapshotCurrency)
		}
		h.Detail = new(HuntDetail)
		if err := json.Unmarshal([]byte(detail), h.Detail); err != nil {
			return nil, fmt.Errorf("program %d hunt detail: %w", h.ID, err)
		}
		h.Change = change.Float64
		out = append(out, h)
	}
	return out, rows.Err()
}

// TopReason is the main reason for a score: the first reason of the known
// part that adds the most to it.
func (d *HuntDetail) TopReason() string {
	best, bestV := "", -1.0
	for _, p := range d.Parts {
		if v := p.Weight * p.Score; p.Known && len(p.Reasons) > 0 && v > bestV {
			best, bestV = p.Reasons[0], v
		}
	}
	return best
}

// parseHunt reads a stored hunt_detail, or nil if there is none.
func parseHunt(s sql.NullString) (*HuntDetail, error) {
	if !s.Valid || s.String == "" {
		return nil, nil
	}
	var d HuntDetail
	if err := json.Unmarshal([]byte(s.String), &d); err != nil {
		return nil, fmt.Errorf("hunt detail: %w", err)
	}
	return &d, nil
}

func knownPickAmount(value *float64, currency string) *float64 {
	if value == nil || *value <= 0 {
		return nil
	}
	if _, ok := USDValue(*value, currency); !ok {
		return nil
	}
	return value
}
