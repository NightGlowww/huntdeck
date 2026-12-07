package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"sort"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type queueReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type queueProgram struct {
	QueueInput
	OffersBounty bool
	Currency     string
	Ceiling      sql.NullFloat64
	Rewards      []platform.RewardRow
}

// Read expensive aggregates once per program, not once per candidate target.
// All time windows use the caller's cutoff, including same-day acceptance.
func (s *Store) queuePrograms(ctx context.Context, now time.Time, reader queueReader) (map[int64]*queueProgram, error) {
	const query = `WITH accept_days AS (
 SELECT program_id, julianday(accepted_at)-julianday(submitted_at) AS days
 FROM accepted_reports WHERE submitted_at IS NOT NULL AND accepted_at >= ?1 AND accepted_at <= ?2
 AND julianday(accepted_at) >= julianday(submitted_at)),
 accepted AS (SELECT program_id,days,ROW_NUMBER() OVER(PARTITION BY program_id ORDER BY days) AS rn,
 COUNT(*) OVER(PARTITION BY program_id) AS n FROM accept_days),
 speeds AS (SELECT program_id,AVG(days) AS days,MAX(n) AS n FROM accepted WHERE rn IN ((n+1)/2,(n+2)/2) GROUP BY program_id),
 disclosed AS (SELECT program_id,COUNT(*) AS n FROM disclosed_reports WHERE disclosed_at >= ?3 AND disclosed_at <= ?2 GROUP BY program_id),
 scopes AS (SELECT program_id,COUNT(*) AS n FROM scope_entries WHERE in_scope=1 AND removed_at IS NULL GROUP BY program_id),
 flips AS (SELECT program_id,COUNT(*) AS n FROM changes WHERE kind='state_changed' AND occurred_at>=?4 AND occurred_at<=?2 GROUP BY program_id)
 SELECT p.id,p.platform,p.handle,p.name,p.offers_bounty,p.currency,p.bounty_max,p.rewards,p.hunt_detail,
 hs.score,hs.fresh_weighted,hs.fresh,sp.days,COALESCE(sp.n,0),COALESCE(d.n,0),p.disclosures_synced_at,
 COALESCE(sc.n,0),COALESCE(f.n,0),p.test_no_automation,(p.req_known AND p.testing_known),
 (COALESCE(p.req_min_signal,0)>0 OR p.req_id_verified OR p.req_cleared OR p.req_application OR p.req_eea),
 COALESCE(p.req_min_signal,0),p.req_id_verified,p.req_cleared,p.req_application,p.req_eea,
 us.reports,us.valid_reports
 FROM programs p
 LEFT JOIN hunt_scores hs ON hs.program_id=p.id AND hs.day=(SELECT MAX(day) FROM hunt_scores WHERE program_id=p.id AND day<=?5)
 LEFT JOIN speeds sp ON sp.program_id=p.id LEFT JOIN disclosed d ON d.program_id=p.id
 LEFT JOIN scopes sc ON sc.program_id=p.id LEFT JOIN flips f ON f.program_id=p.id
 LEFT JOIN program_user_stats us ON us.program_id=p.id AND us.captured_at=(SELECT MAX(captured_at) FROM program_user_stats WHERE program_id=p.id AND captured_at<=?2)
 WHERE ` + queueProgramLiveSQL + ` AND EXISTS(SELECT 1 FROM target_scores ts WHERE ts.program_id=p.id AND ` + queueTargetLiveSQL + `)
 ORDER BY p.id`
	rows, err := reader.QueryContext(ctx, query, ts(now.AddDate(0, 0, -90)), ts(now), ts(now.AddDate(0, 0, -365)), ts(now.AddDate(0, 0, -30)), now.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]*queueProgram{}
	for rows.Next() {
		p := new(queueProgram)
		var rewards, detail, disclosedAt sql.NullString
		var score, freshWeighted, fresh, speed sql.NullFloat64
		var total, valid sql.NullInt64
		var speedCount int
		if err := rows.Scan(&p.ProgramID, &p.Platform, &p.Handle, &p.Name, &p.OffersBounty, &p.Currency, &p.Ceiling, &rewards, &detail,
			&score, &freshWeighted, &fresh, &speed, &speedCount, &p.Disclosed365, &disclosedAt, &p.InScope, &p.Flips, &p.NoAutomation, &p.AccessKnown, &p.NeedsAccessReview,
			&p.ReqMinSignal, &p.ReqIDVerified, &p.ReqCleared, &p.ReqApplication, &p.ReqEEA, &total, &valid); err != nil {
			return nil, err
		}
		p.ProgramPays = p.OffersBounty
		p.ProgramValue, p.ProgramKnown = queueQuality(detail.String, score, freshWeighted, fresh)
		_ = json.Unmarshal([]byte(rewards.String), &p.Rewards)
		p.SpeedKnown = speedCount > 0 && speed.Valid && finiteQueueValue(speed.Float64) && speed.Float64 >= 0
		if p.SpeedKnown {
			p.SpeedDays = speed.Float64
		}
		synced := parseTS(disclosedAt.String)
		p.DisclosuresKnown = !synced.IsZero() && !synced.After(now) && !synced.Before(now.AddDate(0, 0, -30))
		if total.Valid && valid.Valid && total.Int64 > 0 && valid.Int64 >= 0 && valid.Int64 <= total.Int64 {
			p.PersonalKnown = true
			p.SubmittedTotal = int(total.Int64)
			p.ValidReports = int(valid.Int64)
		}
		out[p.ProgramID] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	normalizeQueuePrograms(out)
	return out, nil
}

func finiteQueueValue(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func queueQuality(raw string, score, freshWeighted, fresh sql.NullFloat64) (float64, bool) {
	var detail HuntDetail
	if json.Unmarshal([]byte(raw), &detail) == nil && len(detail.Parts) > 0 {
		sum, weight, known := 0.0, 0.0, 0.0
		for _, part := range detail.Parts {
			if part.Key == "fresh" || !finiteQueueValue(part.Weight) || !finiteQueueValue(part.Score) || part.Weight <= 0 {
				continue
			}
			sum += part.Weight * max(0, min(100, part.Score))
			weight += part.Weight
			if part.Known {
				known += part.Weight
			}
		}
		if weight > 0 {
			return sum / weight, known == weight
		}
	}
	if score.Valid && finiteQueueValue(score.Float64) {
		f := fresh.Float64
		if freshWeighted.Valid {
			f = freshWeighted.Float64
		}
		if !finiteQueueValue(f) {
			f = 0
		}
		value := max(0, min(100, score.Float64-f))
		return value, value == 0
	}
	return 45, false
}

// A platform is a cohort of programs, never a cohort of target rows. Ties take
// the middle rank; fewer than three observations give a neutral prior instead
// of promoting the only observed program to a perfect score.
func normalizeQueuePrograms(programs map[int64]*queueProgram) {
	type observation struct {
		id    int64
		value float64
	}
	for _, speed := range []bool{false, true} {
		groups := map[string][]observation{}
		for id, p := range programs {
			known, value := p.DisclosuresKnown, 100*float64(p.Disclosed365)/math.Max(10, float64(p.InScope))
			if speed {
				known, value = p.SpeedKnown, p.SpeedDays
			}
			if known {
				groups[p.Platform] = append(groups[p.Platform], observation{id, value})
			}
		}
		for _, group := range groups {
			sort.Slice(group, func(i, j int) bool {
				if group[i].value != group[j].value {
					return group[i].value < group[j].value
				}
				return group[i].id < group[j].id
			})
			for start := 0; start < len(group); {
				end := start + 1
				for end < len(group) && group[end].value == group[start].value {
					end++
				}
				rank := 0.5
				if len(group) >= 3 {
					rank = 1 - float64(start+end)/(2*float64(len(group)))
				}
				for _, obs := range group[start:end] {
					p := programs[obs.id]
					if speed {
						p.SpeedRank, p.SpeedRankKnown, p.SpeedSamples = rank, true, len(group)
					} else {
						p.DupRank, p.DupRankKnown, p.DupSamples = rank, true, len(group)
					}
				}
				start = end
			}
		}
	}
}
