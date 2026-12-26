package store

import (
	"context"
	"fmt"
	"time"
)

// ReportRead is private sync evidence. Older databases can have LastRead
// without a result. Do not infer a successful listing from that timestamp.
type ReportRead struct {
	Enabled                             bool
	LastResult                          string
	LastRead, LastAttempt, LastComplete *time.Time
}

func (s *Store) ReportRead(ctx context.Context, name string) (ReportRead, error) {
	m, err := s.Settings(ctx, reportSettingKey(name, ""))
	if err != nil {
		return ReportRead{}, err
	}
	get := func(what string) string { return m[reportSettingKey(name, what)] }
	at := func(what string) *time.Time {
		if raw := get(what); raw != "" {
			t := parseTS(raw)
			if !t.IsZero() {
				return &t
			}
		}
		return nil
	}
	result := get("last_result")
	switch result {
	case RunOK, RunPartial, RunFailed:
	default:
		result = "unknown"
	}
	return ReportRead{Enabled: get("off") != "1", LastResult: result, LastRead: at("synced_at"), LastAttempt: at("last_attempt_at"), LastComplete: at("last_complete_at")}, nil
}

// RecordReportRead keeps the existing retry clock independent of the most
// recent fully successful read. Never persist a report or provider error here.
func (s *Store) RecordReportRead(ctx context.Context, name, result string, read bool) error {
	switch result {
	case RunOK, RunPartial, RunFailed:
	default:
		return fmt.Errorf("unknown report sync result %q", result)
	}
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.PutSetting(ctx, reportSettingKey(name, "last_result"), result); err != nil {
			return err
		}
		if err := tx.PutSetting(ctx, reportSettingKey(name, "last_attempt_at"), tx.now); err != nil {
			return err
		}
		if read {
			if err := tx.PutSetting(ctx, reportSettingKey(name, "synced_at"), tx.now); err != nil {
				return err
			}
		}
		if result == RunOK {
			return tx.PutSetting(ctx, reportSettingKey(name, "last_complete_at"), tx.now)
		}
		return nil
	})
}

type ReportCounts struct{ Stored, Manual, Gone int }

// ReportCountsByPlatform reads only counts, never report content.
func (s *Store) ReportCountsByPlatform(ctx context.Context) (map[string]ReportCounts, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT platform,count(*),count(*) FILTER (WHERE source='manual'),count(gone_at)
 FROM my_reports GROUP BY platform`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]ReportCounts)
	for rows.Next() {
		var k string
		var counts ReportCounts
		if err := rows.Scan(&k, &counts.Stored, &counts.Manual, &counts.Gone); err != nil {
			return nil, err
		}
		out[k] = counts
	}
	return out, rows.Err()
}
