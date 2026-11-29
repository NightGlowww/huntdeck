package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const queueCoverageSetting = "huntqueue.coverage"

// QueueCoverage accounts for the last build, not a count of a later mutable
// source table. This derived instance-local setting is excluded from seeds.
type QueueCoverage struct {
	Known             bool              `json:"-"`
	Source            *QueueScoreSource `json:"source,omitempty"`
	ModelVersion      string            `json:"model_version"`
	ComputedAt        time.Time         `json:"computed_at"`
	Candidates        int               `json:"candidates"`
	CandidatePrograms int               `json:"candidate_programs"`
	Retained          int               `json:"retained"`
	RetainedPrograms  int               `json:"retained_programs"`
	BelowFloor        int               `json:"below_floor"`
	Truncated         int               `json:"truncated"`
}

// HuntQueueCoverage distinguishes a pre-metadata build from a measured zero.
func (s *Store) HuntQueueCoverage(ctx context.Context) (QueueCoverage, error) {
	return queueCoverageFrom(ctx, s.db.R)
}

func queueCoverageFrom(ctx context.Context, reader queueReader) (QueueCoverage, error) {
	var raw string
	err := reader.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, queueCoverageSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return QueueCoverage{}, nil
	}
	if err != nil {
		return QueueCoverage{}, err
	}
	if raw == "" {
		return QueueCoverage{}, nil
	}
	var coverage QueueCoverage
	if err := json.Unmarshal([]byte(raw), &coverage); err != nil {
		return coverage, fmt.Errorf("queue coverage: %w", err)
	}
	coverage.Known = true
	return coverage, nil
}
