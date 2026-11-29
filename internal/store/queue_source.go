package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// QueueScoreSource is the exact HuntScore run observed by a candidate reader.
// Generation changes on every committed run, including equal timestamps,
// unchanged model/preset names and genuinely empty scoring runs.
type QueueScoreSource struct {
	Day        string    `json:"day"`
	Model      string    `json:"model"`
	Preset     string    `json:"preset"`
	ComputedAt time.Time `json:"computed_at"`
	Generation int64     `json:"generation"`
}

func readQueueScoreSource(ctx context.Context, reader queueReader) (*QueueScoreSource, error) {
	var source QueueScoreSource
	var at string
	err := reader.QueryRowContext(ctx, `SELECT day,model,preset,computed_at,generation FROM ranking_snapshots
 WHERE kind='huntscore' ORDER BY day DESC LIMIT 1`).Scan(&source.Day, &source.Model, &source.Preset, &at, &source.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("queue scoring source: %w", err)
	}
	source.ComputedAt, err = time.Parse(time.RFC3339Nano, at)
	if err != nil || source.Generation <= 0 {
		return nil, fmt.Errorf("queue scoring source: invalid provenance")
	}
	return &source, nil
}

func (source *QueueScoreSource) same(other *QueueScoreSource) bool {
	if source == nil || other == nil {
		return source == nil && other == nil
	}
	return source.Day == other.Day && source.Generation == other.Generation && source.Model == other.Model &&
		source.Preset == other.Preset && source.ComputedAt.Equal(other.ComputedAt)
}
