package hackerone

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Report timelines (platform.TimelineFetcher): once a report is disclosed,
// Hacktivity dates it by its disclosure, which can be years after it was
// resolved and paid; its page's timeline has those dates. They're read from
// the GraphQL endpoint behind hackerone.com, anonymously and paced like the
// stats queries, timelineBatch reports per request (HackerOne rejects more
// aliases of one field). Only disclosed reports are shown: others answer
// "Report does not exist". Verified live 2026-11-29.
const (
	timelineBatch = 3
	// timelineEvents bounds the activities read per report; timelines
	// rarely have more than a few dozen.
	timelineEvents = 500
)

type timelineJSON struct {
	Activities struct {
		Edges []struct {
			Node struct {
				Type      string  `json:"__typename"`
				CreatedAt *string `json:"created_at"`
			} `json:"node"`
		} `json:"edges"`
	} `json:"activities"`
}

// FetchTimelines implements platform.TimelineFetcher, one request per
// timelineBatch reports. It stops at the first failed request.
func (c *Client) FetchTimelines(ctx context.Context, ids []string) ([]platform.Timeline, error) {
	out := make([]platform.Timeline, 0, len(ids))
	for start := 0; start < len(ids); start += timelineBatch {
		batch := ids[start:min(start+timelineBatch, len(ids))]
		var params, fields []string
		vars := map[string]any{}
		for i, id := range batch {
			n, err := strconv.ParseInt(id, 10, 64)
			if err != nil || n <= 0 {
				continue // not a HackerOne report ID: not found
			}
			params = append(params, fmt.Sprintf("$r%d: Int!", i))
			fields = append(fields, fmt.Sprintf(`t%d: report(id: $r%d) { activities(first: %d) { edges { node { __typename
				... on ActivitiesBountyAwarded { created_at } ... on ActivitiesBugResolved { created_at } } } } }`, i, i, timelineEvents))
			vars[fmt.Sprintf("r%d", i)] = n
		}
		data := map[string]*timelineJSON{}
		if len(fields) > 0 {
			query := "query Timelines(" + strings.Join(params, ", ") + ") { " + strings.Join(fields, " ") + " }"
			if _, err := c.gql(ctx, false, query, vars, len(batch), &data); err != nil {
				return out, fmt.Errorf("hackerone: report timelines: %w", err)
			}
		}
		for i, id := range batch {
			out = append(out, convertTimeline(id, data[fmt.Sprintf("t%d", i)]))
		}
	}
	return out, nil
}

// convertTimeline reads a report's first resolution and bounty, and how
// many bounties it was awarded; t is nil for a report HackerOne doesn't
// show.
func convertTimeline(id string, t *timelineJSON) platform.Timeline {
	out := platform.Timeline{ID: id, Found: t != nil}
	if t == nil {
		return out
	}
	first := func(at **time.Time, s *string) {
		if v := parseTime(s); v != nil && (*at == nil || v.Before(**at)) {
			*at = v
		}
	}
	for _, e := range t.Activities.Edges {
		switch e.Node.Type {
		case "ActivitiesBugResolved":
			first(&out.ResolvedAt, e.Node.CreatedAt)
		case "ActivitiesBountyAwarded":
			out.Bounties++
			first(&out.BountyAt, e.Node.CreatedAt)
		}
	}
	return out
}
