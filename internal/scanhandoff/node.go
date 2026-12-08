package scanhandoff

import (
	"context"

	"github.com/mdpsec/huntdeck/internal/scopesentry"
)

// MaxQueuePerNode is the scanner's default per-node queue cap (ScopeSentry's
// TASK_QUEUE_MAX_PER_NODE defaults to 40). Reading it here means HuntDeck stops
// before being refused; operators can override it via ScanConfig.MaxQueue.
const MaxQueuePerNode = 40

// EffectiveMaxQueue returns the per-node queue cap from cfg or the default.
func EffectiveMaxQueue(cfgQueue int) int {
	if cfgQueue > 0 {
		return cfgQueue
	}
	return MaxQueuePerNode
}

// NodeHealthy reports whether n is online, not stalled, not container-memory
// pressured while running, and below maxQueue.
func NodeHealthy(n scopesentry.Node, maxQueue int) bool {
	if maxQueue <= 0 {
		maxQueue = MaxQueuePerNode
	}
	if !n.Online() || n.Stalled {
		return false
	}
	if n.ContainerMem >= 90 && n.RunningCount() >= 1 {
		return false
	}
	return n.QueueLen < maxQueue
}

// nodeLister is the one thing this file needs from the scanner, so the choice
// can be tested without a server.
type nodeLister interface {
	Nodes(ctx context.Context) ([]scopesentry.Node, error)
}

// chooseNode picks where a batch goes.
//
// The operator's node takes it whenever it is online, healthy, and has room:
// they chose it on purpose, and silently moving work elsewhere would make the
// setting a lie. Only when it is offline, unhealthy, or full does the
// least-queued healthy online node take over.
//
// Unreadable nodes are not a reason to refuse: the configured node is used and
// the scanner's own answer decides.
func chooseNode(ctx context.Context, l nodeLister, want string, maxQueue int) (string, error) {
	if maxQueue <= 0 {
		maxQueue = MaxQueuePerNode
	}
	nodes, err := l.Nodes(ctx)
	if err != nil || len(nodes) == 0 {
		return want, nil
	}
	for _, n := range nodes {
		if n.Name == want && NodeHealthy(n, maxQueue) {
			return want, nil
		}
	}
	best := scopesentry.Node{QueueLen: maxQueue}
	for _, n := range nodes {
		if !NodeHealthy(n, maxQueue) {
			continue
		}
		if n.QueueLen < best.QueueLen {
			best = n
		}
	}
	if best.Name == "" {
		return "", ErrBusy
	}
	return best.Name, nil
}
