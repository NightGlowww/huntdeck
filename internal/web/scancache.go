package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/scopesentry"
)

const (
	scanTemplatesTTL = 2 * time.Minute
	scanNodesTTL     = 20 * time.Second
	scanMemTTL       = 30 * time.Second
	scanProjectsTTL  = 60 * time.Second
)

type scanCacheEntry struct {
	templates   []scopesentry.Template
	templatesAt time.Time

	nodes   []scopesentry.Node
	nodesAt time.Time

	projects    []scopesentry.Project
	projectsAt  time.Time
	projectsErr error

	memFree  float64
	memKnown bool
	memAt    time.Time
}

// scanMetaCache caches ScopeSentry metadata (templates, nodes, memory headroom,
// projects) briefly on the server so rapid /scan navigations (like clicking state
// filter pills) do not burn ScopeSentry's per-minute MCP rate limit, and serves
// the last known values on rate-limit/transient errors instead of blanking UI selects.
type scanMetaCache struct {
	mu      sync.Mutex
	entries map[string]*scanCacheEntry
}

func newScanMetaCache() *scanMetaCache {
	return &scanMetaCache{entries: map[string]*scanCacheEntry{}}
}

func scanCacheKey(client *scopesentry.Client) string {
	sum := sha256.Sum256([]byte(client.Key))
	return client.BaseURL + "\x00" + hex.EncodeToString(sum[:8])
}

func (c *scanMetaCache) entryLocked(key string) *scanCacheEntry {
	e, ok := c.entries[key]
	if !ok {
		e = &scanCacheEntry{}
		c.entries[key] = e
	}
	return e
}

func (c *scanMetaCache) Templates(ctx context.Context, client *scopesentry.Client, now time.Time) ([]scopesentry.Template, error) {
	if c == nil {
		return client.Templates(ctx)
	}
	key := scanCacheKey(client)
	c.mu.Lock()
	e := c.entryLocked(key)
	if !e.templatesAt.IsZero() && now.Sub(e.templatesAt) < scanTemplatesTTL {
		out := append([]scopesentry.Template(nil), e.templates...)
		c.mu.Unlock()
		return out, nil
	}
	fallback := append([]scopesentry.Template(nil), e.templates...)
	hasFallback := !e.templatesAt.IsZero()
	c.mu.Unlock()

	fresh, err := client.Templates(ctx)
	if err != nil {
		if hasFallback {
			return fallback, err
		}
		return nil, err
	}
	c.mu.Lock()
	e = c.entryLocked(key)
	e.templates = append([]scopesentry.Template(nil), fresh...)
	e.templatesAt = now
	c.mu.Unlock()
	return fresh, nil
}

func (c *scanMetaCache) Nodes(ctx context.Context, client *scopesentry.Client, now time.Time) ([]scopesentry.Node, error) {
	if c == nil {
		return client.Nodes(ctx)
	}
	key := scanCacheKey(client)
	c.mu.Lock()
	e := c.entryLocked(key)
	if !e.nodesAt.IsZero() && now.Sub(e.nodesAt) < scanNodesTTL {
		out := append([]scopesentry.Node(nil), e.nodes...)
		c.mu.Unlock()
		return out, nil
	}
	fallback := append([]scopesentry.Node(nil), e.nodes...)
	hasFallback := !e.nodesAt.IsZero()
	c.mu.Unlock()

	fresh, err := client.Nodes(ctx)
	if err != nil {
		if hasFallback {
			return fallback, err
		}
		return nil, err
	}
	c.mu.Lock()
	e = c.entryLocked(key)
	e.nodes = append([]scopesentry.Node(nil), fresh...)
	e.nodesAt = now
	c.mu.Unlock()
	return fresh, nil
}

func (c *scanMetaCache) MemAvailablePercent(ctx context.Context, client *scopesentry.Client, now time.Time) (float64, bool, error) {
	if c == nil {
		return client.MemAvailablePercent(ctx)
	}
	key := scanCacheKey(client)
	c.mu.Lock()
	e := c.entryLocked(key)
	if !e.memAt.IsZero() && now.Sub(e.memAt) < scanMemTTL {
		free, known := e.memFree, e.memKnown
		c.mu.Unlock()
		return free, known, nil
	}
	fbFree, fbKnown := e.memFree, e.memKnown
	hasFallback := !e.memAt.IsZero()
	c.mu.Unlock()

	freshFree, freshKnown, err := client.MemAvailablePercent(ctx)
	if err != nil {
		if hasFallback {
			return fbFree, fbKnown, err
		}
		return 0, false, err
	}
	c.mu.Lock()
	e = c.entryLocked(key)
	e.memFree, e.memKnown, e.memAt = freshFree, freshKnown, now
	c.mu.Unlock()
	return freshFree, freshKnown, nil
}

func (c *scanMetaCache) Projects(ctx context.Context, client *scopesentry.Client, now time.Time) ([]scopesentry.Project, error) {
	if c == nil {
		return client.Projects(ctx)
	}
	key := scanCacheKey(client)
	c.mu.Lock()
	e := c.entryLocked(key)
	if !e.projectsAt.IsZero() && now.Sub(e.projectsAt) < scanProjectsTTL {
		out := append([]scopesentry.Project(nil), e.projects...)
		perr := e.projectsErr
		c.mu.Unlock()
		return out, perr
	}
	fallback := append([]scopesentry.Project(nil), e.projects...)
	hasFallback := !e.projectsAt.IsZero() && e.projectsErr == nil
	c.mu.Unlock()

	fresh, err := client.Projects(ctx)
	if err != nil {
		if scopesentry.IsPermissionError(err) {
			c.mu.Lock()
			e = c.entryLocked(key)
			e.projects = nil
			e.projectsErr = err
			e.projectsAt = now
			c.mu.Unlock()
			return nil, err
		}
		if hasFallback {
			return fallback, err
		}
		return nil, err
	}
	c.mu.Lock()
	e = c.entryLocked(key)
	e.projects = append([]scopesentry.Project(nil), fresh...)
	e.projectsErr = nil
	e.projectsAt = now
	c.mu.Unlock()
	return fresh, nil
}

func (c *scanMetaCache) InvalidateRuntime(client *scopesentry.Client) {
	if c == nil || client == nil {
		return
	}
	key := scanCacheKey(client)
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		e.nodesAt = time.Time{}
		e.projectsAt = time.Time{}
		e.memAt = time.Time{}
	}
	c.mu.Unlock()
}
