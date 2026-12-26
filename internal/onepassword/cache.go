package onepassword

import (
	"context"
	"errors"
	"sync"
	"time"
)

const maxCacheEntries = 256

type cacheEntry struct {
	value     string
	expiresAt time.Time
	createdAt time.Time
}

// CachedResolver wraps client.Resolve with a thread-safe, bounded, in-memory
// TTL cache. Only successful resolutions are cached, and nothing is written to disk.
func CachedResolver(client Client, ttl time.Duration) func(ctx context.Context, ref string) (string, error) {
	if client == nil {
		return func(context.Context, string) (string, error) {
			return "", errors.New("onepassword: client is not configured")
		}
	}
	if ttl <= 0 {
		return client.Resolve
	}

	var (
		mu      sync.Mutex
		entries = make(map[string]cacheEntry)
	)

	return func(ctx context.Context, ref string) (string, error) {
		// Even a short TTL can straddle a one-time password's expiry.
		if IsOTPReference(ref) {
			return client.Resolve(ctx, ref)
		}
		now := time.Now()
		mu.Lock()
		if e, ok := entries[ref]; ok && now.Before(e.expiresAt) {
			val := e.value
			mu.Unlock()
			return val, nil
		}
		mu.Unlock()

		val, err := client.Resolve(ctx, ref)
		if err != nil {
			return "", err
		}

		now = time.Now()
		mu.Lock()
		if _, exists := entries[ref]; !exists && len(entries) >= maxCacheEntries {
			for k, e := range entries {
				if !now.Before(e.expiresAt) {
					delete(entries, k)
				}
			}
			if len(entries) >= maxCacheEntries {
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, e := range entries {
					if first || e.createdAt.Before(oldestTime) {
						oldestKey = k
						oldestTime = e.createdAt
						first = false
					}
				}
				if !first {
					delete(entries, oldestKey)
				}
			}
		}
		entries[ref] = cacheEntry{
			value:     val,
			expiresAt: now.Add(ttl),
			createdAt: now,
		}
		mu.Unlock()
		return val, nil
	}
}
