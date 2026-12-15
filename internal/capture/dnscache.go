package capture

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// dnsCacheTTL is the lifetime of a successful cached resolution. Failures are
// not cached: a transient error must not become 30 s of 502.
const (
	dnsCacheTTL        = 30 * time.Second
	dnsCacheMaxEntries = 4096
)

// cachingResolver memoizes successful resolutions by name. The project policy
// is always applied to the returned IPs at use time, so the key does not need
// to include the project. The Dialer still dials exactly the approved IPs
// (pinning), so rebinding between check and connection does not apply.
type cachingResolver struct {
	next Resolver
	ttl  time.Duration
	now  func() time.Time

	mu      sync.Mutex
	entries map[string]dnsEntry
}

type dnsEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

func newCachingResolver(next Resolver, ttl time.Duration) *cachingResolver {
	return &cachingResolver{next: next, ttl: ttl, now: time.Now, entries: make(map[string]dnsEntry)}
}

func (c *cachingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	key := network + "|" + strings.ToLower(host)
	now := c.now()
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Before(e.expires) {
		addrs := append([]netip.Addr(nil), e.addrs...)
		c.mu.Unlock()
		return addrs, nil
	}
	c.mu.Unlock()

	addrs, err := c.next.LookupNetIP(ctx, network, host)
	if err != nil || len(addrs) == 0 {
		return addrs, err
	}
	c.mu.Lock()
	if len(c.entries) >= dnsCacheMaxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheMaxEntries {
			c.entries = make(map[string]dnsEntry)
		}
	}
	c.entries[key] = dnsEntry{addrs: append([]netip.Addr(nil), addrs...), expires: now.Add(c.ttl)}
	c.mu.Unlock()
	return addrs, nil
}
