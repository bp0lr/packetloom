// Package ratelimit implements a bounded, in-memory failed-authentication
// limiter keyed by client IP address with exponential backoff.
package ratelimit

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultThreshold  = 5
	defaultBaseDelay  = 250 * time.Millisecond
	defaultMaxDelay   = 60 * time.Second
	defaultMaxEntries = 4096
	defaultTTL        = 15 * time.Minute
)

// Options configures a Limiter. Zero values use safe defaults.
type Options struct {
	Threshold  int
	BaseDelay  time.Duration
	MaxDelay   time.Duration
	MaxEntries int
	TTL        time.Duration
	Now        func() time.Time
}

// Limiter tracks failed authentication attempts per client IP. It is safe for
// concurrent use.
type Limiter struct {
	mu         sync.Mutex
	entries    map[netip.Addr]*entry
	threshold  int
	baseDelay  time.Duration
	maxDelay   time.Duration
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
}

type entry struct {
	failures  int
	blockedAt time.Time
	lastSeen  time.Time
}

// New creates a Limiter with the provided options.
func New(options Options) *Limiter {
	if options.Threshold <= 0 {
		options.Threshold = defaultThreshold
	}
	if options.BaseDelay <= 0 {
		options.BaseDelay = defaultBaseDelay
	}
	if options.MaxDelay <= 0 {
		options.MaxDelay = defaultMaxDelay
	}
	if options.MaxEntries <= 0 {
		options.MaxEntries = defaultMaxEntries
	}
	if options.TTL <= 0 {
		options.TTL = defaultTTL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Limiter{
		entries:    make(map[netip.Addr]*entry),
		threshold:  options.Threshold,
		baseDelay:  options.BaseDelay,
		maxDelay:   options.MaxDelay,
		maxEntries: options.MaxEntries,
		ttl:        options.TTL,
		now:        options.Now,
	}
}

// NormalizeAddr removes IPv4-mapped IPv6 form and IPv6 zones so equivalent
// client addresses share one bucket.
func NormalizeAddr(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr
}

// ParseRemoteAddr extracts a normalized IP from net/http RemoteAddr.
func ParseRemoteAddr(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return NormalizeAddr(addr), true
}

// Blocked reports whether addr is currently blocked and for how long.
func (l *Limiter) Blocked(addr netip.Addr) (time.Duration, bool) {
	if l == nil || !addr.IsValid() {
		return 0, false
	}
	addr = NormalizeAddr(addr)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	item := l.entries[addr]
	if item == nil {
		return 0, false
	}
	item.lastSeen = now
	if item.blockedAt.IsZero() {
		return 0, false
	}
	if now.Before(item.blockedAt) {
		return item.blockedAt.Sub(now), true
	}
	item.blockedAt = time.Time{}
	return 0, false
}

// Failed records one failed authentication attempt for addr.
func (l *Limiter) Failed(addr netip.Addr) {
	if l == nil || !addr.IsValid() {
		return
	}
	addr = NormalizeAddr(addr)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	item := l.entries[addr]
	if item == nil {
		l.pruneLocked(now)
		if len(l.entries) >= l.maxEntries {
			l.evictOldestLocked()
		}
		item = &entry{}
		l.entries[addr] = item
	}
	item.lastSeen = now
	item.failures++
	if item.failures >= l.threshold {
		exponent := item.failures - l.threshold
		if exponent > 20 {
			exponent = 20
		}
		delay := l.baseDelay << uint(exponent)
		if delay > l.maxDelay || delay <= 0 {
			delay = l.maxDelay
		}
		item.blockedAt = now.Add(delay)
	}
}

// Succeeded clears the failure state for addr after a valid authentication.
func (l *Limiter) Succeeded(addr netip.Addr) {
	if l == nil || !addr.IsValid() {
		return
	}
	addr = NormalizeAddr(addr)
	l.mu.Lock()
	delete(l.entries, addr)
	l.mu.Unlock()
}

func (l *Limiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-l.ttl)
	for addr, item := range l.entries {
		if item.lastSeen.Before(cutoff) && (item.blockedAt.IsZero() || !now.Before(item.blockedAt)) {
			delete(l.entries, addr)
		}
	}
}

func (l *Limiter) evictOldestLocked() {
	var oldestAddr netip.Addr
	var oldest time.Time
	first := true
	for addr, item := range l.entries {
		if first || item.lastSeen.Before(oldest) {
			oldestAddr = addr
			oldest = item.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestAddr)
	}
}
