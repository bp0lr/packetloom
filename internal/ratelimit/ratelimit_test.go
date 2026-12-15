package ratelimit

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestBackoffAndReset(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(Options{Threshold: 3, BaseDelay: time.Second, MaxDelay: 5 * time.Second, Now: func() time.Time { return now }})
	addr := netip.MustParseAddr("203.0.113.10")
	for i := range 2 {
		l.Failed(addr)
		if _, blocked := l.Blocked(addr); blocked {
			t.Fatalf("blocked after %d failures", i+1)
		}
	}
	l.Failed(addr)
	delay, blocked := l.Blocked(addr)
	if !blocked || delay != time.Second {
		t.Fatalf("delay = %v blocked = %v, want 1s/true", delay, blocked)
	}
	now = now.Add(500 * time.Millisecond)
	if delay, blocked = l.Blocked(addr); !blocked || delay != 500*time.Millisecond {
		t.Fatalf("delay = %v blocked = %v, want 500ms/true", delay, blocked)
	}
	now = now.Add(time.Second)
	if _, blocked = l.Blocked(addr); blocked {
		t.Fatal("still blocked after expiry")
	}
	l.Failed(addr)
	if _, blocked = l.Blocked(addr); !blocked {
		t.Fatal("next failure should block again")
	}
	l.Succeeded(addr)
	if _, blocked = l.Blocked(addr); blocked {
		t.Fatal("success did not reset state")
	}
}

func TestIPv4MappedAndZoneNormalize(t *testing.T) {
	now := time.Now()
	l := New(Options{Threshold: 1, Now: func() time.Time { return now }})
	a := netip.MustParseAddr("::ffff:192.0.2.4")
	b := netip.MustParseAddr("192.0.2.4")
	l.Failed(a)
	if _, blocked := l.Blocked(b); !blocked {
		t.Fatal("IPv4-mapped and IPv4 buckets should match")
	}
	v6 := netip.MustParseAddr("fe80::1%eth0")
	l.Failed(v6)
	if _, blocked := l.Blocked(netip.MustParseAddr("fe80::1")); !blocked {
		t.Fatal("IPv6 zone should be stripped")
	}
	parsed, ok := ParseRemoteAddr("[2001:db8::1]:443")
	if !ok || parsed != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("ParseRemoteAddr = %v %v", parsed, ok)
	}
}

func TestBoundedMapAndExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(Options{Threshold: 10, MaxEntries: 2, TTL: time.Minute, Now: func() time.Time { return now }})
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	c := netip.MustParseAddr("192.0.2.3")
	l.Failed(a)
	now = now.Add(time.Second)
	l.Failed(b)
	now = now.Add(time.Second)
	l.Failed(c)
	l.mu.Lock()
	size := len(l.entries)
	l.mu.Unlock()
	if size > 2 {
		t.Fatalf("entries = %d, want <= 2", size)
	}
	now = now.Add(2 * time.Minute)
	l.mu.Lock()
	l.pruneLocked(now)
	left := len(l.entries)
	l.mu.Unlock()
	if left != 0 {
		t.Fatalf("expired entries left = %d", left)
	}
}

func TestConcurrentUse(t *testing.T) {
	l := New(Options{Threshold: 4})
	addr := netip.MustParseAddr("192.0.2.9")
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Failed(addr)
			_, _ = l.Blocked(addr)
			l.Succeeded(addr)
		}()
	}
	wg.Wait()
}
