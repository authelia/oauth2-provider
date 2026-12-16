// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"container/list"
	"crypto/sha256"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	evidenceLifespan    = 24 * time.Hour
	absentLifespan      = time.Minute
	unavailableLifespan = 30 * time.Second
	staleLifespan       = time.Hour
	refusalLifespan     = 30 * time.Second

	memorySize       = 16384
	memoryDomainSize = 1024

	refusalsSize       = 1024
	refusalsDomainSize = 64
)

type tier int

const (
	tierUnknown tier = iota
	tierChain
	tierStored
	tierExplicit
)

func (t tier) reserved(limit int) (reserved int) {
	switch t {
	case tierStored, tierExplicit:
		return 0
	case tierChain:
		return limit / 4
	default:
		return limit / 2
	}
}

type limiter struct {
	concurrent int
	domain     int
	rate       float64
	burst      int

	mu      sync.Mutex
	active  int
	domains map[string]int
	buckets map[string]*bucket
	sweepAt time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newLimiter(config *Config) (l *limiter) {
	return &limiter{
		concurrent: config.MaxConcurrentResolutions,
		domain:     config.MaxConcurrentResolutionsPerDomain,
		rate:       config.ResolutionRatePerDomain,
		burst:      config.ResolutionBurstPerDomain,
		domains:    map[string]int{},
		buckets:    map[string]*bucket{},
	}
}

func (r *Resolver) limiter(t tier) (l *limiter) {
	if t == tierExplicit {
		return r.explicit
	}

	return r.limits
}

func (l *limiter) acquire(domain string, t tier, now time.Time) (reached string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.domains[domain] >= l.domain-t.reserved(l.domain) {
		return "concurrent resolutions of its domain"
	}

	if l.active >= l.concurrent-t.reserved(l.concurrent) {
		return "concurrent resolutions"
	}

	b := l.bucket(domain, now)

	if b.tokens < float64(1+t.reserved(l.burst)) {
		return "resolutions per second of its domain"
	}

	b.tokens--

	l.active++
	l.domains[domain]++

	return ""
}

func (l *limiter) release(domain string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.active--

	if l.domains[domain]--; l.domains[domain] <= 0 {
		delete(l.domains, domain)
	}
}

func (l *limiter) bucket(domain string, now time.Time) (b *bucket) {
	burst := float64(l.burst)

	if !now.Before(l.sweepAt) {
		l.sweepAt = now.Add(time.Second)

		for key, other := range l.buckets {
			if other.tokens+now.Sub(other.at).Seconds()*l.rate >= burst {
				delete(l.buckets, key)
			}
		}
	}

	var ok bool

	if b, ok = l.buckets[domain]; !ok {
		b = &bucket{tokens: burst, at: now}
		l.buckets[domain] = b

		return b
	}

	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed.Seconds()*l.rate)
	}

	b.at = now

	return b
}

type digest [sha256.Size]byte

type memory[T any] struct {
	lifespan time.Duration
	size     int
	domain   int

	mu      sync.Mutex
	entries map[digest]*list.Element
	domains map[digest]int
	order   *list.List
}

type remembered[T any] struct {
	key, domain digest
	value       T
	at          time.Time
}

func newMemory[T any](lifespan time.Duration, size, domain int) (m *memory[T]) {
	return &memory[T]{lifespan: lifespan, size: size, domain: domain, entries: map[digest]*list.Element{}, domains: map[digest]int{}, order: list.New()}
}

func (m *memory[T]) add(id, domain string, value T, now time.Time) {
	entry := &remembered[T]{key: sha256.Sum256([]byte(id)), domain: sha256.Sum256([]byte(domain)), value: value, at: now}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.drop(m.entries[entry.key])

	if m.domains[entry.domain] >= m.domain {
		for e := m.order.Front(); e != nil; e = e.Next() {
			if e.Value.(*remembered[T]).domain == entry.domain {
				m.drop(e)

				break
			}
		}
	}

	for m.order.Len() >= m.size {
		m.drop(m.order.Front())
	}

	m.entries[entry.key] = m.order.PushBack(entry)
	m.domains[entry.domain]++
}

func (m *memory[T]) get(id string, now time.Time) (value T, at time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	e := m.entries[sha256.Sum256([]byte(id))]
	if e == nil {
		return value, time.Time{}, false
	}

	entry := e.Value.(*remembered[T])

	if !now.Before(entry.at.Add(m.lifespan)) {
		m.drop(e)

		return value, time.Time{}, false
	}

	return entry.value, entry.at, true
}

func (m *memory[T]) remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.drop(m.entries[sha256.Sum256([]byte(id))])
}

func (m *memory[T]) drop(e *list.Element) {
	if e == nil {
		return
	}

	entry := m.order.Remove(e).(*remembered[T])

	delete(m.entries, entry.key)

	if m.domains[entry.domain]--; m.domains[entry.domain] <= 0 {
		delete(m.domains, entry.domain)
	}
}

func registrableDomain(id string) (domain string) {
	parsed, err := url.Parse(id)
	if err != nil {
		return ""
	}

	host := hostOf(parsed)

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr = addr.Unmap().WithZone(""); addr.Is4() {
			return addr.String()
		}

		prefix, _ := addr.Prefix(48)

		return prefix.String()
	}

	if domain, err = publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return host
	}

	return domain
}

func isDomainAllowed(id string, suffixes []string) (allowed bool) {
	parsed, err := url.Parse(id)
	if err != nil {
		return false
	}

	host := hostOf(parsed)

	_, err = netip.ParseAddr(host)
	literal := err == nil

	restricted := false

	for _, suffix := range suffixes {
		suffix = strings.TrimSuffix(strings.ToLower(suffix), ".")

		subdomains := strings.HasPrefix(suffix, ".")

		if suffix = strings.TrimPrefix(suffix, "."); suffix == "" {
			continue
		}

		restricted = true

		if !literal && (strings.HasSuffix(host, "."+suffix) || (!subdomains && host == suffix)) {
			return true
		}
	}

	return !restricted
}

func hostOf(u *url.URL) (host string) {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}
