// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"container/list"
	"context"
	"sync"
	"time"

	"authelia.com/provider/oauth2/clock"
)

// StatementCache keeps the Entity Statements which a ChainResolver fetched, by the Entity Identifiers of the issuer
// and the subject, which are compared as exact strings. A ChainResolver validates a statement which the cache
// returns as it validates one which it fetched, and stores a statement only when it fetched the statement itself and
// accepted a Trust Chain which was built with it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
type StatementCache interface {
	// Get returns the Entity Statement of the issuer about the subject which is kept and is not expired.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
	Get(ctx context.Context, issuer, subject string) (compact string, ok bool)

	// Set keeps the Entity Statement of the issuer about the subject until the time of its 'exp' Claim, in place of
	// the one which is kept. The time is permitted to be in the past, in which case the statement is not kept.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.4
	Set(ctx context.Context, issuer, subject, compact string, expires time.Time)
}

// NewMemoryStatementCache returns a StatementCache which keeps at most MemoryStatementCacheLimit statements in
// memory and is safe for concurrent use. A statement is never returned at or after the time it expires, and is not
// kept when it is set with a time which is not in the future. When a statement is set and the limit is reached, the
// statements which are expired are removed, and then the statement which was set or returned least recently. The time
// is the system time, and not that of the Options or of WithClock: a statement which is returned is validated at the
// time of the call.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func NewMemoryStatementCache() (cache StatementCache) {
	return newMemoryStatementCache(MemoryStatementCacheLimit, nil)
}

type memoryStatementCache struct {
	mu      sync.Mutex
	limit   int
	clock   clock.Clock
	entries map[statementKey]*list.Element
	recent  *list.List
}

type statementKey struct {
	issuer  string
	subject string
}

type memoryStatement struct {
	key     statementKey
	compact string
	expires time.Time
}

func newMemoryStatementCache(limit int, c clock.Clock) (cache *memoryStatementCache) {
	if c == nil {
		c = clock.Real{}
	}

	return &memoryStatementCache{limit: limit, clock: c, entries: map[statementKey]*list.Element{}, recent: list.New()}
}

func (c *memoryStatementCache) Get(_ context.Context, issuer, subject string) (compact string, ok bool) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The entries and their order are only
	// touched while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[statementKey{issuer, subject}]
	if !ok {
		return "", false
	}

	entry := element.Value.(*memoryStatement)

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A statement which has expired is
	// removed and is not returned.
	if !c.clock.Now().Before(entry.expires) {
		c.remove(element)

		return "", false
	}

	c.recent.MoveToFront(element)

	return entry.compact, true
}

func (c *memoryStatementCache) Set(_ context.Context, issuer, subject, compact string, expires time.Time) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The entries and their order are only
	// touched while this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	key := statementKey{issuer, subject}

	if element, ok := c.entries[key]; ok {
		c.remove(element)
	}

	now := c.clock.Now()

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A statement which has already expired
	// is not kept.
	if !now.Before(expires) {
		return
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. At the limit the expired
	// statements are evicted, and then those which were used least recently.
	if len(c.entries) >= c.limit {
		c.expire(now)
	}

	for len(c.entries) >= c.limit && c.recent.Len() > 0 {
		c.remove(c.recent.Back())
	}

	if c.limit <= 0 {
		return
	}

	c.entries[key] = c.recent.PushFront(&memoryStatement{key: key, compact: compact, expires: expires})
}

func (c *memoryStatementCache) expire(now time.Time) {
	for element := c.recent.Back(); element != nil; {
		previous := element.Prev()

		if !now.Before(element.Value.(*memoryStatement).expires) {
			c.remove(element)
		}

		element = previous
	}
}

func (c *memoryStatementCache) remove(element *list.Element) {
	delete(c.entries, c.recent.Remove(element).(*memoryStatement).key)
}
