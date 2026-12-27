// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/urls"
)

type resolution struct {
	done     chan struct{}
	begun    time.Time
	domain   string
	counted  bool
	usable   *Provider
	entry    remembered
	next     *remembered
	provider *Provider
	err      error
	lost     []error
}

// share returns what is usable when it needs no resolution, and what a resolution has otherwise.
func (c *Client) share(ctx context.Context, t *target) (provider *Provider, err error) {
	usable, shared, err := c.join(ctx, t)
	if err != nil || shared == nil {
		return usable, err
	}

	var patience <-chan time.Time

	if usable != nil && !c.expired(ctx, usable.ExpiresAt.Add(-resolutionPatience)) {
		timer := time.NewTimer(resolutionPatience - time.Since(shared.begun))
		defer timer.Stop()

		patience = timer.C
	}

	select {
	case <-shared.done:
	case <-ctx.Done():
		return nil, errContext(ctx)
	case <-patience:
		select {
		case <-shared.done:
		default:
			return usable, nil
		}
	}

	return shared.provider, shared.err
}

func (c *Client) join(ctx context.Context, t *target) (usable *Provider, shared *resolution, err error) {
	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	c.mu.Lock()
	defer c.mu.Unlock()

	if ctx.Err() != nil {
		return nil, nil, errContext(ctx)
	}

	now := c.now(ctx)
	entry := c.memory.get(t.key, now)
	kept, known := c.kept(ctx, t)
	usable, shared = entry.usable(kept), c.inflight[t.key]

	if usable != nil && usable == kept && !t.refresh && !c.isDue(ctx, usable) {
		return usable, nil, nil
	}

	if shared != nil {
		if c.joined != nil {
			c.joined()
		}

		return usable, shared, nil
	}

	if rested, err := c.rested(t, &entry, usable, now); rested {
		return usable, nil, err
	}

	shared = &resolution{
		done:    make(chan struct{}),
		begun:   time.Now(),
		counted: !known && entry.provider == nil && !entry.known,
		usable:  usable,
		entry:   entry,
		err:     errServer(errors.New("federationclient: the resolution ended without a result")),
	}

	if err = c.count(shared, t); err != nil {
		return nil, nil, err
	}

	c.inflight[t.key] = shared

	go c.run(context.WithoutCancel(ctx), shared, t)

	return usable, shared, nil
}

// kept returns the provider which was resolved to its Trust Anchors and is not expired, and whether one was.
func (c *Client) kept(ctx context.Context, t *target) (provider *Provider, known bool) {
	if t.own {
		return nil, true
	}

	if provider, known = c.providers.get(t.key); !known {
		return nil, false
	}

	if c.expired(ctx, provider.ExpiresAt) {
		return nil, true
	}

	return provider, true
}

// rested reports whether the call is answered without a resolution.
func (c *Client) rested(t *target, entry *remembered, usable *Provider, now time.Time) (rested bool, err error) {
	// ASVS v5.0.0-15.2.2: repeated costly calls must be prevented, so a resolution which failed is not repeated for a
	// time.
	if entry.isResting(now) && (usable != nil || entry.err != nil) {
		if usable != nil {
			return true, nil
		}

		return true, entry.err
	}

	return usable != nil && !t.refresh && entry.isSettled(now), nil
}

func (c *Client) count(shared *resolution, t *target) (err error) {
	if !shared.counted {
		return nil
	}

	shared.domain = urls.RegistrableDomain(t.id)

	switch {
	// ASVS v5.0.0-15.2.2: resource demanding work must be bounded, so concurrent resolutions are limited for each
	// domain and in total.
	case c.domains[shared.domain] >= c.config.MaxConcurrentResolutionsPerDomain:
		return errLimit("concurrent resolutions of its domain")
	case c.active >= c.config.MaxConcurrentResolutions:
		return errLimit("concurrent resolutions")
	}

	c.active++
	c.domains[shared.domain]++

	return nil
}

func (c *Client) run(ctx context.Context, shared *resolution, t *target) {
	defer func() {
		c.end(ctx, shared, t)

		for _, err := range shared.lost {
			c.report(ctx, err)
		}
	}()

	shared.provider, shared.err = recovered("resolution", func() (*Provider, error) { return c.obtain(ctx, shared, t) })
}

func (c *Client) end(ctx context.Context, shared *resolution, t *target) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.inflight, t.key)

	if shared.counted {
		c.active--

		if c.domains[shared.domain]--; c.domains[shared.domain] <= 0 {
			delete(c.domains, shared.domain)
		}
	}

	if shared.next != nil {
		if shared.next.at.IsZero() {
			shared.next.at = c.now(ctx)
		}

		c.memory.add(shared.next)
	}

	close(shared.done)
}

func (c *Client) report(ctx context.Context, err error) {
	if c.config.OnError == nil {
		return
	}

	// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic of the error callback does not
	// end the process.
	defer func() { _ = recover() }()

	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()

	c.config.OnError(ctx, err)
}

// obtain resolves the target. Without a result it returns what is usable.
func (c *Client) obtain(ctx context.Context, shared *resolution, t *target) (provider *Provider, err error) {
	shared.next = &remembered{key: t.key, known: shared.entry.known}

	provider, missed, err := c.resolve(ctx, t, t.refresh || !shared.counted)

	switch {
	case err != nil:
		return c.retain(ctx, shared, t, nil, err)
	case missed == nil && !t.own:
		c.providers.set(t.key, provider)
	case missed != nil && c.isHinted(ctx, shared, provider):
		return c.retain(ctx, shared, t, provider, missed)
	case missed != nil:
		c.providers.remove(t.key)

		shared.next.provider = provider
	default:
		shared.next.provider = provider
	}

	switch {
	case missed != nil:
		shared.lost = append(shared.lost, fmt.Errorf("federationclient: the provider %q is used with a Trust Chain to the Trust Anchor %q and is not kept, as it could not be resolved to one of its 'trust_anchor_hints': %w", t.id, provider.TrustAnchor, missed))
	case !t.own && c.isDue(ctx, provider):
		shared.next.until = c.settle(ctx, provider)
	}

	return provider, nil
}

// isDue reports whether less than the RequestObjectLifespan is left of the Trust Chain, so that it is resolved again.
func (c *Client) isDue(ctx context.Context, provider *Provider) (due bool) {
	return c.expired(ctx, provider.ExpiresAt.Add(-c.config.RequestObjectLifespan))
}

// settle returns the time until which a Trust Chain which was due when it was resolved is not resolved again: half of
// what is left of it.
func (c *Client) settle(ctx context.Context, provider *Provider) (until time.Time) {
	now := c.now(ctx)

	return now.Add(provider.ExpiresAt.Sub(now) / 2)
}

// isHinted reports whether what is kept is used in place of the Trust Chain to a Trust Anchor which is not in the
// hints. It is not when it has the same Trust Anchor, as it is then the older Trust Chain to one which is not either.
func (c *Client) isHinted(ctx context.Context, shared *resolution, provider *Provider) (hinted bool) {
	usable, kept := shared.usable, shared.entry

	return usable != nil && !c.expired(ctx, usable.ExpiresAt) && usable != kept.provider && usable.TrustAnchor != provider.TrustAnchor
}

// retain returns what was usable before a resolution which failed. The other is remembered when nothing else is.
func (c *Client) retain(ctx context.Context, shared *resolution, t *target, other *Provider, failure error) (provider *Provider, err error) {
	usable, kept := shared.usable, shared.entry

	shared.next.until = kept.until

	if isFinal(failure) {
		if usable == kept.provider {
			usable = nil
		}

		kept = remembered{}
	}

	if kept.provider == nil {
		kept.provider = other
	}

	shared.next.err, shared.next.provider = failure, kept.provider

	// ASVS v5.0.0-16.5.2, v5.0.0-16.5.3: a failed external resource must degrade securely, so the last valid Trust
	// Chain is used but never an expired one.
	if usable == nil || c.expired(ctx, usable.ExpiresAt) {
		return nil, failure
	}

	shared.lost = append(shared.lost, fmt.Errorf("federationclient: the last Trust Chain of %q to the Trust Anchor %q is used, as it could not be resolved again: %w", t.id, usable.TrustAnchor, failure))

	return usable, nil
}

// recovered returns the panic of the call as its error.
func recovered[T any](name string, call func() (T, error)) (result T, err error) {
	defer func() {
		// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic of supplied code becomes an
		// error.
		if r := recover(); r != nil {
			err = errServer(fmt.Errorf("federationclient: the %s panicked: %v", name, r))
		}
	}()

	return call()
}

func (c *Client) resolveChain(ctx context.Context, id string, opts ...federation.ResolveOption) (chain *federation.TrustChain, err error) {
	return recovered("resolution", func() (*federation.TrustChain, error) {
		return c.config.Chains.Resolve(ctx, id, append(opts, federation.WithClock(c.provided(ctx)))...)
	})
}

type search struct {
	c           *Client
	t           *target
	opts        []federation.ResolveOption
	first       *federation.TrustChain
	resolutions int
}

func (c *Client) resolve(ctx context.Context, t *target, fresh bool) (provider *Provider, missed, err error) {
	if t.own {
		provider, err = c.resolveOwn(ctx, t)

		return provider, nil, err
	}

	s := &search{c: c, t: t}

	if fresh {
		s.opts = append(s.opts, federation.WithFreshStatements())
	}

	if s.first, err = s.chain(ctx, t.anchors); err != nil {
		return nil, nil, err
	}

	if _, err = providerEntityType(s.first); err != nil {
		return nil, nil, err
	}

	configuration := s.first.Statements[0]

	s.opts = append(s.opts, federation.WithEntityConfiguration(configuration.Compact()))

	preferred := intersection(t.anchors, configuration.TrustAnchorHints)

	if len(preferred) == 0 {
		provider, err = s.provider(ctx, t.anchors)

		return provider, nil, err
	}

	if provider, err = s.provider(ctx, preferred); err == nil {
		return provider, nil, nil
	}

	if !isFinal(err) {
		if first, ferr := c.provider(ctx, s.first); ferr == nil {
			return first, err, nil
		}

		return nil, nil, err
	}

	others := slices.DeleteFunc(slices.Clone(t.anchors), func(id string) bool { return slices.Contains(preferred, id) })

	if len(others) == 0 {
		return nil, nil, err
	}

	provider, err = s.provider(ctx, others)

	return provider, nil, err
}

func (s *search) chain(ctx context.Context, anchors []string) (chain *federation.TrustChain, err error) {
	// ASVS v5.0.0-15.2.2: resource demanding work must be bounded, so the number of resolutions of one search is
	// limited.
	if s.resolutions >= maxResolutions {
		return nil, federation.ErrInvalidTrustChain.WithDescription("The provider has no usable Trust Chain to the Trust Anchors which were tried, and others were not.")
	}

	s.resolutions++

	return s.c.resolveChain(ctx, s.t.id, append(slices.Clone(s.opts), federation.WithTrustAnchors(anchors...))...)
}

func (s *search) provider(ctx context.Context, anchors []string) (provider *Provider, err error) {
	var failure error

	for len(anchors) != 0 {
		chain := s.first

		if !slices.Contains(anchors, chain.TrustAnchor) {
			if chain, err = s.chain(ctx, anchors); err != nil {
				return nil, failureOf(failure, err)
			}
		}

		if provider, err = s.c.provider(ctx, chain); err == nil {
			return provider, nil
		}

		failure = failureOf(failure, err)
		anchors = slices.DeleteFunc(slices.Clone(anchors), func(id string) bool { return id == chain.TrustAnchor })
	}

	return nil, failure
}

func failureOf(first, next error) (failure error) {
	if first == nil || (isFinal(first) && !isFinal(next)) {
		return next
	}

	return first
}

func isFinal(err error) (final bool) {
	if errors.Is(err, errChainExpired) {
		return false
	}

	return slices.ContainsFunc([]error{federation.ErrInvalidTrustChain, federation.ErrInvalidMetadata, federation.ErrInvalidTrustAnchor, federation.ErrNotFound}, func(target error) bool {
		return errors.Is(err, target)
	})
}

func errLimit(reached string) (err error) {
	return federation.ErrTemporarilyUnavailable.WithDescription("The provider can not be resolved at this time.").WithCause(fmt.Errorf("federationclient: the limit of %s is reached", reached))
}

type memory struct {
	entries map[string]*list.Element
	order   *list.List
}

// remembered is the last resolution of a key: what is usable of it and is not kept, and its error. It is known when
// what was usable of it expired.
type remembered struct {
	key      string
	at       time.Time
	err      error
	provider *Provider
	until    time.Time
	known    bool
}

// usable returns what a call is permitted to use. What is kept goes first.
func (r *remembered) usable(kept *Provider) (provider *Provider) {
	if kept == nil {
		return r.provider
	}

	return kept
}

func (r *remembered) isResting(now time.Time) (resting bool) {
	return isResting(r.at, now)
}

func (r *remembered) isSettled(now time.Time) (settled bool) {
	return !now.Before(r.at) && now.Before(r.until)
}

// A clock which was set back would otherwise rest for as long as it was ahead.
func isResting(at, now time.Time) (resting bool) {
	return !now.Before(at) && now.Before(at.Add(memoryLifespan))
}

func newMemory() (m *memory) {
	return &memory{entries: map[string]*list.Element{}, order: list.New()}
}

func (m *memory) get(key string, now time.Time) (entry remembered) {
	element, ok := m.entries[key]
	if !ok {
		return remembered{}
	}

	entry = *element.Value.(*remembered)

	if entry.provider != nil && !now.Before(entry.provider.ExpiresAt) {
		stored := element.Value.(*remembered)
		stored.provider, stored.known = nil, true
		entry.provider, entry.known = nil, true
	}

	if entry.provider == nil && !entry.known && !entry.isResting(now) && !entry.isSettled(now) {
		m.remove(key)

		return remembered{}
	}

	return entry
}

func (m *memory) add(entry *remembered) {
	m.remove(entry.key)

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the oldest entry is evicted at the limit.
	if m.order.Len() >= memoryLimit {
		m.evict()
	}

	m.entries[entry.key] = m.order.PushBack(entry)
}

// evict removes the oldest entry, and one with a Trust Chain only when there is no other: anyone can cause a failure.
func (m *memory) evict() {
	oldest := m.order.Front()

	for element := oldest; element != nil; element = element.Next() {
		if element.Value.(*remembered).provider == nil {
			oldest = element

			break
		}
	}

	m.remove(oldest.Value.(*remembered).key)
}

func (m *memory) remove(key string) {
	if element, ok := m.entries[key]; ok {
		m.order.Remove(element)
		delete(m.entries, key)
	}
}
