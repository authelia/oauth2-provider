// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

const (
	buildTimeout    = 10 * time.Second
	buildRetryDelay = 5 * time.Second
)

type cache struct {
	mu      sync.Mutex
	current *configuration
	failed  *outcome
	retry   time.Time
	flight  *flight
	latest  *flight
	busy    bool
	trial   bool
}

type configuration struct {
	compact string
	issued  time.Time
	fresh   time.Time
	stale   time.Time
	keys    []string
	dropped []*markError
}

type flight struct {
	done    chan struct{}
	keys    []string
	awaited bool
	outcome *outcome
}

type outcome struct {
	built *configuration
	err   error
	keys  []string
}

func (c *configuration) current(now time.Time) (current bool) {
	return c != nil && !now.Before(c.issued) && now.Before(c.fresh)
}

// served reports whether the configuration is served at the time: its 'iat' is not in the future and it is not stale.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
func (c *configuration) served(now time.Time) (served bool) {
	return c != nil && !now.Before(c.issued) && now.Before(c.stale)
}

func (c *configuration) permitted(now time.Time, failed *outcome) (permitted bool) {
	if failed == nil || !c.served(now) {
		return false
	}

	return failed.keys == nil || !slices.ContainsFunc(c.keys, func(key string) bool { return !slices.Contains(failed.keys, key) })
}

func (e *Entity) configuration(ctx context.Context) (c *configuration, age time.Duration, err error) {
	now := e.now(ctx)

	e.cache.mu.Lock()

	c, failed := e.cache.current, e.cache.failed

	if c.current(now) && (failed == nil || c.permitted(now, failed)) {
		e.cache.mu.Unlock()

		return c, c.fresh.Sub(now), nil
	}

	if e.cache.flight == nil && (failed == nil || !time.Now().Before(e.cache.retry)) {
		e.start(now)
	}

	f := e.cache.flight

	e.cache.mu.Unlock()

	switch {
	case c.permitted(now, failed):
		return c, 0, nil
	case f == nil:
		return nil, 0, failed.err
	}

	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, 0, fault("the request ended before the Entity Configuration was built: %w", context.Cause(ctx))
	}

	now = e.now(ctx)

	switch built := f.outcome.built; {
	case f.outcome.err == nil && built.served(now):
		return built, max(0, built.fresh.Sub(now)), nil
	case f.outcome.err == nil:
		return nil, 0, unavailable("the Entity Configuration which was built is not one which is served at the current time")
	case c.permitted(now, f.outcome):
		return c, 0, nil
	default:
		return nil, 0, f.outcome.err
	}
}

func (e *Entity) refresh(ctx context.Context) (err error) {
	if ctx.Value(building{}) == any(e) {
		return fault("the Entity Configuration is not built again for a function of the Config, which the build that called it waits for")
	}

	e.cache.mu.Lock()

	running := e.cache.flight

	if running == nil {
		e.start(e.now(ctx))
	}

	f := e.cache.flight

	e.cache.mu.Unlock()

	if running != nil {
		select {
		case <-running.done:
		case <-ctx.Done():
			return fault("the request ended before the Entity Configuration was built: %w", context.Cause(ctx))
		}

		e.cache.mu.Lock()

		if e.cache.latest == running {
			e.start(e.now(ctx))
		}

		f = e.cache.latest

		e.cache.mu.Unlock()
	}

	select {
	case <-f.done:
		return f.outcome.err
	case <-ctx.Done():
		return fault("the request ended before the Entity Configuration was built: %w", context.Cause(ctx))
	}
}

func (e *Entity) publishes(ctx context.Context, key *jose.JSONWebKey) {
	if key == nil || ctx.Value(building{}) == any(e) {
		return
	}

	_, identities, err := identify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	if err != nil {
		return
	}

	for own := false; !own; {
		e.cache.mu.Lock()

		switch c := e.cache.current; {
		case c != nil && slices.Contains(c.keys, identities[0]):
			e.cache.mu.Unlock()

			return
		case e.cache.flight != nil:
		case time.Now().Before(e.cache.retry):
			e.cache.mu.Unlock()

			return
		default:
			own = true

			e.start(e.now(ctx))
		}

		f := e.cache.flight

		if slices.Contains(f.keys, identities[0]) {
			f.awaited = true
		}

		e.cache.mu.Unlock()

		select {
		case <-f.done:
		case <-ctx.Done():
			return
		}

		if f.outcome.err != nil {
			return
		}
	}

	e.unpublished(ctx, key, identities[0])
}

func (e *Entity) unpublished(ctx context.Context, key *jose.JSONWebKey, identity string) {
	e.cache.mu.Lock()

	c := e.cache.current

	unpublished := c != nil && !slices.Contains(c.keys, identity)

	if unpublished {
		e.cache.retry = time.Now().Add(buildRetryDelay)
	}

	e.cache.mu.Unlock()

	if unpublished {
		e.report(ctx, fault("the Signer signs with the key %q, which is not one of the public keys which it returned to the build of the Entity Configuration: what the key signs is not verified with the Entity Configuration", key.KeyID))
	}
}

type building struct{}

type signing struct {
	entity *Entity
}

func (s signing) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	if key, err = s.entity.config.Signer.SigningKey(ctx); err == nil {
		s.entity.publishes(ctx, key)
	}

	return key, err
}

func (s signing) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	return s.entity.config.Signer.PublicKeys(ctx)
}

func (e *Entity) signer() (signer federation.Signer) {
	return signing{e}
}

func (e *Entity) start(now time.Time) {
	f := &flight{done: make(chan struct{})}

	e.cache.flight, e.cache.latest = f, f

	if e.cache.busy {
		go e.finish(f, nil, unavailable("no build is started as a build which did not return after %s has not returned", buildTimeout), false)

		return
	}

	e.cache.busy = true

	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), building{}, e), buildTimeout)

	stop := context.AfterFunc(ctx, func() {
		e.cache.mu.Lock()

		awaited := f.awaited

		e.cache.mu.Unlock()

		if awaited {
			e.finish(f, nil, unavailable("the build did not return after %s, while a signature of the Entity waited for the build: a function of the Config which signs with the Entity, as IssueTrustMark does, signs with the context which it is given, and waits for the build which called it with any other: %w", buildTimeout, context.Cause(ctx)), false)

			return
		}

		e.finish(f, nil, unavailable("the build did not return after %s: %w", buildTimeout, context.Cause(ctx)), false)
	})

	go func() {
		built, err := e.attempt(ctx, f, now)

		stop()
		e.finish(f, built, err, true)
		cancel()
	}()
}

func (e *Entity) attempt(ctx context.Context, f *flight, now time.Time) (built *configuration, err error) {
	defer func() {
		if cause := recover(); cause != nil {
			built, err = nil, unavailable("a function of the Config panicked: %v", cause)
		}
	}()

	return e.build(ctx, f, now)
}

func (e *Entity) learn(f *flight, keys []string) {
	e.cache.mu.Lock()
	defer e.cache.mu.Unlock()

	f.keys = keys
}

func (e *Entity) finish(f *flight, built *configuration, err error, returned bool) {
	e.cache.mu.Lock()

	if returned {
		e.cache.busy = false
	}

	if f.outcome != nil {
		e.cache.mu.Unlock()

		return
	}

	if f.keys == nil && e.cache.failed != nil {
		f.keys = e.cache.failed.keys
	}

	f.outcome, e.cache.flight = &outcome{built: built, err: err, keys: f.keys}, nil

	if err == nil {
		e.cache.current, e.cache.failed = built, nil
	} else {
		e.cache.failed, e.cache.retry = f.outcome, time.Now().Add(buildRetryDelay)
	}

	quiet := e.cache.trial && refusal(built, err) != nil

	close(f.done)

	e.cache.mu.Unlock()

	if quiet {
		return
	}

	if built != nil {
		for _, dropped := range built.dropped {
			e.report(context.Background(), dropped)
		}
	}

	e.report(context.Background(), err)
}

func refusal(built *configuration, err error) (refused error) {
	var source *sourceError

	switch {
	case errors.As(err, &source):
		return nil
	case err != nil:
		return err
	case built == nil:
		return nil
	}

	for _, dropped := range built.dropped {
		if dropped.rule {
			return fmt.Errorf("entity: the Trust Mark at index %d is refused: %w", dropped.index, dropped.cause)
		}
	}

	return nil
}

func (e *Entity) report(ctx context.Context, err error) {
	if err == nil || e.config.OnError == nil {
		return
	}

	defer func() { _ = recover() }()

	e.config.OnError(ctx, err)
}

type sourceError struct {
	cause error
}

func (e *sourceError) Error() (message string) {
	return e.cause.Error()
}

func (e *sourceError) Unwrap() (cause error) {
	return e.cause
}

type markError struct {
	index int
	rule  bool
	cause error
}

func (e *markError) Error() (message string) {
	return fmt.Sprintf("entity: the Trust Mark at index %d is left out of the Entity Configuration: %v", e.index, e.cause)
}

func (e *markError) Unwrap() (cause error) {
	return e.cause
}

func fault(format string, args ...any) (err error) {
	return federation.ErrServerError.WithCause(fmt.Errorf("entity: "+format, args...))
}

func unavailable(format string, args ...any) (err error) {
	return federation.ErrServerError.WithCause(&sourceError{fmt.Errorf("entity: "+format, args...)})
}
