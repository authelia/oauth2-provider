// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

type keyLookup struct {
	done chan struct{}
	err  error
}

// ResolveOpenIDFederationClientKeys resolves the entity id again when a JWT which it signed has a 'kid' that the JWK
// Set of its stored registration does not have, and returns the client of the registration which has that key. It is
// the oauth2.OpenIDFederationClientKeysResolver, which the root package calls for a Request Object, a client
// assertion and a signed authentication request.
//
// The entity is resolved as one whose registration expired: its Entity Configuration and its keys are obtained again,
// the 'trust_chain' of the request is used as for ResolveOpenIDFederationClient, and the limits of the Resolver apply.
// The registration which is made replaces the stored one, so that a key which the entity no longer publishes is not
// accepted from then on. The stored registration is kept when the resolution fails, when the Entity Configuration
// which the entity publishes is older than that of the registration, and without a write when the keys, the time of
// the Entity Configuration and the Trust Anchor are those which are stored.
//
// At most one resolution is started for an entity in 60 seconds, which is counted by the Resolver and not shared
// between instances. Only a resolution which had its place in the limits counts: one which is refused before a request
// is sent, as without the 'trust_chain' which Config.RequireTrustChain needs, for a failure which is remembered or at a
// limit which is reached, does not keep a later call from one. A call within that time waits for the resolution
// which is in progress, which does not end with the request that started it, and is answered from the stored
// registration. A registration which another instance stored with the key is returned without a resolution. At most
// 16384 entities are remembered, and 1024 of one registrable domain: the earliest is forgotten for another one.
//
// It applies to a usable registration of automatic registration whose keys are those of the 'jwks' or the
// 'signed_jwks_uri' of the entity. An entity with an explicit registration registers again, and the 'jwks_uri' of a
// client is fetched again by the root package.
//
// Every error means that no client has the key. A resolution which was started and failed is also given to
// Config.OnError, as the root package answers the request as one with an unknown key.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (r *Resolver) ResolveOpenIDFederationClientKeys(ctx context.Context, id, kid string) (client oauth2.Client, err error) {
	if kid == "" || !oauth2.IsOpenIDFederationEntityIdentifier(id) || !isDomainAllowed(id, r.config.AllowedDomainSuffixes) {
		return nil, errUnknownKey(id, kid, "the keys of the entity are not resolved again")
	}

	var (
		registration *oauth2.OpenIDFederationRegistration
		found        bool
	)

	if registration, found, err = r.findKey(ctx, id, kid); err != nil {
		return nil, err
	} else if found {
		return r.newClient(ctx, registration)
	}

	lookup, started := r.startKeyLookup(ctx, id)

	// The resolution is that of every call which waits for it, and not of this request alone.
	if started {
		go r.lookupKeys(context.WithoutCancel(ctx), registration, lookup)
	}

	timer := time.NewTimer(r.config.ResolutionTimeout + 2*waitGrace)
	defer timer.Stop()

	select {
	case <-lookup.done:
	case <-ctx.Done():
		return nil, errTemporary("The request ended before the keys of the Federation Entity %q were resolved.", id)
	case <-timer.C:
		return nil, errTemporary("The keys of the Federation Entity %q were not resolved in time.", id)
	}

	if registration, found, err = r.findKey(ctx, id, kid); err != nil {
		return nil, err
	} else if found {
		return r.newClient(ctx, registration)
	}

	if lookup.err != nil {
		return nil, lookup.err
	}

	return nil, errUnknownKey(id, kid, "the entity did not publish it when its keys were resolved less than 60 seconds ago")
}

func (r *Resolver) lookupKeys(ctx context.Context, stored *oauth2.OpenIDFederationRegistration, lookup *keyLookup) {
	admitted := &atomic.Bool{}

	defer func() {
		// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic becomes an error.
		if recovered := recover(); recovered != nil {
			lookup.err = errServer("The keys of the Federation Entity %q could not be resolved as a panic occurred: %q.", stored.ID, fmt.Sprint(recovered))
		}

		// A refusal which sent no request costs its sender nothing, and is neither counted nor reported.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
		if lookup.err != nil && !admitted.Load() {
			r.mu.Lock()

			r.lookups.remove(stored.ID)

			r.mu.Unlock()
		}

		if lookup.err != nil && (admitted.Load() || oauth2.IsOutermostError(lookup.err, oauth2.ErrServerError)) {
			r.report(ctx, fmt.Errorf("oidfed: the registration of the Federation Entity %q was not replaced for a JWT with an unknown 'kid': %w", stored.ID, oauth2.ErrorToDebugRFC6749Error(lookup.err)))
		}

		close(lookup.done)
	}()

	chain, peer := oauth2.OpenIDFederationTrustChainFromContext(ctx)

	var h hints

	if h, lookup.err = r.validateHints(ctx, stored.ID, chain, peer); lookup.err != nil {
		return
	}

	h = r.renew(ctx, stored, h)

	h.replaces, h.keys, h.admitted = false, true, admitted

	// Another request stored a registration, which the callers read.
	if _, lookup.err = r.resolve(ctx, stored.ID, true, len(chain) != 0, h); errors.Is(lookup.err, errChanged) {
		lookup.err = nil
	}
}

func (r *Resolver) findKey(ctx context.Context, id, kid string) (registration *oauth2.OpenIDFederationRegistration, found bool, err error) {
	if registration, err = r.load(ctx, id); err != nil {
		return nil, false, err
	}

	if !r.isKeyed(ctx, registration, id) {
		return nil, false, errUnknownKey(id, kid, "it has no usable registration of automatic registration with a JWK Set")
	}

	return registration, len(registration.Metadata.JSONWebKeys.Key(kid)) != 0, nil
}

func (r *Resolver) isKeyed(ctx context.Context, registration *oauth2.OpenIDFederationRegistration, id string) (keyed bool) {
	return r.isUsable(ctx, registration, id) && registration.RegistrationType == oauth2.OpenIDFederationRegistrationTypeAutomatic &&
		registration.Metadata.JSONWebKeys != nil
}

func (r *Resolver) startKeyLookup(ctx context.Context, id string) (lookup *keyLookup, started bool) {
	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now(ctx)

	// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: excessive calls to costly functions must be limited, so a recent lookup of the
	// keys is not repeated.
	if earlier, _, ok := r.lookups.get(id, now); ok {
		return earlier, false
	}

	lookup = &keyLookup{done: make(chan struct{})}

	r.lookups.add(id, registrableDomain(id), lookup, now)

	return lookup, true
}

func (r *Resolver) isSameKeys(ctx context.Context, a, b *oauth2.OpenIDFederationRegistration) (same bool) {
	if a.Metadata == nil || b.Metadata == nil || a.TrustAnchor != b.TrustAnchor || !a.IssuedAt.Equal(b.IssuedAt) || !r.isUsable(ctx, b, a.ID) {
		return false
	}

	x, err := json.Marshal(a.Metadata.JSONWebKeys)
	if err != nil {
		return false
	}

	y, err := json.Marshal(b.Metadata.JSONWebKeys)

	return err == nil && bytes.Equal(x, y)
}

func errUnknownKey(id, kid, reason string) error {
	return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint(hintEntity).WithDebugf("The Federation Entity %q has no key with the 'kid' %q: %s.", id, kid, reason))
}
