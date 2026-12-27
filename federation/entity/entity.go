// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// Entity is one hosted Federation Entity. It is safe for concurrent use.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type Entity struct {
	config    Config
	cache     cache
	markTypes map[string][]string
	reports   sync.Map
	reported  atomic.Int64
	resolving resolving
	methods   map[string]acceptance
	assertion bool
	callers   callers
}

// New returns the Entity of the Config, and an error for a Config which breaks a rule of the publication of an Entity
// Configuration.
//
// The EntityID is an Entity Identifier, the Signer is not nil and the Lifespan is a whole number of seconds which is
// not negative. Every URL of the Endpoints is one which federation.ValidateEndpoint accepts. An Entity with
// Subordinates has Endpoints.Fetch and Endpoints.List, and an Entity without Subordinates has neither. A Trust Anchor
// has Subordinates. An Entity with HistoricalKeys has Endpoints.HistoricalKeys, and an Entity without HistoricalKeys
// does not. An Entity with a TrustMarkIssuer has Endpoints.TrustMarkStatus, and an Entity without a TrustMarkIssuer has
// no Endpoints.TrustMark, Endpoints.TrustMarkStatus or Endpoints.TrustMarkList. A TrustMarkIssuer has a Storage and one
// or more Types, of which each has a Trust Mark type identifier which is valid UTF-8 with a value and without
// whitespace and control characters, a Lifespan which is a whole number of seconds and is not negative, a LogoURI and a
// Ref which are empty or a URL with the https or http scheme, without whitespace, control characters and a userinfo
// component, a Typ which is empty or one which federation.SignTrustMark signs with, and a Delegation which is empty or
// is a Trust Mark delegation for the Entity and the type. An Entity with a Resolver has Endpoints.Resolve, and an
// Entity without a Resolver does not. A Resolver has Chains which federation.NewChainResolver made and a Cache, a
// MaxAge which is a whole number of seconds and is not negative, and a MaxDiscoveries and a MaxDuration which are not
// negative. The TrustMarks of a Resolver are nil, or have a Status and Chains with every Trust Anchor of the Chains of
// the Resolver. Every name of the Methods of a ClientAuthentication is the metadata parameter of an endpoint which has
// a URL in the Endpoints, and has one or more methods, each 'none' or 'private_key_jwt' and none more than once. A
// ClientAuthentication with the method 'private_key_jwt' has Chains which federation.NewChainResolver made and a
// Replay, and the Options accept an algorithm. The signature of a Delegation is not verified, as the keys of the owner
// of the type are in the Entity Configuration of the Trust Anchor, and its times are not compared until a Trust Mark is
// issued. No function of the SignedJWKS is nil, and no Entity Type Identifier of them is empty or 'federation_entity'.
// An Entity which is not a Trust Anchor has AuthorityHints, and has no TrustMarkIssuers and no TrustMarkOwners. A Trust
// Anchor without AuthorityHints has no TrustAnchorHints, and no value of the TrustAnchorHints is the Entity.
//
// The Entity Configuration is then built once, which calls the Signer and the AuthorityHints, Metadata and TrustMarks
// of the Config with a context which is not that of a request, and New returns within 10 seconds. A build which
// EntityConfiguration refuses for what the Config and its functions return is an error, as is a Trust Mark whose type
// is not that of its element or which is about another Entity, and an Entity Type 'openid_provider' or
// 'oauth_authorization_server' whose 'issuer' is absent or is not the EntityID: the error is returned and is not given
// to Config.OnError. A build which fails as the Signer, AuthorityHints, Metadata or TrustMarks returned an error or
// panicked, or as it did not end in that time, is not an error: the Entity is returned without an Entity Configuration,
// the cause is given to Config.OnError, and the next call builds. The Subordinates, the HistoricalKeys, the SignedJWKS,
// the Storage of the TrustMarkIssuer, the Chains, the TrustMarks and the Cache of the Resolver and the Chains and the
// Replay of the ClientAuthentication are not called.
//
// New does not panic for a Config of any value, and a panic of the Signer and of the AuthorityHints, Metadata,
// TrustMarks and OnError of the Config is recovered. A panic of the Clock is not.
//
// The Config is copied, with its slices and maps, those of its Options, its Resolver, the TrustMarks of its Resolver
// and its ClientAuthentication: a later change of it, other than of what its functions and its Signer return, has no
// effect.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
func New(config Config) (entity *Entity, err error) {
	if err = config.check(); err != nil {
		return nil, err
	}

	entity = &Entity{config: config.clone()}

	entity.markTypes = entity.config.markTypes()
	entity.methods, entity.assertion = entity.config.ClientAuthentication.acceptances()
	entity.resolving.limit, entity.resolving.duration = DefaultMaxDiscoveries, DefaultResolveMaxDuration

	if resolver := entity.config.Resolver; resolver != nil {
		entity.resolving.limit, entity.resolving.duration = resolver.MaxDiscoveries, resolver.MaxDuration
	}

	if entity.assertion {
		// ASVS v5.0.0-15.4.4: Resource allocation prevents starvation. Half of the discoveries are kept for clients
		// which are known, so that anonymous requests cannot take all of them.
		entity.resolving.reserve = entity.resolving.limit / 2
	}

	entity.cache.trial = true

	c, _, err := entity.configuration(context.Background())

	entity.cache.mu.Lock()
	entity.cache.trial, entity.cache.retry = false, time.Time{}
	entity.cache.mu.Unlock()

	if err = refusal(c, err); err != nil {
		return nil, fmt.Errorf("entity: the Entity Configuration could not be built: %w", err)
	}

	return entity, nil
}

func (e *Entity) now(ctx context.Context) (now time.Time) {
	switch {
	case e.config.Clock != nil:
		return clock.GetClock(ctx, e.config.Clock).Now()
	case e.config.Options != nil && e.config.Options.Clock != nil:
		return e.config.Options.Clock.Now()
	default:
		return clock.Real{}.Now()
	}
}

func (e *Entity) provided(ctx context.Context) (provided clock.Clock) {
	if e.config.Clock == nil {
		return nil
	}

	return clock.GetClock(ctx, e.config.Clock)
}

func providedNow(ctx context.Context, provider clock.Provider) (now time.Time) {
	if provider == nil {
		return clock.Real{}.Now()
	}

	return clock.GetClock(ctx, provider).Now()
}

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() (now time.Time) {
	return c.now
}

func (c fixedClock) NowUTC() (now time.Time) {
	return c.now.UTC()
}

func (e *Entity) own(now time.Time) (opts *federation.Options) {
	opts = e.at(now)

	opts.Algorithms = slices.Clone(signatureAlgorithms)

	return opts
}

func (e *Entity) at(now time.Time) (opts *federation.Options) {
	opts = &federation.Options{}

	if e.config.Options != nil {
		*opts = *e.config.Options
	}

	opts.Clock = fixedClock{now: now}

	return opts
}
