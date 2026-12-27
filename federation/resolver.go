// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/httpguard"
)

// ChainResolverConfig is the configuration of a ChainResolver.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10
type ChainResolverConfig struct {
	// Fetcher obtains the Entity Statements, and is required. Every call of it counts as one request, which an
	// HTTPFetcher guarantees. The Client of an HTTPFetcher which evidently connects to every address is refused, see
	// NewChainResolver. A Fetcher of another type, also one which has an HTTPFetcher, is not inspected.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
	Fetcher Fetcher

	// TrustAnchors are the Trust Anchors which are trusted. At least one is required, and each is one which
	// ValidateTrustChain accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10
	TrustAnchors []TrustAnchor

	// Options are the options of the validation of every Entity Statement and Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
	Options *Options

	// Cache keeps the Entity Statements which were fetched and were part of a Trust Chain which was accepted. It is
	// optional. A statement which it has is used until its 'exp' Claim, so that a Subordinate which its superior removed
	// is accepted until then.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
	Cache StatementCache

	// MaxPathLength is the exact number of Intermediate Entities which are accepted between the subject and the Trust
	// Anchor of a Trust Chain, at most 10, which is the limit of ValidateTrustChain. The value 0 is
	// DefaultMaxPathLength.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxPathLength int

	// MaxAuthorityHints is the number of values of an 'authority_hints' Claim which are followed, from the first,
	// each of which is the fetch of an Entity Configuration. A value which is repeated is counted once, and a value
	// which names a Trust Anchor is matched anywhere in the Claim and is not counted. The value 0 is
	// DefaultMaxAuthorityHints.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxAuthorityHints int

	// MaxFetches is the number of calls of the Fetcher in one call of Resolve or ResolveAll, over every path and
	// every attempt, which are made in the order which ResolveAll describes. It is also the number of candidate Trust
	// Chains which one attempt validates, and MaxFetches times MaxAuthorityHints is the number of paths which one
	// attempt follows. The value 0 is DefaultMaxFetches.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxFetches int

	// MaxDuration is the time which one call of Resolve or ResolveAll takes at most, over every fetch and every
	// attempt. The value 0 is DefaultMaxDuration.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxDuration time.Duration
}

// ChainResolver discovers the Trust Chains of an Entity. It is safe for concurrent use.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10
type ChainResolver struct {
	fetcher    Fetcher
	anchors    []TrustAnchor
	opts       *Options
	cache      StatementCache
	maxPath    int
	maxHints   int
	maxFetches int
	maxTime    time.Duration
}

// ResolveOption is an option of one call of ChainResolver.Resolve or ChainResolver.ResolveAll.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
type ResolveOption func(o *resolveOptions)

type resolveOptions struct {
	clock         clock.Clock
	opts          *Options
	configuration string
	supplied      bool
	kind          StatementKind
	chain         []string
	anchors       []string
	restricted    bool
	fresh         bool
}

// NewChainResolver returns a ChainResolver, or an ErrServerError when the configuration has no Fetcher, has no Trust
// Anchor, has a Trust Anchor which ValidateTrustChain refuses, has a limit or a MaxDuration which is negative, or has
// a MaxPathLength above the 10 Intermediate Entities which ValidateTrustChain accepts. The Trust Anchors and the
// Options are copied.
//
// A Fetcher which is an *HTTPFetcher is refused as well when its Client evidently can not refuse a special-use address:
// one without an HTTPClient or a Transport, and one whose Transport is an [http.Transport] which has a Proxy, as the
// proxy connects to the address, or neither a DialContext nor a DialTLSContext. The client of resilient.New is
// therefore refused, unless it has resilient.WithSSRFGuard with resilient.WithSSRFNoProxy. That a Client is accepted does
// not say that it refuses an address, which is the duty of the caller. A Client whose guard is the older Dial field of
// the [http.Transport], or a proxy which filters, needs an [http.RoundTripper] of another type around its Transport.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10
func NewChainResolver(config ChainResolverConfig) (resolver *ChainResolver, err error) {
	if config.Fetcher == nil {
		return nil, ErrServerError.WithCause(errors.New("federation: the chain resolver has no fetcher"))
	}

	if err = validateFetcher(config.Fetcher); err != nil {
		return nil, err
	}

	if len(config.TrustAnchors) == 0 {
		return nil, ErrServerError.WithCause(errors.New("federation: the chain resolver has no Trust Anchor"))
	}

	if err = config.Options.check(); err != nil {
		return nil, err
	}

	if err = validateTrustAnchors(config.TrustAnchors, config.Options.algorithms()); err != nil {
		return nil, err
	}

	resolver = &ChainResolver{fetcher: config.Fetcher, cache: config.Cache, anchors: make([]TrustAnchor, len(config.TrustAnchors))}

	for i, anchor := range config.TrustAnchors {
		resolver.anchors[i] = TrustAnchor{EntityID: anchor.EntityID, Keys: &jose.JSONWebKeySet{Keys: cloneTrustAnchorKeys(anchor.Keys.Keys)}}
	}

	resolver.opts = config.Options.clone()

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The path length, the
	// superiors and the requests of a resolution always have a limit, and none can be turned off.
	if resolver.maxPath, err = resolverLimit("MaxPathLength", config.MaxPathLength, DefaultMaxPathLength, maxChainIntermediates); err != nil {
		return nil, err
	}

	if resolver.maxHints, err = resolverLimit("MaxAuthorityHints", config.MaxAuthorityHints, DefaultMaxAuthorityHints, 0); err != nil {
		return nil, err
	}

	if resolver.maxFetches, err = resolverLimit("MaxFetches", config.MaxFetches, DefaultMaxFetches, 0); err != nil {
		return nil, err
	}

	if config.MaxDuration < 0 {
		return nil, ErrServerError.WithCause(errors.New("federation: the chain resolver has a negative MaxDuration"))
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A resolution always has a
	// maximum duration.
	if resolver.maxTime = config.MaxDuration; resolver.maxTime == 0 {
		resolver.maxTime = DefaultMaxDuration
	}

	return resolver, nil
}

func validateFetcher(fetcher Fetcher) (err error) {
	f, ok := fetcher.(*HTTPFetcher)
	if !ok {
		return nil
	}

	if f == nil {
		return ErrServerError.WithCause(errors.New("federation: the HTTP fetcher of the chain resolver is nil"))
	}

	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented. A client of an HTTPFetcher which evidently connects
	// to every address, or uses a proxy, is refused. The client of a Fetcher of another type is not inspected.
	if err = httpguard.Validate(f.Client); err != nil {
		return ErrServerError.WithCause(fmt.Errorf("federation: the client of the HTTP fetcher of the chain resolver is refused: %w", err))
	}

	return nil
}

func resolverLimit(name string, value, fallback, most int) (limit int, err error) {
	switch {
	case value < 0:
		return 0, ErrServerError.WithCause(fmt.Errorf("federation: the chain resolver has a negative %s", name))
	case most != 0 && value > most:
		return 0, ErrServerError.WithCause(fmt.Errorf("federation: the chain resolver has a %s above %d", name, most))
	case value == 0:
		return fallback, nil
	}

	return value, nil
}

// WithEntityConfiguration is the ResolveOption for a subject whose Entity Configuration was handed over: it is not
// fetched, and is the first Entity Statement of every Trust Chain which is discovered. A statement which is not a
// valid Entity Configuration of the subject is an ErrInvalidTrustChain. The statement is never stored in the
// StatementCache.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
func WithEntityConfiguration(compact string) (option ResolveOption) {
	return func(o *resolveOptions) {
		o.configuration, o.supplied, o.kind = compact, true, KindEntityStatement
	}
}

// WithRegistrationRequest is the ResolveOption for a subject which handed over an explicit registration request: it
// is WithEntityConfiguration for a statement which ParseEntityStatement accepts as a KindExplicitRegistrationRequest,
// with its 'aud' Claim and its 'trust_chain' and 'peer_trust_chain' header parameters, which WithEntityConfiguration
// refuses. Every Trust Chain of the call is then one which ValidateRegistrationTrustChain accepts, the Trust Chain of
// WithTrustChain as well, and is the Trust Chain of the request and not of the Entity Configuration which the subject
// publishes. The request is never stored in the StatementCache. The last of WithEntityConfiguration and
// WithRegistrationRequest is the one which is used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func WithRegistrationRequest(compact string) (option ResolveOption) {
	return func(o *resolveOptions) {
		o.configuration, o.supplied, o.kind = compact, true, KindExplicitRegistrationRequest
	}
}

// WithTrustChain is the ResolveOption for a subject whose Trust Chain was handed over: the chain is validated first
// and without a request, and is the only result when it is accepted. Trust Chains are discovered only when it is
// refused, which it is unless ValidateTrustChain accepts it with the Trust Anchors of the call, its subject is the
// subject of the call as an exact string, it has no more Intermediate Entities than MaxPathLength, and its first
// statement is the statement of WithEntityConfiguration when both are given. No statement of the chain is stored in
// the StatementCache.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
func WithTrustChain(raw []string) (option ResolveOption) {
	return func(o *resolveOptions) {
		o.chain = slices.Clone(raw)
	}
}

// WithClock is the ResolveOption for a call whose current time is that of the clock and not of the Clock of the Options
// of the ChainResolver: every Entity Statement and Trust Chain of the call is validated at that time, which is taken
// once for each, and a Trust Chain which is expired by it is refused. A nil clock changes nothing. The StatementCache
// keeps its own clock.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func WithClock(c clock.Clock) (option ResolveOption) {
	return func(o *resolveOptions) {
		if c != nil {
			o.clock = c
		}
	}
}

// WithTrustAnchors is the ResolveOption which restricts the call to the Trust Anchors of the ChainResolver with
// these Entity Identifiers, for the Trust Chain of WithTrustChain as well. A Trust Anchor which is not named is an
// Entity like any other. A call which is left without a Trust Anchor is an ErrInvalidTrustAnchor.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
func WithTrustAnchors(ids ...string) (option ResolveOption) {
	return func(o *resolveOptions) {
		o.anchors, o.restricted = append(o.anchors, ids...), true
	}
}

// WithFreshStatements is the ResolveOption which reads no Entity Statement from the StatementCache: every one which was
// not handed over is fetched, and is stored in the StatementCache as ResolveAll describes. It is for a caller which
// replaces what it knows about the subject, as the StatementCache returns a statement until it expires, also when its
// issuer has published another.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func WithFreshStatements() (option ResolveOption) {
	return func(o *resolveOptions) {
		o.fresh = true
	}
}

// Resolve returns the first Trust Chain which ResolveAll returns: of the valid Trust Chains which are found within
// MaxFetches and MaxDuration the one with the fewest Intermediate Entities, and of those the one which expires last.
// It is found as ResolveAll finds it, except that no Entity Configuration is fetched for a Trust Chain with more
// Intermediate Entities than the first which is valid. A shorter Trust Chain which the limits did not let it fetch
// is not found.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.3
func (r *ChainResolver) Resolve(ctx context.Context, subject string, opts ...ResolveOption) (chain *TrustChain, err error) {
	var chains []*TrustChain

	if chains, err = r.resolve(ctx, subject, false, opts); err != nil {
		return nil, err
	}

	return chains[0], nil
}

// ResolveAll returns the valid Trust Chains from the subject to the Trust Anchors, ordered by their number of
// Intermediate Entities and then from the one which expires last, and at least one.
//
// The Entity Configuration of the subject is fetched, and then that of each Entity which an 'authority_hints' Claim
// names, one more Intermediate Entity at a time: every Trust Chain of one number of Intermediate Entities is
// validated before an Entity Configuration of the next is fetched. A hint which is repeated is used once, a hint
// which names a Trust Anchor is used wherever it is in the Claim, a hint which names an Entity of its own path is not
// used, and of the other hints the first MaxAuthorityHints are followed. A path ends at a Trust Anchor and is
// abandoned after MaxPathLength Intermediate Entities, and no statement is fetched twice. The Entity Configuration of
// the subject is the only statement of the Trust Chain of a subject which is a Trust Anchor. Every Entity
// Configuration is the one of the Entity Identifier which was asked for, as an exact string, and validates with a key
// of its own 'jwks' Claim, and that of a Trust Anchor with the keys which are configured as well. The Subordinate
// Statements of a path which reached a Trust Anchor are fetched from the Trust Anchor down, and every one has the
// 'iss' and 'sub' Claims which were asked for, as exact strings. Every chain is then validated by ValidateTrustChain.
//
// The Entity Configuration of an Intermediate Entity also validates with a key of the 'jwks' Claim of the Subordinate
// Statement of its superior about it, which Section 10.2 requires only of the subject. A fetch endpoint is therefore
// requested only when it is published in an Entity Configuration which a Trust Anchor vouches for, and an Entity
// which the federation does not know cannot direct a request to an endpoint of its choice. An Intermediate Entity
// which signs its Entity Configuration with a key which its superior has not published is not followed until the
// superior publishes it.
//
// No more than MaxFetches statements are fetched. The Entities of one number of Intermediate Entities are fetched and
// their Trust Chains validated in turns: where an Entity Configuration names several superiors, each of them has one
// turn before any has a second, and so has each of theirs below it. An Entity Configuration is fetched only while the
// fetches which remain after it are as many as one Trust Chain through it needs, which is one Subordinate Statement
// for each Entity below the Trust Anchor and the Entity Configuration of a Trust Anchor, less the statements which
// the call has already. A superior which names many superiors of its own therefore takes the fetches of a path beside
// it only after that path had its turn. A Trust Chain of N Intermediate Entities needs 2N+3 fetches, and each turn
// which a superior beside its path takes before it needs one more, as does each fetch for a Trust Chain which is
// validated before it: a Trust Chain is not found when these are more than MaxFetches, which a subject or a superior
// can cause by naming superiors which each name more or which name a Trust Anchor, and the more so the longer the
// path is. With the default limits a path of three Intermediate Entities is found beside one such superior of the
// subject, and one of two beside four of them. A larger MaxFetches raises the limit. A statement of the
// StatementCache is validated as one which was fetched, and when no Trust Chain is valid and one was used the
// discovery is repeated once without the StatementCache, within the same MaxFetches. The statements of a Trust Chain
// which was accepted, and the Entity Configurations of its Intermediate Entities, are stored when this call fetched
// them.
//
// A call takes no longer than MaxDuration. The Trust Chains which were validated by then are returned.
//
// When no Trust Chain is valid the error is an ErrTemporarilyUnavailable if a fetch failed for a transient reason,
// or MaxFetches or MaxDuration was reached, an ErrNotFound if the subject publishes no Entity Configuration, which
// is a response of the Fetcher that is an ErrNotFound, an ErrInvalidRequest if the subject is not an Entity
// Identifier, an ErrInvalidMetadata if a candidate Trust Chain was refused by its metadata policies, and an
// ErrInvalidTrustChain otherwise, which includes an Entity Configuration of the subject that is published and is not
// valid. An ErrInvalidMetadata does not say that the subject is at fault: a superior causes it with a metadata policy,
// and another candidate is permitted to have failed for another reason. The description of an ErrInvalidTrustChain
// says so when 'authority_hints' values were not followed or candidates were not inspected, and that of an
// ErrInvalidMetadata does not. A context which ends is returned as its own error, without an error code, also when
// MaxDuration is reached as well.
//
// The Entities which a subject names decide whether its failure is an ErrTemporarilyUnavailable: a subject which
// names a superior that does not answer, or that refuses the request with a status code other than 404 and 410, is not
// distinguished from one whose federation is unavailable. A caller MUST limit the rate of the calls for a subject
// which fail with it as it limits those which fail with any other error.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (r *ChainResolver) ResolveAll(ctx context.Context, subject string, opts ...ResolveOption) (chains []*TrustChain, err error) {
	return r.resolve(ctx, subject, true, opts)
}

// ValidateTrustChain returns the Trust Chain of the Entity Statements which were handed over, whatever its subject,
// as WithTrustChain accepts it: ValidateTrustChain accepts it with the Trust Anchors and the Options of the
// ChainResolver and it has no more Intermediate Entities than MaxPathLength. No request is made, nothing is
// discovered when the chain is refused, and no statement is read from or stored in the StatementCache. The options
// are WithTrustAnchors, WithEntityConfiguration and WithRegistrationRequest, with which the first statement of the
// chain is the statement which is given, and WithTrustChain is ignored. WithClock is the current time of the call.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func (r *ChainResolver) ValidateTrustChain(raw []string, opts ...ResolveOption) (chain *TrustChain, err error) {
	var (
		o       *resolveOptions
		anchors []TrustAnchor
	)

	if o, anchors, err = r.options(opts); err != nil {
		return nil, err
	}

	o.chain = raw

	return r.static("", anchors, o)
}

// TrustAnchors returns the Entity Identifiers of the Trust Anchors of the ChainResolver, in the order of its
// configuration. The result is a copy.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10
func (r *ChainResolver) TrustAnchors() (ids []string) {
	if r == nil {
		return nil
	}

	ids = make([]string, len(r.anchors))

	for i := range r.anchors {
		ids[i] = r.anchors[i].EntityID
	}

	return ids
}

// TrustAnchorKeys returns the public Federation Entity Keys which are configured for the Trust Anchor of the
// ChainResolver with the Entity Identifier, and nil when it has none. The result is a copy.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
func (r *ChainResolver) TrustAnchorKeys(id string) (keys *jose.JSONWebKeySet) {
	if r == nil {
		return nil
	}

	for i := range r.anchors {
		if r.anchors[i].EntityID == id && r.anchors[i].Keys != nil {
			return &jose.JSONWebKeySet{Keys: cloneTrustAnchorKeys(r.anchors[i].Keys.Keys)}
		}
	}

	return nil
}

// EntityConfiguration returns the Entity Configuration which the Entity publishes, in the JWS Compact Serialization, as
// the Fetcher obtained it. It is not validated and MUST NOT be trusted: it is for a caller which has to know whether
// the Entity publishes one before its Trust Chain is resolved, which gives it to Resolve with WithEntityConfiguration.
// The call makes one request, does not use the StatementCache, and is bounded by the context and not by MaxDuration.
//
// The error is the one of the Fetcher, which is an ErrNotFound when the Entity publishes no Entity Configuration and an
// ErrTemporarilyUnavailable when this is not known. An identifier which is not an Entity Identifier is an
// ErrInvalidRequest and makes no request, and a ChainResolver which NewChainResolver did not return is an
// ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.1
func (r *ChainResolver) EntityConfiguration(ctx context.Context, id string) (compact string, err error) {
	if r == nil || r.fetcher == nil {
		return "", ErrServerError.WithCause(errors.New("federation: the chain resolver was not made by NewChainResolver"))
	}

	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs. No request is made for
	// a value which is not an Entity Identifier.
	if err = ValidateEntityIdentifier(id); err != nil {
		return "", err
	}

	if compact, err = r.fetcher.EntityConfiguration(ctx, id); err != nil {
		return "", err
	}

	return compact, nil
}

// Options returns a copy of the Options of the ChainResolver, which is never nil, for the validation of a JWT which
// belongs to a Trust Chain that it returned, such as the one of VerifySignedJWKS.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func (r *ChainResolver) Options() (opts *Options) {
	if r == nil || r.opts == nil {
		return &Options{}
	}

	return r.opts.clone()
}

func (r *ChainResolver) options(opts []ResolveOption) (o *resolveOptions, anchors []TrustAnchor, err error) {
	if r == nil || r.fetcher == nil {
		return nil, nil, ErrServerError.WithCause(errors.New("federation: the chain resolver was not made by NewChainResolver"))
	}

	o = &resolveOptions{}

	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	if o.opts = r.opts; o.clock != nil {
		o.opts = &Options{}

		if r.opts != nil {
			*o.opts = *r.opts
		}

		o.opts.Clock = o.clock
	}

	anchors = r.anchors

	if o.restricted {
		// ASVS v5.0.0-9.1.3: Trust comes from preconfigured sources. A call can only narrow the configured Trust
		// Anchors, and never add one.
		anchors = slices.DeleteFunc(slices.Clone(anchors), func(anchor TrustAnchor) bool {
			return !slices.Contains(o.anchors, anchor.EntityID)
		})

		if len(anchors) == 0 {
			return nil, nil, ErrInvalidTrustAnchor.WithDescription("None of the Trust Anchors which were requested is trusted.")
		}
	}

	return o, anchors, nil
}

func (r *ChainResolver) resolve(ctx context.Context, subject string, all bool, opts []ResolveOption) (chains []*TrustChain, err error) {
	var (
		o       *resolveOptions
		anchors []TrustAnchor
	)

	if r == nil || r.fetcher == nil {
		return nil, ErrServerError.WithCause(errors.New("federation: the chain resolver was not made by NewChainResolver"))
	}

	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs. No request is made for
	// a subject which is not an Entity Identifier.
	if err = ValidateEntityIdentifier(subject); err != nil {
		return nil, err
	}

	if o, anchors, err = r.options(opts); err != nil {
		return nil, err
	}

	if len(o.chain) != 0 {
		var chain *TrustChain

		if chain, err = r.static(subject, anchors, o); err == nil {
			return []*TrustChain{chain}, nil
		}

		if errors.Is(err, ErrServerError) {
			return nil, err
		}
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when external resources are slow or fail. The
	// whole discovery ends after its maximum duration.
	within, cancel := context.WithTimeout(ctx, r.maxTime)
	defer cancel()

	d := &discovery{r: r, ctx: ctx, within: within, subject: subject, anchors: anchors, all: all, fresh: o.fresh}

	if o.supplied {
		d.supplied, d.kind = &o.configuration, o.kind
	}

	d.opts = o.opts

	return d.run()
}

func (r *ChainResolver) static(subject string, anchors []TrustAnchor, o *resolveOptions) (chain *TrustChain, err error) {
	if err = validateChainLength(o.chain, r.maxPath); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. A chain which was handed over begins with the
	// configuration that was handed over with it.
	if o.supplied && o.chain[0] != o.configuration {
		return nil, ErrInvalidTrustChain.WithDescription("The Trust Chain does not begin with the Entity Configuration which was supplied.")
	}

	if chain, err = validateTrustChain(o.chain, anchors, o.opts, o.kind); err != nil {
		return nil, err
	}

	if err = r.accepts(chain, cmp.Or(subject, chain.Subject)); err != nil {
		return nil, err
	}

	return chain, nil
}

func (r *ChainResolver) accepts(chain *TrustChain, subject string) (err error) {
	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. The Trust Chain of another Entity is
	// refused.
	if chain.Subject != subject {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain is not the Trust Chain of the subject.")
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The configured path length
	// also applies to a chain which was handed over.
	if chain.intermediates() > r.maxPath {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain has more Intermediate Entities than are permitted.")
	}

	return nil
}

func (c *TrustChain) intermediates() (intermediates int) {
	last := len(c.Statements) - 1

	if last >= 2 && c.Statements[last].IsEntityConfiguration() {
		last--
	}

	return max(last-1, 0)
}
