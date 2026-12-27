// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// ResolverConfig is the configuration of the resolve endpoint of an Entity, which is configured with
// Endpoints.Resolve.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
type ResolverConfig struct {
	// Chains discovers the Trust Chain of a subject, and is required. Its Trust Anchors are the only values of the
	// 'trust_anchor' parameter which are resolved, its Options validate every Trust Chain, and its limits are those
	// of one resolution of a Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10
	Chains *federation.ChainResolver

	// TrustMarks validates the Trust Marks of a subject. A resolve response has only the Trust Marks which it
	// accepted: with a nil TrustMarks no Trust Mark is verified, and no resolve response has a Trust Mark. Its Chains
	// have every Trust Anchor of Chains, and it has a Status, which is asked for every Trust Mark, also for one which
	// expires, as the resolver MUST verify that a Trust Mark is active. It is copied, and the copy has
	// AlwaysCheckStatus and does not have AcceptUnlistedTypes: a resolve response has only a Trust Mark of a type
	// which the Trust Anchor lists in 'trust_mark_issuers' or 'trust_mark_owners'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	TrustMarks *federation.TrustMarkValidator

	// Cache keeps the resolve responses, and is required.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Cache ResolveCache

	// AllowDiscovery starts a discovery for a request which is not authenticated. Without it such a request is answered
	// only from the Cache, and makes no request to another Entity, and only a request which is authenticated as
	// ClientAuthenticationConfig describes starts a discovery. With it every client makes the Entity send requests to
	// the hosts which the subject of its choice names, within the limits of Chains, of MaxDiscoveries and of
	// MaxDuration: the Fetcher of Chains and the client of the Status of TrustMarks MUST refuse a loopback address, a
	// private address and every other address which a client is not to reach through the Entity. One client is able to
	// hold every discovery of MaxDiscoveries, for the MaxDuration each, with subjects which do not answer, and every
	// other request which needs a discovery is refused meanwhile: a limit of the rate of the requests of one client
	// belongs in front of the endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	AllowDiscovery bool

	// MaxAge is the time after its 'iat' Claim for which a resolve response is answered from the Cache, a whole
	// number of seconds. Zero is DefaultResolveMaxAge. A Trust Mark which is revoked and a statement which is
	// replaced are in the answers for no longer.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	MaxAge time.Duration

	// MaxDiscoveries is the number of discoveries which run at one time, each for one subject and one Trust Anchor or
	// for the Trust Chain of one client which authenticates. Zero is DefaultMaxDiscoveries. A request which needs
	// another is answered at once with the status code 503 and the error 'temporarily_unavailable'. When an endpoint
	// of the Entity accepts the client authentication method 'private_key_jwt', half of them, rounded down, are
	// kept for the requests which ClientAuthenticationConfig names, and a request which is not authenticated starts
	// a discovery only while fewer than the others run. Of those which are kept, one is left for the clients which
	// are known, and a client which authenticates holds at most one other at a time.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxDiscoveries int

	// MaxDuration is the time which one discovery takes at most, over the resolution of the Trust Chain and the
	// validation of every Trust Mark, and the time which the resolution of the Trust Chain of a client which
	// authenticates takes at most. Zero is DefaultResolveMaxDuration. A discovery whose Trust Chain is not resolved
	// by then fails. The Trust Marks are validated until a fifth of it remains, and each of them for an equal part of
	// the time which is left when its validation starts: a Trust Mark whose validation does not end in its time is
	// left out.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxDuration time.Duration
}

// Resolution is a resolve response of an Entity and the time until which the Entity answers it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
type Resolution struct {
	// Response is the resolve response, whole: with the metadata of every Entity Type and without an Audience, which
	// the Entity sets for the client of each request which is authenticated. Its IssuedAt is the time at which the
	// Entity resolved it, and its ExpiresAt is the minimum of the ExpiresAt of its Trust Chain and of the 'exp' of each
	// of its Trust Marks and of their delegations.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	Response *federation.ResolveResponse

	// UsableUntil is the time from which the Entity does not answer the Response and resolves the subject again. It
	// is the earliest of the ResolverConfig.MaxAge after the IssuedAt, the ExpiresAt, the ValidUntil of each Trust
	// Mark of the Response, which counts the Trust Chain of its issuer, and the ResolveRetryAge after the IssuedAt
	// when a Trust Mark was left out for a temporary reason.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	UsableUntil time.Time
}

// ResolveCache keeps the resolutions of an Entity by the Entity Identifiers of the subject and of the Trust Anchor,
// which are compared as exact strings. It is safe for concurrent use.
//
// The Entity answers a resolution which Get returns only before its UsableUntil, from the IssuedAt of its Response, for
// the ResolverConfig.MaxAge after it and before its ExpiresAt, by the clock of the Entity: a cache is permitted to
// return a resolution which it has kept for longer. The Entity answers only a Response whose Issuer is the Entity,
// whose Subject is the subject, which has Metadata, which expires no later than every statement of its TrustChain, and
// whose TrustChain starts with the Entity Configuration of the subject and ends with a statement of the Trust Anchor of
// the request. Every other resolution is not found, as is one which federation.SignResolveResponse refuses before it
// asks the Signer, such as one with a Trust Mark about another subject, one which expires after a Trust Mark of it and
// one whose TrustChain is not linked: the subject is resolved again, and Config.OnError does not receive it.
//
// The contents of a ResolveCache are trusted for everything else: the signatures of the TrustChain, the Metadata and
// the TrustMarks of a Response are not validated again, and are signed as they are returned. Only the Entity writes
// to a ResolveCache, and what is able to write to its storage is able to have the Entity sign any metadata and any
// Trust Mark for a subject.
//
// The Entity does not change a resolution which it has given to Set or which Get returned, and uses the resolution
// which it has given to Set afterwards: a cache does not change it either.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
type ResolveCache interface {
	// Get returns the resolution of the subject for the Trust Anchor which is kept.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Get(ctx context.Context, subject, anchor string) (resolution *Resolution, ok bool)

	// Set keeps the resolution of the subject for the Trust Anchor, in place of the one which is kept. A nil
	// resolution removes it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Set(ctx context.Context, subject, anchor string, resolution *Resolution)
}

// MemoryResolveCache is a ResolveCache which keeps at most MemoryResolveCacheLimit resolutions and at most
// MemoryResolveCacheBytes in memory, and is safe for concurrent use. A resolution is copied when it is set and when it
// is returned, and no memory is shared with a caller. The bytes are those of the JSON of the resolutions and not of
// the memory which they take, which is more. It has the resolutions of one process.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
type MemoryResolveCache struct {
	mu      sync.Mutex
	clock   clock.Provider
	limit   int
	maximum int
	bytes   int
	entries map[resolveKey]*list.Element
	recent  *list.List
}

// NewMemoryResolveCache returns a MemoryResolveCache without a resolution. The provider is the Clock of the Config of
// the Entity, whose Clock for the context of a call is the current time through clock.GetClock, and a nil provider is
// clock.Real, the system time.
// An Entity whose clock is the Clock of Config.Options alone gives a provider of that Clock, as a nil provider
// keeps the resolutions by the system time.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func NewMemoryResolveCache(provider clock.Provider) (cache *MemoryResolveCache) {
	return newMemoryResolveCache(provider, MemoryResolveCacheLimit, MemoryResolveCacheBytes)
}

// ServeResolve answers a request to the resolve endpoint of the Entity. An HTTP GET request with one 'sub'
// parameter, which is an Entity Identifier, and one or more 'trust_anchor' parameters is answered with the status
// code 200, the content type 'application/resolve-response+jwt' and a resolve response which
// federation.SignResolveResponse signs with the Signer, and an HTTP HEAD request with the same without the body. A
// parameter which is not defined is ignored.
//
// The Claim 'iss' is the Entity and 'sub' is the subject. The Claim 'trust_chain' is the Trust Chain which
// ResolverConfig.Chains resolved from the subject to the Trust Anchor, and 'metadata' is its Resolved Metadata. The
// Claim 'trust_marks' has the Trust Marks of the Entity Configuration of the subject which
// ResolverConfig.TrustMarks accepted with the Entity Configuration of the Trust Anchor and whose status at their
// issuer is 'active', each with the type of the Trust Mark which was validated, and is absent when there is none. Of
// the Trust Marks of the subject those of a type which the Trust Anchor recognizes are all validated, as
// MaxResolveTrustMarks defines it, and no other, where one which is repeated is validated and included once. A
// Trust Mark of a recognized type which is refused, one whose issuer or status could not be obtained, one
// which is not valid yet and one whose validation does not end in its part of ResolverConfig.MaxDuration is left
// out: it does not fail the response, and is not given to Config.OnError. The Claim 'iat' is the time of the
// resolution. The Claim 'exp' is the minimum of the ExpiresAt of the Trust Chain and of the 'exp' of every Trust Mark
// which is included and of its delegation, and a response which that time has reached is not signed. The Claim 'aud'
// is the Entity Identifier of the client of a request which is authenticated, and that alone, and is absent from
// every other response. The response has no 'trust_chain' header parameter.
//
// The 'entity_type' parameters restrict the 'metadata' Claim to the Entity Types which they name, and nothing else.
// When the subject has none of them the response is answered with the status code 200 and a 'metadata' Claim which
// is the empty JSON object.
//
// Of the 'trust_anchor' values those which are a Trust Anchor of ResolverConfig.Chains are used, each once, in the
// order of the request, and the others are skipped. The response is that of the first of them which the
// ResolveCache has a current resolution for, and otherwise of the first of them which resolves. A request has at most
// MaxResolveTrustAnchors values, and its 'sub' value and each of its 'trust_anchor' values has at most
// MaxResolveIdentifierLength bytes.
//
// A response is resolved once, kept in the ResolveCache as a Resolution with the metadata of every Entity Type, and
// answered from there until its UsableUntil: every answer from there has the 'iat' and 'exp' Claims of the
// resolution, and is signed for its request. A response is kept only when the Signer signs it whole. The
// 'Cache-Control' header of a response is 'max-age' with the least of 60 seconds, a tenth of the Lifespan and the
// time until the earliest of its UsableUntil, the ResolverConfig.MaxAge after its 'iat' Claim and its 'exp' Claim.
// Every other response has 'no-store', as has the response to a request which is authenticated.
//
// A request which is not answered from the ResolveCache starts a discovery only when it is authenticated or with
// ResolverConfig.AllowDiscovery, and is otherwise answered the error 'not_found' without a request to another Entity. A
// discovery is for one subject and one Trust Anchor: the requests for the same two which arrive while it runs wait for
// it and share its result. It does not use the context of a request and is not ended when a request ends, it ends after
// ResolverConfig.MaxDuration, and a panic in it is recovered and fails it. No more than ResolverConfig.MaxDiscoveries
// run at one time, of which a request that is not authenticated starts one only outside the share which
// ResolverConfig.MaxDiscoveries keeps: a request which needs another is answered at once with the status code 503 and
// the error 'temporarily_unavailable', as is a request whose own context ends, by its deadline or as the client went
// away, while it waits for a discovery. A discovery which failed is not kept in the ResolveCache. It is remembered by
// the Entity for the ResolveFailureAge, by the clock of the Entity, unless it failed with a server error: a request
// for its subject and its Trust Anchor is answered its error meanwhile, without another discovery. No more than
// ResolveFailureLimit of them are remembered. A subject which is the Entity is resolved with the Entity Configuration
// of EntityConfiguration, without a request to the Entity, and a subject which is a Trust Anchor has a Trust Chain of
// its Entity Configuration alone. A panic of the ResolveCache in Get is not recovered.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request of an Entity without a Resolver is answered with the status code 404 and the error
// 'not_found'. A request without a 'sub' parameter, with one which is empty, with more than one, with one which is
// not an Entity Identifier or is longer than MaxResolveIdentifierLength, without a 'trust_anchor' parameter with a
// value, with more of them than MaxResolveTrustAnchors, with one which is longer than MaxResolveIdentifierLength,
// and one whose parameters are not encoded in the application/x-www-form-urlencoded format, is answered with the
// status code 400 and the error 'invalid_request'. A request of which no 'trust_anchor' value is a Trust Anchor of
// ResolverConfig.Chains is answered with the status code 404 and the error 'invalid_trust_anchor'.
//
// A subject which publishes no Entity Configuration is answered with the status code 404 and the error 'not_found'.
// A subject without a valid Trust Chain to the Trust Anchor is answered with the status code 400 and the error
// 'invalid_trust_chain', and one with a Trust Chain which its metadata policies refused and without one which is
// valid with the status code 400 and the error 'invalid_metadata'. A subject whose resolve response is larger than
// MaxResolveResponseBytes, and a subject with more Trust Marks of a type which the Trust Anchor recognizes than
// MaxResolveTrustMarks, is answered with the status code 404 and the error 'invalid_subject'. A Trust Chain which
// was not resolved for a temporary reason, as federation.ChainResolver.ResolveAll defines it, a Trust Chain with a
// statement whose 'iat' Claim is after the time of the resolution, and a discovery whose Trust Chain was not
// resolved within ResolverConfig.MaxDuration, is answered with the status code 503 and the error
// 'temporarily_unavailable'. Every other error is answered with the status code 500 and the error 'server_error'.
// Every Trust Anchor of the request is tried: a request of which none resolves is answered a server error if one of
// them failed with it, otherwise a temporary failure if one of them failed with it, and otherwise the error of the
// first of them. The description of every error is a fixed text: what a discovery failed for, which names the
// Entities and the endpoints which it asked, is not answered.
//
// Config.OnError receives the server error of a discovery, once for the discovery and not for each request which
// waited for it, and the server error of a request, which it does not receive when the request was cancelled. It
// receives no other error of a discovery: a temporary failure, as every other error of a subject, is one which the
// client chooses with the subject.
//
// The client authentication of the request is that of ClientAuthenticationConfig for 'federation_resolve_endpoint'.
// Where the endpoint accepts 'private_key_jwt', an HTTP POST request with the parameters of the endpoint and of the
// client authentication in its body is answered as well, and the response to a request which is authenticated has the
// 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (e *Entity) ServeResolve(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameResolveEndpoint, federation.MetadataResolveEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.Resolver == nil {
		x.refuse(federation.ErrNotFound.WithDescription("The Entity has no resolve endpoint."))

		return
	}

	subject, anchors, types, err := x.resolution()
	if err != nil {
		x.refuse(err)

		return
	}

	now := e.now(r.Context())

	for _, anchor := range anchors {
		if resolution := e.cached(r.Context(), subject, anchor, now); resolution != nil && x.resolved(resolution, types, now, true) {
			return
		}
	}

	// ASVS v5.0.0-1.3.6, v5.0.0-2.4.1: Server-side request forgery and excessive use of costly resources are prevented.
	// An anonymous request causes no outbound request unless AllowDiscovery is set, which is not the default.
	if !e.discovers(x) {
		x.refuse(federation.ErrNotFound.WithDescription("The resolver has not resolved the subject, and does not resolve it for this request."))

		return
	}

	x.discovered(subject, anchors, types)
}

func (x *exchange) discovered(subject string, anchors, types []string) {
	var server, temporary, first *federation.Error

	e, r := x.entity, x.r

	for _, anchor := range anchors {
		found, refused := e.discover(r.Context(), resolveKey{subject, anchor}, false, x.caller)

		resolution := found.resolution

		if r.Context().Err() != nil {
			x.reject(federation.ErrTemporarilyUnavailable.WithDescription("The Trust Chain of the subject could not be resolved at this time."))

			return
		}

		if refused == nil {
			if now := e.now(r.Context()); e.usable(resolution, subject, anchor, now) {
				x.resolved(resolution, types, now, false)

				return
			}

			refused = federation.ErrTemporarilyUnavailable.WithDescription("The Trust Chain of the subject could not be resolved at this time.")
		}

		switch {
		case refused.Code == federation.ErrServerError.Code:
			server = refused
		case refused.Code == federation.ErrTemporarilyUnavailable.Code:
			temporary = refused
		case first == nil:
			first = refused
		}
	}

	switch {
	case server != nil:
		x.reject(server)
	case temporary != nil:
		x.reject(temporary)
	default:
		x.reject(first)
	}
}

func (e *Entity) discovers(x *exchange) (discovers bool) {
	return x.caller != "" || e.config.Resolver.AllowDiscovery
}

func (x *exchange) resolution() (subject string, anchors, types []string, err error) {
	var (
		present bool
		values  []string
	)

	if subject, present, err = x.parameter(parameterSubject); err != nil {
		return "", nil, nil, err
	}

	switch {
	case !present || subject == "":
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is required.", parameterSubject)
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A subject which is too long
	// is refused.
	case len(subject) > MaxResolveIdentifierLength:
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is longer than %d bytes.", parameterSubject, MaxResolveIdentifierLength)
	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs. A subject which is not
	// a canonical https Entity Identifier is refused before anything is requested.
	case !federation.IsEntityIdentifier(subject):
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is not an Entity Identifier.", parameterSubject)
	}

	if values, err = x.parameters(parameterTrustAnchor); err != nil {
		return "", nil, nil, err
	}

	switch {
	case !slices.ContainsFunc(values, func(value string) bool { return value != "" }):
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is required.", parameterTrustAnchor)
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The Trust Anchors of a
	// request are bounded in number, and in length below.
	case len(values) > MaxResolveTrustAnchors:
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is in the request more than %d times.", parameterTrustAnchor, MaxResolveTrustAnchors)
	case slices.ContainsFunc(values, func(value string) bool { return len(value) > MaxResolveIdentifierLength }):
		return "", nil, nil, federation.ErrInvalidRequest.WithDescription("A value of the parameter '%s' is longer than %d bytes.", parameterTrustAnchor, MaxResolveIdentifierLength)
	}

	configured := x.entity.config.Resolver.Chains.TrustAnchors()

	for _, value := range values {
		// ASVS v5.0.0-9.1.3: Trust comes from preconfigured sources. Only the Trust Anchors of the configuration are
		// resolved, whatever the request names.
		if slices.Contains(configured, value) && !slices.Contains(anchors, value) {
			anchors = append(anchors, value)
		}
	}

	if len(anchors) == 0 {
		return "", nil, nil, federation.ErrInvalidTrustAnchor.WithDescription("No value of the parameter '%s' is a Trust Anchor of the resolver.", parameterTrustAnchor)
	}

	if types, err = x.parameters(parameterEntityType); err != nil {
		return "", nil, nil, err
	}

	return subject, anchors, types, nil
}

func (x *exchange) resolved(resolution *Resolution, types []string, now time.Time, kept bool) (answered bool) {
	e, response := x.entity, resolution.Response

	signed := *response

	signed.Audience = nil

	// ASVS v5.0.0-9.2.4: Tokens which one key issues for several audiences name the audience. A response to an
	// authenticated client is for that client, whose identifier was verified.
	if x.caller != "" {
		signed.Audience = []string{x.caller}
	}

	if len(types) != 0 {
		signed.Metadata = federation.Metadata{}

		for entityType, parameters := range response.Metadata {
			if slices.Contains(types, entityType) {
				signed.Metadata[entityType] = parameters
			}
		}
	}

	signer := &witness{signer: e.signer()}

	compact, err := federation.SignResolveResponse(x.r.Context(), signer, &signed, e.at(now))

	switch {
	case x.r.Context().Err() != nil:
		x.refuse(ended(x.r.Context()))

		return true
	case err != nil && kept && !signer.asked:
		return false
	case err != nil:
		x.refuse(fault("the resolve response about %q could not be signed: %w", response.Subject, err))

		return true
	}

	valid := min(
		answerMaxAge, e.config.Lifespan/10, resolution.UsableUntil.Sub(now),
		time.Unix(response.IssuedAt, 0).Add(e.config.Resolver.MaxAge).Sub(now), time.Unix(response.ExpiresAt, 0).Sub(now),
	)

	x.answer(federation.MediaTypeResolveResponse, cacheControlMaxAge+strconv.FormatInt(int64(max(valid, 0)/time.Second), 10), compact)

	return true
}

func (x *exchange) reject(refused *federation.Error) {
	// ASVS v5.0.0-14.3.2: Sensitive data is not cached. The refusal has 'no-store'.
	x.rw.Header().Set(headerCacheControl, cacheControlNoStore)

	federation.WriteError(x.rw, refused)
}

func (e *Entity) cached(ctx context.Context, subject, anchor string, now time.Time) (resolution *Resolution) {
	resolution, ok := e.config.Resolver.Cache.Get(ctx, subject, anchor)

	if !ok || !e.usable(resolution, subject, anchor, now) {
		return nil
	}

	return resolution
}

func (e *Entity) usable(resolution *Resolution, subject, anchor string, now time.Time) (usable bool) {
	if resolution == nil || resolution.Response == nil {
		return false
	}

	response := resolution.Response

	issued := time.Unix(response.IssuedAt, 0)

	switch {
	case response.Issuer != e.config.EntityID, response.Subject != subject, response.Metadata == nil, len(response.TrustChain) == 0:
		return false
	// ASVS v5.0.0-9.2.1: A token is used only within its validity time span. A resolution of the cache is not answered
	// before its 'iat' or after its 'exp', whatever the cache returns.
	case issued.After(now), !now.Before(issued.Add(e.config.Resolver.MaxAge)), !now.Before(time.Unix(response.ExpiresAt, 0)), !now.Before(resolution.UsableUntil):
		return false
	}

	opts := e.at(now)

	for i, compact := range response.TrustChain {
		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, opts)

		switch {
		// ASVS v5.0.0-9.2.1: A token is used only within its validity time span. A resolution which outlives a
		// statement of its chain, or has one which is no longer valid, is not answered.
		case err != nil, response.ExpiresAt > statement.ExpiresAt:
			return false
		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. The chain begins with the subject and ends
		// with the Trust Anchor of the request.
		case i == 0 && (statement.Issuer != subject || statement.Subject != subject):
			return false
		case i == len(response.TrustChain)-1 && statement.Issuer != anchor:
			return false
		}
	}

	return true
}

type resolving struct {
	mu       sync.Mutex
	flights  map[resolveKey]*resolveFlight
	running  int
	open     int
	members  int
	holders  map[string]struct{}
	limit    int
	reserve  int
	duration time.Duration
	failures map[resolveKey]*list.Element
	failed   *list.List
}

type resolveKey struct {
	subject string
	anchor  string
}

type resolveFlight struct {
	done    chan struct{}
	landed  bool
	open    bool
	member  string
	found   discovery
	refused *federation.Error
}

type discovery struct {
	resolution *Resolution
	caller     *caller
}

type resolveFailure struct {
	key     resolveKey
	refused *federation.Error
	at      time.Time
}

type resolveError struct {
	refused *federation.Error
}

func (e *resolveError) Error() (message string) {
	return e.refused.Error()
}

func (k resolveKey) authenticates() (authenticates bool) {
	return k.anchor == ""
}

func (e *Entity) discover(ctx context.Context, key resolveKey, known bool, member string) (found discovery, refused *federation.Error) {
	r, now := &e.resolving, e.now(ctx)

	// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: Shared objects are accessed safely, and a check and its action are one atomic
	// operation. Whether a discovery runs is checked and one is started while this lock is held.
	r.mu.Lock()

	f := r.flights[key]

	if f == nil {
		// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when an external resource fails. A subject
		// which failed a moment ago is answered without another discovery.
		if refused = r.remembered(key, now); refused != nil {
			r.mu.Unlock()

			return discovery{}, refused
		}

		if f = r.start(key, known, member); f == nil {
			r.mu.Unlock()

			if key.authenticates() {
				return discovery{}, unidentified()
			}

			return discovery{}, federation.ErrTemporarilyUnavailable.WithDescription("The resolver resolves as many subjects as it is permitted at this time.")
		}

		go e.fly(context.WithoutCancel(ctx), key, f)
	}

	r.mu.Unlock()

	select {
	case <-f.done:
		return f.found, f.refused
	case <-ctx.Done():
		return discovery{}, nil
	}
}

func (r *resolving) start(key resolveKey, known bool, member string) (f *resolveFlight) {
	open := !known && member == ""

	if member != "" {
		_, held := r.holders[member]
		open = held || r.members >= r.reserve-1
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-15.4.4: Demanding functionality is limited and resources are shared fairly. No more
	// than the maximum of discoveries run, and unknown clients only use the part which is not reserved.
	if r.running >= r.limit || (open && r.open >= r.limit-r.reserve) {
		return nil
	}

	if r.flights == nil {
		r.flights = map[resolveKey]*resolveFlight{}
	}

	f = &resolveFlight{done: make(chan struct{}), open: open}

	r.flights[key] = f
	r.running++

	switch {
	case open:
		r.open++
	case member != "":
		if r.holders == nil {
			r.holders = map[string]struct{}{}
		}

		f.member, r.holders[member] = member, struct{}{}
		r.members++
	}

	return f
}

func (e *Entity) fly(shared context.Context, key resolveKey, f *resolveFlight) {
	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when external resources are slow or fail. A
	// discovery ends after its maximum duration.
	ctx, cancel := context.WithTimeout(shared, e.resolving.duration)
	defer cancel()

	stop := context.AfterFunc(ctx, func() {
		e.land(shared, key, f, discovery{}, fmt.Errorf("entity: the discovery did not end within %s: %w", e.resolving.duration, context.Cause(ctx)), false)
	})

	var (
		found discovery
		err   error
	)

	if key.authenticates() {
		found.caller, err = e.identify(ctx, key.subject)
	} else {
		found.resolution, err = e.attemptResolution(ctx, key)
	}

	stop()

	e.land(shared, key, f, found, err, true)
}

func (e *Entity) land(ctx context.Context, key resolveKey, f *resolveFlight, found discovery, err error, returned bool) {
	r := &e.resolving

	now, failed := e.landed(ctx)
	if failed != nil {
		err = failed
	}

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The running discoveries are only
	// touched while this lock is held.
	r.mu.Lock()

	if returned {
		r.running--

		switch {
		case f.open:
			r.open--
		case f.member != "":
			delete(r.holders, f.member)
			r.members--
		}
	}

	if f.landed {
		r.mu.Unlock()

		return
	}

	var reported error

	f.landed, f.found = true, found

	if err != nil {
		f.found = discovery{}

		if key.authenticates() {
			if f.refused, reported = callerRefusal(key.subject, err); f.refused.Code == federation.ErrInvalidClient.Code {
				e.callers.forget(key.subject)
			}
		} else {
			f.refused, reported = resolveRefusal(key, err)
		}

		if reported == nil {
			r.remember(key, f.refused, now)
		}
	}

	if r.flights[key] == f {
		delete(r.flights, key)
	}

	close(f.done)

	r.mu.Unlock()

	e.report(ctx, reported)
}

func (e *Entity) landed(ctx context.Context) (now time.Time, err error) {
	defer func() {
		// ASVS v5.0.0-16.5.4: A last resort handler catches an unhandled exception. A panic of the clock fails the
		// discovery and does not end the process.
		if cause := recover(); cause != nil {
			now, err = time.Time{}, fault("the Clock panicked: %v", cause)
		}
	}()

	return e.now(ctx), nil
}

func (r *resolving) remembered(key resolveKey, now time.Time) (refused *federation.Error) {
	element, ok := r.failures[key]
	if !ok {
		return nil
	}

	failure := element.Value.(*resolveFailure)

	if now.Before(failure.at) || !now.Before(failure.at.Add(ResolveFailureAge)) {
		r.forget(element)

		return nil
	}

	return failure.refused
}

func (r *resolving) remember(key resolveKey, refused *federation.Error, now time.Time) {
	if r.failures == nil {
		r.failures, r.failed = map[resolveKey]*list.Element{}, list.New()
	}

	if element, ok := r.failures[key]; ok {
		r.forget(element)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The failure which was
	// remembered first is forgotten at the limit.
	for len(r.failures) >= ResolveFailureLimit {
		r.forget(r.failed.Front())
	}

	r.failures[key] = r.failed.PushBack(&resolveFailure{key: key, refused: refused, at: now})
}

func (r *resolving) forget(element *list.Element) {
	delete(r.failures, r.failed.Remove(element).(*resolveFailure).key)
}

func resolveRefusal(key resolveKey, err error) (refused *federation.Error, reported error) {
	if own, ok := errors.AsType[*resolveError](err); ok {
		return own.refused, nil
	}

	// ASVS v5.0.0-16.5.1: A generic message is returned for an error. The description is a fixed text, which does not
	// name the Entities and endpoints that the discovery asked.
	switch codeOf(err) {
	case federation.ErrNotFound.Code:
		return federation.ErrNotFound.WithDescription("The subject does not publish an Entity Configuration."), nil
	case federation.ErrInvalidTrustChain.Code:
		return federation.ErrInvalidTrustChain.WithDescription("The subject has no valid Trust Chain to the Trust Anchor."), nil
	case federation.ErrInvalidMetadata.Code:
		return federation.ErrInvalidMetadata.WithDescription("A Trust Chain of the subject does not comply with its metadata policies, and the subject has no valid Trust Chain to the Trust Anchor."), nil
	case federation.ErrTemporarilyUnavailable.Code:
		return federation.ErrTemporarilyUnavailable.WithDescription("The Trust Chain of the subject could not be resolved at this time."), nil
	default:
		return federation.ErrServerError, fault("the subject %q was not resolved to the Trust Anchor %q: %w", key.subject, key.anchor, err)
	}
}

func codeOf(err error) (code string) {
	if coded, ok := errors.AsType[*federation.Error](err); ok && coded != nil {
		return coded.Code
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return federation.ErrTemporarilyUnavailable.Code
	}

	return federation.ErrServerError.Code
}

func (e *Entity) attemptResolution(ctx context.Context, key resolveKey) (resolution *Resolution, err error) {
	defer func() {
		// ASVS v5.0.0-16.5.4: A last resort handler catches an unhandled exception. A panic of the resolver or the
		// cache fails the discovery and does not end the process.
		if cause := recover(); cause != nil {
			resolution, err = nil, fault("the Resolver panicked: %v", cause)
		}
	}()

	return e.resolve(ctx, key)
}

func (e *Entity) resolve(ctx context.Context, key resolveKey) (resolution *Resolution, err error) {
	var chain *federation.TrustChain

	if chain, err = e.chain(ctx, key.subject, key.anchor); err != nil {
		return nil, err
	}

	issued := time.Unix(e.now(ctx).Unix(), 0)

	for _, statement := range chain.Statements {
		if statement.IssuedAt > issued.Unix() {
			return nil, &resolveError{federation.ErrTemporarilyUnavailable.WithDescription("The Trust Chain of the subject has a statement which is not valid yet.")}
		}
	}

	response := &federation.ResolveResponse{
		Issuer:     e.config.EntityID,
		Subject:    key.subject,
		IssuedAt:   issued.Unix(),
		ExpiresAt:  chain.ExpiresAt.Unix(),
		Metadata:   chain.Metadata,
		TrustChain: chain.Raw(),
	}

	if response.Metadata == nil {
		response.Metadata = federation.Metadata{}
	}

	resolution = &Resolution{Response: response, UsableUntil: issued.Add(e.config.Resolver.MaxAge)}

	if err = e.verifiedMarks(ctx, chain, issued, resolution); err != nil {
		return nil, err
	}

	if expires := time.Unix(response.ExpiresAt, 0); expires.Before(resolution.UsableUntil) {
		resolution.UsableUntil = expires
	}

	var size int

	switch size, err = resolveSize(response); {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("entity: the discovery ended before the Trust Marks were validated: %w", context.Cause(ctx))
	case response.ExpiresAt <= response.IssuedAt:
		return nil, federation.ErrInvalidTrustChain.WithDescription("The Trust Chain of the subject has expired.")
	case err != nil:
		return nil, fault("the resolve response could not be marshaled: %w", err)
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A resolution which is too
	// large is refused and is not kept.
	case size > MaxResolveResponseBytes:
		return nil, &resolveError{federation.ErrInvalidSubject.WithDescription("The resolve response about the subject is larger than the resolver permits.")}
	}

	if _, err = federation.SignResolveResponse(ctx, e.signer(), response, e.at(issued)); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("entity: the discovery ended before the resolve response was signed: %w", context.Cause(ctx))
		}

		return nil, fault("the resolve response could not be signed: %w", err)
	}

	e.config.Resolver.Cache.Set(ctx, key.subject, key.anchor, resolution)

	return resolution, nil
}

func resolveSize(response *federation.ResolveResponse) (size int, err error) {
	var encoded []byte

	if encoded, err = json.Marshal(response); err != nil {
		return 0, err
	}

	return len(encoded), nil
}

func (e *Entity) chain(ctx context.Context, subject, anchor string) (chain *federation.TrustChain, err error) {
	opts := []federation.ResolveOption{federation.WithTrustAnchors(anchor), federation.WithClock(e.provided(ctx))}

	if subject == e.config.EntityID {
		var own string

		if own, err = e.EntityConfiguration(ctx); err != nil {
			return nil, err
		}

		opts = append(opts, federation.WithEntityConfiguration(own))
	}

	if chain, err = e.config.Resolver.Chains.Resolve(ctx, subject, opts...); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-16.5.3: Validation fails closed. A Trust Chain of another subject or to another Trust Anchor is an
	// error.
	if chain == nil || len(chain.Statements) == 0 || chain.Subject != subject || chain.TrustAnchor != anchor {
		return nil, fault("the Chains returned a Trust Chain which is not that of %q to the Trust Anchor %q", subject, anchor)
	}

	return chain, nil
}

func (e *Entity) anchor(ctx context.Context, chain *federation.TrustChain) (configuration *federation.EntityStatement, err error) {
	if configuration = chain.Statements[len(chain.Statements)-1]; configuration.IsEntityConfiguration() && configuration.Issuer == chain.TrustAnchor {
		return configuration, nil
	}

	var own *federation.TrustChain

	if own, err = e.chain(ctx, chain.TrustAnchor, chain.TrustAnchor); err != nil {
		if coded, ok := errors.AsType[*federation.Error](err); ok && coded != nil && coded.Code != federation.ErrServerError.Code {
			return nil, federation.ErrTemporarilyUnavailable.WithCause(fmt.Errorf("entity: the Entity Configuration of the Trust Anchor %q, which its Trust Marks are validated with, was not obtained: %w", chain.TrustAnchor, err))
		}

		return nil, err
	}

	return own.Statements[0], nil
}

func (e *Entity) verifiedMarks(ctx context.Context, chain *federation.TrustChain, issued time.Time, resolution *Resolution) (err error) {
	validator, entries := e.config.Resolver.TrustMarks, chain.Statements[0].TrustMarks

	if validator == nil || len(entries) == 0 {
		return nil
	}

	var (
		configuration *federation.EntityStatement
		retry         bool
	)

	var (
		marks []string
		ok    bool
	)

	end, _ := ctx.Deadline()

	end = end.Add(-e.config.Resolver.MaxDuration / 5)

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The Trust Anchor and each
	// Trust Mark have a part of the time, so that one which does not answer does not take all of it.
	part, cancel := context.WithTimeout(ctx, time.Until(end)/time.Duration(min(len(entries), MaxResolveTrustMarks)+1))

	configuration, err = e.anchor(part, chain)

	ended := part.Err() != nil

	cancel()

	switch {
	case err == nil:
		marks, ok = resolveMarks(entries, configuration)
	case ended, errors.Is(err, federation.ErrTemporarilyUnavailable):
		ok, retry = true, true
	default:
		return err
	}

	if !ok {
		return &resolveError{federation.ErrInvalidSubject.WithDescription("The subject has more Trust Marks which the Trust Anchor recognizes than the resolver verifies.")}
	}

	response := resolution.Response

	for i, compact := range marks {
		var (
			mark *federation.TrustMark
			left bool
		)

		if mark, left, err = e.verifiedMark(ctx, time.Until(end)/time.Duration(len(marks)-i), compact, chain.Subject, configuration, issued); err != nil {
			return err
		}

		if retry = retry || left; mark == nil {
			continue
		}

		if mark.ExpiresAt != 0 {
			response.ExpiresAt = min(response.ExpiresAt, mark.ExpiresAt)
		}

		if mark.ValidUntil.Before(resolution.UsableUntil) {
			resolution.UsableUntil = mark.ValidUntil
		}

		response.TrustMarks = append(response.TrustMarks, federation.TrustMarkEntry{Type: mark.Type, TrustMark: compact})
	}

	if again := issued.Add(ResolveRetryAge); retry && again.Before(resolution.UsableUntil) {
		resolution.UsableUntil = again
	}

	return nil
}

func resolveMarks(entries []federation.TrustMarkEntry, anchor *federation.EntityStatement) (marks []string, ok bool) {
	for _, entry := range entries {
		if !isRecognizedMark(entry.Type, anchor) || slices.Contains(marks, entry.TrustMark) {
			continue
		}

		// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A subject with more
		// recognized Trust Marks than the maximum is refused.
		if len(marks) == MaxResolveTrustMarks {
			return nil, false
		}

		marks = append(marks, entry.TrustMark)
	}

	return marks, true
}

func isRecognizedMark(markType string, anchor *federation.EntityStatement) (recognized bool) {
	if anchor == nil {
		return false
	}

	if _, recognized = anchor.TrustMarkIssuers[markType]; recognized {
		return true
	}

	_, recognized = anchor.TrustMarkOwners[markType]

	return recognized
}

func (e *Entity) verifiedMark(ctx context.Context, budget time.Duration, compact, subject string, configuration *federation.EntityStatement, issued time.Time) (mark *federation.TrustMark, retry bool, err error) {
	part, cancel := context.WithTimeout(ctx, budget)

	mark, err = e.config.Resolver.TrustMarks.Validate(part, compact, subject, configuration, federation.WithTrustMarkClock(e.provided(ctx)))

	ended := part.Err() != nil

	cancel()

	// ASVS v5.0.0-16.5.3: Validation fails closed. A Trust Mark which was refused, or could not be validated, is left
	// out of the response.
	switch {
	case err == nil:
	case ended, errors.Is(err, federation.ErrTemporarilyUnavailable):
		return nil, true, nil
	case errors.Is(err, federation.ErrServerError), errors.Is(err, federation.ErrInvalidTrustAnchor):
		return nil, false, fault("a Trust Mark of %q could not be validated with the TrustMarks of the Resolver: %w", subject, err)
	default:
		return nil, false, nil
	}

	switch {
	case mark == nil, !mark.ValidUntil.After(issued), !mark.ValidUntil.After(e.now(ctx)):
		return nil, false, nil
	case mark.IssuedAt > issued.Unix():
		return nil, true, nil
	}

	return mark, false, nil
}

func (c *Config) resolver() (err error) {
	resolver := c.Resolver

	switch {
	case resolver == nil && c.Endpoints.Resolve != "":
		return errors.New("entity: Endpoints.Resolve is configured without a Resolver")
	case resolver == nil:
		return nil
	case c.Endpoints.Resolve == "":
		return errors.New("entity: a Resolver is configured without Endpoints.Resolve")
	case len(resolver.Chains.TrustAnchors()) == 0:
		return errors.New("entity: the Chains of the Resolver are nil or were not made by federation.NewChainResolver")
	case resolver.Cache == nil:
		return errors.New("entity: the Cache of the Resolver is nil")
	case resolver.MaxAge < 0 || resolver.MaxAge%time.Second != 0:
		return errors.New("entity: the MaxAge of the Resolver is negative or is not a whole number of seconds")
	case resolver.MaxDiscoveries < 0:
		return errors.New("entity: the MaxDiscoveries of the Resolver are negative")
	case resolver.MaxDuration < 0:
		return errors.New("entity: the MaxDuration of the Resolver is negative")
	case resolver.TrustMarks == nil:
		return nil
	// ASVS v5.0.0-16.5.3: Validation fails closed. A validator which could not learn that a Trust Mark was revoked is
	// refused when the Entity is made.
	case resolver.TrustMarks.Status == nil:
		return errors.New("entity: the TrustMarks of the Resolver have no Status, without which a Trust Mark is not verified to be active")
	}

	trusted := resolver.TrustMarks.Chains.TrustAnchors()

	for _, anchor := range resolver.Chains.TrustAnchors() {
		if !slices.Contains(trusted, anchor) {
			return fmt.Errorf("entity: the Chains of the TrustMarks of the Resolver are nil or do not have the Trust Anchor %q of the Chains of the Resolver", anchor)
		}
	}

	return nil
}

func (r *ResolverConfig) clone() (cloned *ResolverConfig) {
	if r == nil {
		return nil
	}

	cloned = &ResolverConfig{}

	*cloned = *r

	if cloned.MaxAge == 0 {
		cloned.MaxAge = DefaultResolveMaxAge
	}

	if cloned.MaxDiscoveries == 0 {
		cloned.MaxDiscoveries = DefaultMaxDiscoveries
	}

	if cloned.MaxDuration == 0 {
		cloned.MaxDuration = DefaultResolveMaxDuration
	}

	if r.TrustMarks != nil {
		validator := *r.TrustMarks

		// ASVS v5.0.0-9.1.3: Tokens are accepted from trusted sources only. The resolver always asks for the status and
		// never accepts a type which the Trust Anchor does not list, whatever was configured.
		validator.AlwaysCheckStatus, validator.AcceptUnlistedTypes = true, false

		cloned.TrustMarks = &validator
	}

	return cloned
}

type memoryResolution struct {
	key        resolveKey
	resolution *Resolution
	size       int
}

func newMemoryResolveCache(c clock.Provider, limit, maximum int) (cache *MemoryResolveCache) {
	return &MemoryResolveCache{clock: c, limit: limit, maximum: maximum, entries: map[resolveKey]*list.Element{}, recent: list.New()}
}

// Get returns a copy of the resolution of the subject for the Trust Anchor which is kept. A resolution is never
// returned at or after its UsableUntil by the clock of NewMemoryResolveCache for the context, and is then removed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (c *MemoryResolveCache) Get(ctx context.Context, subject, anchor string) (resolution *Resolution, ok bool) {
	now := providedNow(ctx, c.clock)

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The resolutions are only touched while
	// this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[resolveKey{subject, anchor}]
	if !ok {
		return nil, false
	}

	entry := element.Value.(*memoryResolution)

	// ASVS v5.0.0-9.2.1: A token is used only within its validity time span. A resolution whose time has passed is
	// removed and is not returned.
	if !entry.resolution.UsableUntil.After(now) {
		c.remove(element)

		return nil, false
	}

	c.recent.MoveToFront(element)

	return cloneResolution(entry.resolution), true
}

// Set keeps a copy of the resolution of the subject for the Trust Anchor, in place of the one which is kept. A
// resolution is not kept when it is nil, has no Response, is larger than MemoryResolveCacheBytes or is set at or
// after its UsableUntil by the clock of NewMemoryResolveCache for the context, in which case the resolution which was
// kept is removed. When a limit is reached, the resolutions whose UsableUntil has passed are removed, and then those
// which were set or returned least recently.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (c *MemoryResolveCache) Set(ctx context.Context, subject, anchor string, resolution *Resolution) {
	now := providedNow(ctx, c.clock)

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The resolutions are only touched while
	// this lock is held.
	c.mu.Lock()
	defer c.mu.Unlock()

	key := resolveKey{subject, anchor}

	if element, ok := c.entries[key]; ok {
		c.remove(element)
	}

	if resolution == nil || resolution.Response == nil || !resolution.UsableUntil.After(now) {
		return
	}

	size, err := resolveSize(resolution.Response)

	if size += len(subject) + len(anchor); err != nil || size > c.maximum {
		return
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. At a limit of the number or
	// the size the outdated resolutions are evicted, and then those which were used least recently.
	if len(c.entries) >= c.limit || c.bytes+size > c.maximum {
		for element := c.recent.Back(); element != nil; {
			previous := element.Prev()

			if !element.Value.(*memoryResolution).resolution.UsableUntil.After(now) {
				c.remove(element)
			}

			element = previous
		}
	}

	for len(c.entries) >= c.limit || c.bytes+size > c.maximum {
		c.remove(c.recent.Back())
	}

	c.entries[key], c.bytes = c.recent.PushFront(&memoryResolution{key: key, resolution: cloneResolution(resolution), size: size}), c.bytes+size
}

func (c *MemoryResolveCache) remove(element *list.Element) {
	entry := c.recent.Remove(element).(*memoryResolution)

	delete(c.entries, entry.key)

	c.bytes -= entry.size
}

func cloneResolution(resolution *Resolution) (cloned *Resolution) {
	response := resolution.Response

	cloned = &Resolution{Response: &federation.ResolveResponse{}, UsableUntil: resolution.UsableUntil}

	*cloned.Response = *response

	cloned.Response.TrustChain = slices.Clone(response.TrustChain)
	cloned.Response.TrustMarks = slices.Clone(response.TrustMarks)
	cloned.Response.Audience = slices.Clone(response.Audience)

	if response.Metadata != nil {
		cloned.Response.Metadata = make(federation.Metadata, len(response.Metadata))

		for entityType, parameters := range response.Metadata {
			cloned.Response.Metadata[entityType] = cloneObject(parameters)
		}
	}

	return cloned
}
