// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// DefaultLifespan is the time between the 'iat' Claim and the 'exp' Claim of an Entity Configuration and of a
// Subordinate Statement when Config.Lifespan is zero.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
const DefaultLifespan = 24 * time.Hour

// Config is the configuration of one hosted Federation Entity. New refuses a Config which breaks a rule of the
// publication of an Entity Configuration.
//
// AuthorityHints, Metadata, TrustMarks and the Signer are called by every build of the Entity Configuration, with a
// context which is not that of a request and which ends after 10 seconds. Each is safe for concurrent use, returns
// when its context ends, and returns a value which is not changed afterwards. A build is not ended by a function which
// does not return: see EntityConfiguration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
type Config struct {
	// EntityID is the Entity Identifier of the Entity, the 'iss' and 'sub' Claims of its Entity Configuration: a URL
	// which federation.ValidateEntityIdentifier accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
	EntityID string

	// Signer has the Federation Entity Keys of the Entity: the key which signs the Entity Configuration and everything
	// else which the Entity signs, and the public keys of the 'jwks' Claim of the Entity Configuration, of which the
	// key which signs is one. A Federation Entity Key is not a key of the 'jwks' metadata parameter of an Entity Type,
	// which is compared by the JWK Thumbprint using the SHA-256 hash function.
	//
	// The key which signs is replaced in this order, and each step is complete before the next:
	//
	//  1. The Signer returns the new key among its public keys and signs with the old key. Refresh publishes the new
	//     key in the Entity Configuration at once, and it is published a tenth of the Lifespan later without it.
	//  2. Every Immediate Superior has the new key, with the old key, in the JWKS of its Subordinate Statement about
	//     the Entity. A Trust Chain is validated with the keys of that statement and not with those of the Entity
	//     Configuration: what the new key signs before then is refused. A Trust Anchor has no Immediate Superior, and
	//     its new key is given to those which trust it.
	//  3. The Lifespan of the Entity and that of each Immediate Superior has passed, so that no Entity Configuration
	//     and no Subordinate Statement without the new key is one which a consumer still has.
	//  4. The Signer signs with the new key, and returns the old key among its public keys.
	//  5. Everything which the old key signed has expired, and a Trust Mark without an 'exp' Claim is issued again.
	//     The Signer then returns the old key no longer, Refresh is called, and the key is added to
	//     Config.HistoricalKeys. No Entity Configuration with the old key is served once a build which had the public
	//     keys of the Signer without it has ended, also when that build failed: after a Refresh which fails so, the
	//     error of the build is served until a build succeeds. Without Refresh the old key is served for up to a
	//     tenth of the Lifespan longer.
	//
	// The key which the Signer returns for a signature is compared, by its 'kid' and its JWK Thumbprint, with the keys
	// of the Entity Configuration which is served, for which the Signer is not asked again. For a key which is not one
	// of them the Entity Configuration is built before the signature, so that what the Entity signs is validated with
	// the Entity Configuration which it serves, and the request waits for that build until its own context ends. No
	// such build is started in the 5 seconds after a build failed, and the signature is then made without it, as it is
	// when that build fails. A key which that build does not publish, which is one that is not among the public keys of
	// the Signer, fails the signature with a server error, is given to Config.OnError, and starts no other build for 5
	// seconds. A Signer which returns an error fails the signature and starts no build.
	//
	// The keys which the Signer returns are published no later than a tenth of the Lifespan after it first returns
	// them. An Entity Configuration which has a key that the Signer no longer returns, or is signed with one, is served
	// for no longer than that, and for no longer than a fifth of the Lifespan while the Signer returns an error in the
	// place of its public keys. The specification gives no time for which a key that is replaced remains published.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-11.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-11.2
	Signer federation.Signer

	// Lifespan is the time between the 'iat' Claim and the 'exp' Claim of the Entity Configuration and of every
	// Subordinate Statement, a whole number of seconds. Zero is DefaultLifespan. The Entity Configuration is built
	// again a tenth of the Lifespan after it is built. A Subordinate Statement is valid for the Lifespan after it is
	// issued.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Lifespan time.Duration

	// TrustAnchor is whether the Entity is a Trust Anchor. Only a Trust Anchor is permitted no Immediate Superior: the
	// AuthorityHints of every other Entity are not nil and return a value at every build. A Trust Anchor has
	// Subordinates, and is permitted Superiors.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustAnchor bool

	// AuthorityHints returns the value of the 'authority_hints' Claim, the Entity Identifiers of the Immediate
	// Superiors of the Entity, none of which is the Entity and none of which is returned more than once. The Claim is
	// absent, and is never the empty array, when it is nil or returns no value without an error, which only a Trust
	// Anchor is permitted. An error fails the build as an error of Metadata does, whatever is returned with it: an
	// Entity Configuration is never published without the 'authority_hints' which could not be obtained.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	AuthorityHints func(ctx context.Context) (hints []string, err error)

	// TrustAnchorHints is the value of the 'trust_anchor_hints' Claim, the Entity Identifiers of the Trust Anchors
	// which the Entity trusts, none of which is the Entity. The Claim is absent when it is empty. A Trust Anchor with
	// no Immediate Superior is not permitted the Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustAnchorHints []string

	// Metadata returns the metadata of the Entity Types of the Entity other than the endpoints of the Entity Type
	// 'federation_entity': the metadata of each protocol Entity Type, and the informational metadata parameters of
	// 'federation_entity'. The 'metadata' Claim has a JSON object for every Entity Type which is returned, the empty
	// object for one with no metadata parameter. A nil Metadata returns none. An Entity Configuration without an
	// Entity Type, which is one without a protocol Entity Type and without a value of Endpoints, is refused, as is an
	// Entity Type Identifier which is empty.
	//
	// The metadata of 'federation_entity' which is returned is refused when it has a metadata parameter which is
	// published from this configuration alone: the URL of a federation endpoint, the client authentication methods
	// of one, 'endpoint_auth_signing_alg_values_supported', and 'jwks', 'jwks_uri' and 'signed_jwks_uri', which MUST
	// NOT be used in it.
	//
	// A 'jwks' of another Entity Type is refused when it is not a JSON object with a 'keys' array of JSON objects, when
	// a key of it has a member of a private or symmetric key, which are 'd', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'
	// and 'priv', and when a key of it is a Federation Entity Key. A key which could not be read is published as it is,
	// and is compared by the JWK Thumbprint of its members when its 'kty' is 'RSA', 'EC' or 'OKP'.
	//
	// The 'issuer' metadata parameter of the Entity Types 'openid_provider' and 'oauth_authorization_server' is
	// required, as OpenID Connect Discovery 1.0 and RFC 8414 require it, and MUST match the Entity Identifier: the
	// metadata of one of them is refused when the parameter is absent and when it is not the EntityID as an exact
	// string.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.4
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	Metadata func(ctx context.Context) (metadata federation.Metadata, err error)

	// TrustMarks returns the Trust Marks which the Entity holds, the value of the 'trust_marks' Claim. A nil TrustMarks
	// returns none, and the Claim is absent when it has no element. A Trust Mark which has expired is left out, so that
	// the Entity Configuration is published without it, and an Entity Configuration is not served after a Trust Mark in
	// it expires. No signature of a Trust Mark is verified. A Trust Mark which the Entity issues about itself is one
	// which IssueTrustMark returns for the EntityID with the context which TrustMarks is given: TrustMarks returns it
	// once New has returned the Entity, and Refresh then publishes it. With another context the signature waits for the
	// build which called TrustMarks when the key which signs is not in the Entity Configuration which is served, and
	// that build fails after its 10 seconds.
	//
	// An element whose Trust Mark federation.ParseTrustMark refuses with the Options, one whose Type is not the
	// 'trust_mark_type' Claim of its Trust Mark and one whose Trust Mark is about another Entity are left out and
	// given to OnError at every build, so that one Trust Mark does not end the publication of the Entity
	// Configuration. New refuses the last two.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	TrustMarks func(ctx context.Context) (marks []federation.TrustMarkEntry, err error)

	// Endpoints are the URLs of the federation endpoints of the Entity, which are the only source of the metadata
	// parameters of the Entity Type 'federation_entity' with their names.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	Endpoints Endpoints

	// Subordinates has the Immediate Subordinates of a Trust Anchor or an Intermediate Entity, which MUST publish
	// Endpoints.Fetch and Endpoints.List. It is nil for every other Entity, which MUST NOT publish them, and of which
	// ServeFetch and ServeList answer the error 'not_found'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	Subordinates SubordinateStorage

	// TrustMarkIssuers is the value of the 'trust_mark_issuers' Claim of a Trust Anchor: the Entity Identifiers of the
	// issuers which are trusted for each Trust Mark type identifier, where an empty array trusts every issuer. The
	// Claim is absent when it is empty. It is refused for an Entity which is not a Trust Anchor, of which the Claim is
	// ignored.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMarkIssuers map[string][]string

	// TrustMarkOwners is the value of the 'trust_mark_owners' Claim of a Trust Anchor: the owner of each Trust Mark
	// type identifier. The Claim is absent when it is empty. It is refused for an Entity which is not a Trust Anchor,
	// of which the Claim is ignored.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMarkOwners map[string]federation.TrustMarkOwner

	// TrustMarkIssuer is the configuration of a Trust Mark Issuer, which issues Trust Marks with IssueTrustMark and
	// ServeTrustMark and answers ServeTrustMarkStatus and ServeTrustMarkList. It is configured with
	// Endpoints.TrustMarkStatus, which a Trust Mark Issuer SHOULD publish, and optionally with Endpoints.TrustMark and
	// Endpoints.TrustMarkList, which it MAY publish. It is nil for every other Entity, which has none of the three
	// endpoints, and of which each of the three methods answers the error 'not_found'. Every Trust Mark is signed
	// with the Signer, a Federation Entity Key.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
	TrustMarkIssuer *TrustMarkIssuerConfig

	// Resolver is the configuration of the resolve endpoint, which ServeResolve answers at Endpoints.Resolve. It is
	// configured with Endpoints.Resolve and is nil without it: ServeResolve of an Entity without it answers the error
	// 'not_found'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	Resolver *ResolverConfig

	// HistoricalKeys has the Federation Entity Keys which the Entity used in the past, which ServeHistoricalKeys
	// publishes at Endpoints.HistoricalKeys. It is configured with Endpoints.HistoricalKeys and is nil without it: an
	// Entity MAY publish its historical keys, and ServeHistoricalKeys of an Entity which does not answers the error
	// 'not_found'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7
	HistoricalKeys HistoricalKeyStorage

	// SignedJWKS returns the JWK Set of the keys of a protocol Entity Type of the Entity, by its Entity Type
	// Identifier, which ServeSignedJWKS signs and publishes at the URL of the 'signed_jwks_uri' metadata parameter of
	// that Entity Type. No function is nil, no Entity Type Identifier is empty, and none is 'federation_entity', in
	// whose metadata the parameters for JWK Sets MUST NOT be used.
	//
	// Every key is a valid public key, none is a Federation Entity Key which the Signer returns, compared by the JWK
	// Thumbprint using the SHA-256 hash function, and every key has a 'use' when the set has a signing key and an
	// encryption key. A jose.JSONWebKey has no 'exp', 'nbf' or 'iat' member: a key is published without a time of its
	// own, and the 'exp' Claim of the signed JWK Set is the only time which bounds its use.
	//
	// The 'signed_jwks_uri' metadata parameter is not published from this configuration, which does not have the URL
	// at which the integrator mounts ServeSignedJWKS: Config.Metadata returns it, and a signed JWK Set is served for
	// an Entity Type whether or not its metadata has the parameter. Each function is safe for concurrent use and is
	// called with the context of the request at every request.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	SignedJWKS map[string]func(ctx context.Context) (jwks *jose.JSONWebKeySet, err error)

	// ClientAuthentication is the configuration of the client authentication at the federation endpoints of the
	// Entity. With a nil ClientAuthentication no endpoint has a client authentication method: every endpoint accepts
	// only requests which are not authenticated, and no client authentication metadata parameter is published.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
	ClientAuthentication *ClientAuthenticationConfig

	// OnError receives the cause of every error of the Entity which is not the fault of a client, once: a build of
	// the Entity Configuration which failed, a Trust Mark which a build left out, a discovery of the Resolver or of
	// the ClientAuthentication which failed with a server error, and the server error which a method that serves an
	// endpoint answers without its cause. It is not called for a request which a client is answered an error of its
	// own for, which includes every client authentication which failed, for a discovery which failed for a temporary
	// reason, or for the error which New returns. A nil OnError drops the cause.
	//
	// It is safe for concurrent use and returns promptly. It is called by the goroutine of a build after the callers
	// which waited for the build are answered, and by a request: one which does not return delays no build and no
	// other request, and keeps its goroutine, one for each build which failed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	OnError func(ctx context.Context, err error)

	// Options are the choices of the deployment. The clock of the Entity is the clock of the 'iat' and 'exp' Claims,
	// of the expiry of a Trust Mark and of the time for which an Entity Configuration is served, and the Entity
	// Configuration is one which federation.ParseEntityStatement accepts with the Options at that time, apart from
	// Algorithms: the Signer may sign with any digital signature algorithm, and the Trust Marks which the Entity
	// issued are verified with every such algorithm, while those of other issuers are verified with the Options.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Options *federation.Options

	// Clock provides the Clock of every time decision, through clock.GetClock; for an OpenID Provider, the
	// configuration of the provider. When nil, the Clock of Options is used, and clock.Real when that is nil. When
	// set, its Clock is also the current time of every call of the Chains of the Resolver and of the
	// ClientAuthentication, with federation.WithClock, and of the TrustMarks of the Resolver, with
	// federation.WithTrustMarkClock: the Clock of their Options is not used. A Clock which it returns as nil is
	// clock.Real, and not the Clock of Options.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Clock clock.Provider
}

// Endpoints are the URLs of the federation endpoints of an Entity. An endpoint with an empty URL is not published.
// Every URL is one which federation.ValidateEndpoint accepts for its metadata parameter: it uses the https scheme and
// has no fragment component, and is permitted a port, a path and a query component. A query component is one which
// [url.ParseQuery] parses, as that of every request to the endpoint is.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
type Endpoints struct {
	// Fetch is the value of 'federation_fetch_endpoint', which a Trust Anchor and an Intermediate Entity MUST publish
	// and a Leaf Entity MUST NOT.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
	Fetch string

	// List is the value of 'federation_list_endpoint', which a Trust Anchor and an Intermediate Entity MUST publish
	// and a Leaf Entity MUST NOT.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2
	List string

	// Resolve is the value of 'federation_resolve_endpoint', which is configured with Config.Resolver.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3
	Resolve string

	// TrustMark is the value of 'federation_trust_mark_endpoint', which a Trust Mark Issuer MAY publish and which is
	// configured only with Config.TrustMarkIssuer.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6
	TrustMark string

	// TrustMarkStatus is the value of 'federation_trust_mark_status_endpoint', which a Trust Mark Issuer SHOULD
	// publish: it is configured with Config.TrustMarkIssuer and is empty without it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
	TrustMarkStatus string

	// TrustMarkList is the value of 'federation_trust_mark_list_endpoint', which a Trust Mark Issuer MAY publish and
	// which is configured only with Config.TrustMarkIssuer.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5
	TrustMarkList string

	// HistoricalKeys is the value of 'federation_historical_keys_endpoint', which an Entity MAY publish and which is
	// configured with Config.HistoricalKeys.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7
	HistoricalKeys string
}

type endpoint struct {
	field     string
	parameter string
	location  string
}

func (e Endpoints) all() (endpoints []endpoint) {
	return []endpoint{
		{"Fetch", federation.MetadataFetchEndpoint, e.Fetch},
		{"List", federation.MetadataListEndpoint, e.List},
		{"Resolve", federation.MetadataResolveEndpoint, e.Resolve},
		{"TrustMark", federation.MetadataTrustMarkEndpoint, e.TrustMark},
		{"TrustMarkStatus", federation.MetadataTrustMarkStatusEndpoint, e.TrustMarkStatus},
		{"TrustMarkList", federation.MetadataTrustMarkListEndpoint, e.TrustMarkList},
		{"HistoricalKeys", federation.MetadataHistoricalKeysEndpoint, e.HistoricalKeys},
	}
}

func (c *Config) check() (err error) {
	if err = federation.ValidateEntityIdentifier(c.EntityID); err != nil {
		return fmt.Errorf("entity: the EntityID is not an Entity Identifier: %w", err)
	}

	switch {
	case c.Signer == nil:
		return errors.New("entity: the Signer is nil")
	case c.Lifespan < 0 || c.Lifespan%time.Second != 0:
		return errors.New("entity: the Lifespan is negative or is not a whole number of seconds")
	}

	for _, e := range c.Endpoints.all() {
		if e.location == "" {
			continue
		}

		if err = federation.ValidateEndpoint(e.parameter, e.location); err != nil {
			return fmt.Errorf("entity: Endpoints.%s is not the URL of a federation endpoint: %w", e.field, err)
		}

		if location, invalid := url.Parse(e.location); invalid == nil {
			if _, err = url.ParseQuery(location.RawQuery); err != nil {
				return fmt.Errorf("entity: Endpoints.%s has a query component which the endpoint does not parse: %w", e.field, err)
			}
		}
	}

	if err = c.superior(); err != nil {
		return err
	}

	if err = c.keys(); err != nil {
		return err
	}

	if err = c.issuer(); err != nil {
		return err
	}

	if err = c.resolver(); err != nil {
		return err
	}

	if err = c.authentication(); err != nil {
		return err
	}

	return c.anchor()
}

func (c *Config) superior() (err error) {
	superior := c.Subordinates != nil

	switch {
	case !superior && c.TrustAnchor:
		return errors.New("entity: the Entity is a Trust Anchor without Subordinates")
	case superior && c.Endpoints.Fetch == "":
		return errors.New("entity: Subordinates are configured without Endpoints.Fetch, which a Trust Anchor and an Intermediate Entity publish")
	case superior && c.Endpoints.List == "":
		return errors.New("entity: Subordinates are configured without Endpoints.List, which a Trust Anchor and an Intermediate Entity publish")
	case !superior && c.Endpoints.Fetch != "":
		return errors.New("entity: Endpoints.Fetch is configured without Subordinates, and a Leaf Entity does not publish it")
	case !superior && c.Endpoints.List != "":
		return errors.New("entity: Endpoints.List is configured without Subordinates, and a Leaf Entity does not publish it")
	}

	return nil
}

func (c *Config) keys() (err error) {
	switch {
	case c.HistoricalKeys == nil && c.Endpoints.HistoricalKeys != "":
		return errors.New("entity: Endpoints.HistoricalKeys is configured without HistoricalKeys")
	case c.HistoricalKeys != nil && c.Endpoints.HistoricalKeys == "":
		return errors.New("entity: HistoricalKeys are configured without Endpoints.HistoricalKeys")
	}

	for _, entityType := range slices.Sorted(maps.Keys(c.SignedJWKS)) {
		switch {
		case entityType == "":
			return errors.New("entity: the SignedJWKS have an empty Entity Type Identifier")
		case entityType == federation.EntityTypeFederationEntity:
			return fmt.Errorf("entity: the SignedJWKS have the Entity Type '%s', in which the parameters for JWK Sets are not used", entityType)
		case c.SignedJWKS[entityType] == nil:
			return fmt.Errorf("entity: the SignedJWKS of the Entity Type '%s' is nil", entityType)
		}
	}

	return nil
}

func (c *Config) anchor() (err error) {
	if slices.Contains(c.TrustAnchorHints, c.EntityID) {
		return errors.New("entity: TrustAnchorHints have the Entity Identifier of the Entity")
	}

	if c.TrustAnchor {
		if c.AuthorityHints == nil && len(c.TrustAnchorHints) != 0 {
			return errors.New("entity: TrustAnchorHints are configured for a Trust Anchor with no Immediate Superior")
		}

		return nil
	}

	switch {
	case c.AuthorityHints == nil:
		return errors.New("entity: AuthorityHints is nil and the Entity is not a Trust Anchor")
	case len(c.TrustMarkIssuers) != 0:
		return errors.New("entity: TrustMarkIssuers are configured and the Entity is not a Trust Anchor")
	case len(c.TrustMarkOwners) != 0:
		return errors.New("entity: TrustMarkOwners are configured and the Entity is not a Trust Anchor")
	}

	return nil
}

func (c *Config) clone() (cloned Config) {
	cloned = *c

	if cloned.Lifespan == 0 {
		cloned.Lifespan = DefaultLifespan
	}

	cloned.TrustAnchorHints = slices.Clone(c.TrustAnchorHints)

	if c.TrustMarkIssuers != nil {
		cloned.TrustMarkIssuers = make(map[string][]string, len(c.TrustMarkIssuers))

		for markType, issuers := range c.TrustMarkIssuers {
			cloned.TrustMarkIssuers[markType] = slices.Clone(issuers)
		}
	}

	if c.TrustMarkIssuer != nil {
		cloned.TrustMarkIssuer = &TrustMarkIssuerConfig{Storage: c.TrustMarkIssuer.Storage, Types: maps.Clone(c.TrustMarkIssuer.Types)}
	}

	cloned.Resolver = c.Resolver.clone()
	cloned.ClientAuthentication = c.ClientAuthentication.clone()

	cloned.TrustMarkOwners = maps.Clone(c.TrustMarkOwners)
	cloned.SignedJWKS = maps.Clone(c.SignedJWKS)

	for markType, owner := range cloned.TrustMarkOwners {
		if owner.JWKS != nil {
			owner.JWKS = &jose.JSONWebKeySet{Keys: slices.Clone(owner.JWKS.Keys)}
		}

		cloned.TrustMarkOwners[markType] = owner
	}

	if c.Options != nil {
		opts := *c.Options

		opts.Algorithms = slices.Clone(opts.Algorithms)
		opts.CriticalClaims = slices.Clone(opts.CriticalClaims)
		opts.PolicyOperators = slices.Clone(opts.PolicyOperators)

		if opts.TrustMarkTypes != nil {
			opts.TrustMarkTypes = make(map[string][]string, len(c.Options.TrustMarkTypes))

			for markType, types := range c.Options.TrustMarkTypes {
				opts.TrustMarkTypes[markType] = slices.Clone(types)
			}
		}

		cloned.Options = &opts
	}

	return cloned
}
