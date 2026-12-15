// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

// EntityConfiguration returns the Entity Configuration of the Entity in the JWS Compact Serialization, signed with
// federation.SignEntityStatement: the 'iss' and 'sub' Claims are the EntityID, 'iat' is the current time, 'exp' is
// the Lifespan after it, and 'jwks' is the public keys of the Signer.
//
// The 'metadata' Claim has a JSON object for every Entity Type which Config.Metadata returns, and the Entity Type
// 'federation_entity' has the Endpoints and the informational metadata parameters which Config.Metadata returns for
// it. The 'authority_hints' Claim is absent, and is never the empty array, when Config.AuthorityHints returns no
// value. The 'trust_anchor_hints' Claim is the TrustAnchorHints, the 'trust_marks' Claim is the Trust Marks of
// Config.TrustMarks which are not left out, and the 'trust_mark_issuers' and 'trust_mark_owners' Claims are those of
// a Trust Anchor.
//
// Every rule of the Config is checked at every build. A build fails when the Signer, Config.AuthorityHints,
// Config.Metadata or Config.TrustMarks returns an error, the Signer has no public key, a Federation Entity Key is a key
// of the 'jwks' of an Entity Type or such a 'jwks' is refused, the 'issuer' of the Entity Type 'openid_provider' or
// 'oauth_authorization_server' is absent or is not the EntityID, the Entity has no Entity Type or one which is empty,
// the metadata of 'federation_entity' has a metadata parameter which Config.Metadata is not permitted, an Entity which
// is not a Trust Anchor has no 'authority_hints', an 'authority_hints' value is the Entity or is repeated, a Trust
// Anchor has 'trust_anchor_hints' and no 'authority_hints', or federation.SignEntityStatement refuses the statement.
// Nothing of a build which fails is served. The current time is taken once for a build, from the clock of the Entity,
// and the statement is signed at that time.
//
// An Entity Configuration is served to every call until a tenth of the Lifespan has passed since it was built or a
// Trust Mark in it expires, by the clock of the Entity, and never before its 'iat' Claim. The next call then starts a
// build, and that call and every call during the build wait for it, each until its own context ends: the Entity
// Configuration which was served is not served during that build. One build runs at a time. It does not use the context
// of a call and is not ended when a call ends, it ends after 10 seconds, and a panic in it is recovered and fails it. A
// build is started as well by Refresh, and by a signature of the Entity with a key which the Entity Configuration that
// is served does not have, as Config.Signer describes.
//
// After a build fails, no build is started for 5 seconds. During that time, during the builds which follow and until a
// build succeeds, a call does not wait: it is answered with the Entity Configuration which was served last, for at most
// another tenth of the Lifespan after it would have been built again and never after its 'exp' Claim or the expiry of a
// Trust Mark in it, and otherwise with the error of the build which failed last. That Entity Configuration is not
// served when the Signer returned its public keys to that build, however the build then failed, and a key of its 'jwks'
// Claim, one of which signed it, is not one of them by its 'kid' and its JWK Thumbprint: it is then served no longer,
// also when a tenth of the Lifespan has not passed since it was built, and the error of the build is the answer until a
// build succeeds.
//
// A function of the Config which does not return when its context ends cannot be stopped: its build fails after the
// 10 seconds, its result is not used, and its goroutine remains until the function returns. No build is started,
// and every build fails at once, while such a build has not returned. The 10 seconds and the 5 seconds are of the
// system clock, and every other time is of the clock of the Entity.
//
// Every error is a federation.ErrServerError. The cause of a build which failed is given to Config.OnError once, and
// not for each call which is answered with it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func (e *Entity) EntityConfiguration(ctx context.Context) (compact string, err error) {
	var c *configuration

	if c, _, err = e.configuration(ctx); err != nil {
		return "", err
	}

	return c.compact, nil
}

// Refresh builds the Entity Configuration now, as EntityConfiguration builds it, and returns once the build has ended:
// the Entity Configuration which is served from then on has what the Signer and the AuthorityHints, Metadata and
// TrustMarks of the Config returned to it. It is called after any of them changed, so that the change is published at
// once and not a tenth of the Lifespan later.
//
// A build which runs when Refresh is called may have asked the Config before the change: Refresh waits for it and
// builds once more, and the calls of Refresh at one time share that build. Refresh builds also within the 5 seconds
// after a build failed, in which no other call starts one, and fails at once while a build which did not return after
// 10 seconds has not returned. A function of the Config does not call Refresh, which would wait for the build that
// called the function: with the context which the function was given Refresh returns an error at once and builds
// nothing, and with another context it waits until that context ends.
//
// The error of a build which fails is returned, a federation.ErrServerError with its cause, and is given to
// Config.OnError as that of every build: what is served afterwards is what EntityConfiguration serves after a build
// which failed, which is the Entity Configuration that was served before only when the Signer did not return its public
// keys to the build or every key of that Entity Configuration is one of them, and is the error otherwise. A context
// which ends ends the call and not the build.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func (e *Entity) Refresh(ctx context.Context) (err error) {
	return e.refresh(ctx)
}

// ServeEntityConfiguration answers a request to the configuration endpoint of the Entity. An HTTP GET request is
// answered with the status code 200, the content type 'application/entity-statement+jwt' and the Entity Configuration
// which EntityConfiguration returns, and an HTTP HEAD request with the same without the body. The parameters of the
// request are ignored.
//
// The 'Cache-Control' header of the response is 'max-age' with the seconds for which the Entity serves the same
// Entity Configuration, so that an HTTP cache does not serve it for longer than the Entity does, and 'max-age=0' for
// the Entity Configuration which is served after a build failed. Every other response has 'no-store'.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. An Entity Configuration which could not be built is answered with the status code 500 and the
// error 'server_error', without its cause, which Config.OnError received when the build failed.
//
// The request is never authenticated: ClientAuthenticationConfig has no method for it, and the parameters of a client
// authentication are ignored as every other parameter.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeEntityConfiguration(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameConfigurationEndpoint, "", http.MethodGet)
	if x == nil {
		return
	}

	c, age, err := e.configuration(r.Context())
	if err != nil {
		rw.Header().Set(headerCacheControl, cacheControlNoStore)

		federation.WriteError(rw, federation.ErrServerError)

		return
	}

	x.answer(federation.MediaTypeEntityStatement, cacheControlMaxAge+strconv.FormatInt(int64(age/time.Second), 10), c.compact)
}

const (
	parameterJWKS       = "jwks"
	parameterJWKSURI    = "jwks_uri"
	parameterSignedJWKS = "signed_jwks_uri"
	parameterIssuer     = "issuer"
)

var issuerTypes = []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeOAuthAuthorizationServer}

func (e *Entity) build(ctx context.Context, f *flight, now time.Time) (c *configuration, err error) {
	var (
		keys        *jose.JSONWebKeySet
		thumbprints []string
		identities  []string
	)

	signer := sourced{e.config.Signer}

	if keys, err = signer.PublicKeys(ctx); err != nil {
		return nil, federation.ErrServerError.WithCause(fmt.Errorf("entity: the public Federation Entity Keys could not be obtained: %w", err))
	}

	if keys == nil || len(keys.Keys) == 0 {
		e.learn(f, []string{})

		return nil, fault("the Signer has no public Federation Entity Keys")
	}

	thumbprints, identities, err = identify(keys)

	if e.learn(f, identities); err != nil {
		return nil, err
	}

	issued := time.Unix(now.Unix(), 0)
	expires := issued.Add(e.config.Lifespan)

	statement := &federation.EntityStatement{
		Issuer:    e.config.EntityID,
		Subject:   e.config.EntityID,
		IssuedAt:  issued.Unix(),
		ExpiresAt: expires.Unix(),
		JWKS:      keys,
	}

	if statement.Metadata, err = e.metadata(ctx, thumbprints); err != nil {
		return nil, err
	}

	if statement.AuthorityHints, statement.TrustAnchorHints, err = e.hints(ctx); err != nil {
		return nil, err
	}

	c = &configuration{issued: issued, fresh: earliest(now.Add(e.config.Lifespan/10), expires), stale: earliest(now.Add(e.config.Lifespan/5), expires), keys: identities}

	if statement.TrustMarks, err = e.marks(ctx, now, c); err != nil {
		return nil, err
	}

	if len(e.config.TrustMarkIssuers) != 0 {
		statement.TrustMarkIssuers = e.config.TrustMarkIssuers
	}

	if len(e.config.TrustMarkOwners) != 0 {
		statement.TrustMarkOwners = e.config.TrustMarkOwners
	}

	if c.compact, err = federation.SignEntityStatement(ctx, signer, statement, federation.KindEntityStatement, nil, e.at(now)); err != nil {
		return nil, err
	}

	return c, nil
}

type sourced struct {
	signer federation.Signer
}

func (s sourced) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	if key, err = s.signer.SigningKey(ctx); err != nil {
		return nil, &sourceError{err}
	}

	return key, nil
}

func (s sourced) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	if keys, err = s.signer.PublicKeys(ctx); err != nil {
		return nil, &sourceError{err}
	}

	return keys, nil
}

func identify(keys *jose.JSONWebKeySet) (thumbprints, identities []string, err error) {
	thumbprints, identities = make([]string, len(keys.Keys)), make([]string, len(keys.Keys))

	for i := range keys.Keys {
		var thumbprint []byte

		if thumbprint, err = keys.Keys[i].Thumbprint(crypto.SHA256); err != nil {
			return nil, []string{}, fault("the thumbprint of the Federation Entity Key at index %d could not be computed: %w", i, err)
		}

		thumbprints[i], identities[i] = string(thumbprint), keys.Keys[i].KeyID+"\x00"+string(thumbprint)
	}

	return thumbprints, identities, nil
}

func (e *Entity) issuers(metadata federation.Metadata) (err error) {
	for _, entityType := range issuerTypes {
		parameters, ok := metadata[entityType]
		if !ok {
			continue
		}

		if issuer, ok := parameters[parameterIssuer]; !ok {
			return fault("the Entity Type '%s' has no metadata parameter '%s', which is the Entity Identifier of the Entity", entityType, parameterIssuer)
		} else if issuer != any(e.config.EntityID) {
			return fault("the metadata parameter '%s' of the Entity Type '%s' is not the Entity Identifier of the Entity", parameterIssuer, entityType)
		}
	}

	return nil
}

func (e *Entity) metadata(ctx context.Context, thumbprints []string) (metadata federation.Metadata, err error) {
	var supplied federation.Metadata

	if e.config.Metadata != nil {
		if supplied, err = e.config.Metadata(ctx); err != nil {
			return nil, unavailable("the metadata could not be obtained: %w", err)
		}
	}

	metadata = make(federation.Metadata, len(supplied)+1)

	for entityType, parameters := range supplied {
		if entityType == "" {
			return nil, fault("the metadata has an empty Entity Type Identifier")
		}

		if metadata[entityType] = maps.Clone(parameters); parameters == nil {
			metadata[entityType] = map[string]any{}
		}
	}

	if err = e.issuers(metadata); err != nil {
		return nil, err
	}

	for _, name := range slices.Sorted(maps.Keys(metadata[federation.EntityTypeFederationEntity])) {
		if slices.Contains(configuredParameters, name) {
			return nil, fault("the metadata of the Entity Type '%s' has the metadata parameter '%s', which the Metadata of the Config is not permitted", federation.EntityTypeFederationEntity, name)
		}
	}

	for _, endpoint := range e.config.Endpoints.all() {
		if endpoint.location == "" {
			continue
		}

		if metadata[federation.EntityTypeFederationEntity] == nil {
			metadata[federation.EntityTypeFederationEntity] = map[string]any{}
		}

		metadata[federation.EntityTypeFederationEntity][endpoint.parameter] = endpoint.location
	}

	if parameters := metadata[federation.EntityTypeFederationEntity]; parameters != nil {
		e.publish(parameters)
	}

	if len(metadata) == 0 {
		return nil, fault("the Entity has no Entity Type: the Metadata of the Config returns none and no value of the Endpoints is configured")
	}

	if err = separate(thumbprints, metadata); err != nil {
		return nil, err
	}

	return metadata, nil
}

func separate(thumbprints []string, metadata federation.Metadata) (err error) {
	for _, entityType := range slices.Sorted(maps.Keys(metadata)) {
		value, ok := metadata[entityType][parameterJWKS]
		if !ok {
			continue
		}

		var protocol []map[string]json.RawMessage

		if protocol, err = decodeKeys(value); err != nil {
			return fault("the metadata parameter '%s' of the Entity Type '%s' is not a JWK Set: %w", parameterJWKS, entityType, err)
		}

		for i, members := range protocol {
			for _, member := range privateMembers {
				if _, ok = members[member]; ok {
					return fault("the metadata parameter '%s' of the Entity Type '%s' has a key at index %d with the member '%s', which is private or symmetric", parameterJWKS, entityType, i, member)
				}
			}

			var (
				key  jose.JSONWebKey
				data []byte
			)

			if data, err = json.Marshal(members); err != nil {
				return fault("the key at index %d of the metadata parameter '%s' of the Entity Type '%s' could not be marshaled: %w", i, parameterJWKS, entityType, err)
			}

			if slices.Contains(thumbprints, rawThumbprint(members)) || (key.UnmarshalJSON(data) == nil && federationKey(thumbprints, &key)) {
				return fault("the metadata parameter '%s' of the Entity Type '%s' has a Federation Entity Key at index %d", parameterJWKS, entityType, i)
			}
		}
	}

	return nil
}

func federationKey(thumbprints []string, key *jose.JSONWebKey) (is bool) {
	thumbprint, err := key.Thumbprint(crypto.SHA256)

	return err == nil && slices.Contains(thumbprints, string(thumbprint))
}

// decodeKeys matches the member names exactly, as RFC 7517 Section 5 names the 'keys' member.
func decodeKeys(value any) (keys []map[string]json.RawMessage, err error) {
	var (
		data    []byte
		members map[string]json.RawMessage
	)

	if data, err = json.Marshal(value); err != nil {
		return nil, err
	}

	if err = json.Unmarshal(data, &members); err != nil {
		return nil, err
	}

	raw, ok := members[memberKeys]
	if !ok {
		return nil, errors.New("it has no 'keys' member")
	}

	if err = json.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}

	if keys == nil {
		return nil, errors.New("it has no 'keys' member")
	}

	if slices.ContainsFunc(keys, func(key map[string]json.RawMessage) bool { return key == nil }) {
		return nil, errors.New("it has a key which is not a JSON object")
	}

	return keys, nil
}

func rawThumbprint(members map[string]json.RawMessage) (thumbprint string) {
	var kty string

	if json.Unmarshal(members[memberKeyType], &kty) != nil {
		return ""
	}

	names, ok := thumbprintMembers[kty]
	if !ok {
		return ""
	}

	required := make(map[string]string, len(names))

	for _, name := range names {
		var value string

		if json.Unmarshal(members[name], &value) != nil {
			return ""
		}

		required[name] = value
	}

	data, err := json.Marshal(required)
	if err != nil {
		return ""
	}

	sum := sha256.Sum256(data)

	return string(sum[:])
}

const (
	memberKeys    = "keys"
	memberKeyType = "kty"
	memberCurve   = "crv"
)

var thumbprintMembers = map[string][]string{
	"RSA": {"e", memberKeyType, "n"},
	"EC":  {memberCurve, memberKeyType, "x", "y"},
	"OKP": {memberCurve, memberKeyType, "x"},
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

func (e *Entity) hints(ctx context.Context) (authorities, anchors []string, err error) {
	if e.config.AuthorityHints != nil {
		if authorities, err = e.config.AuthorityHints(ctx); err != nil {
			return nil, nil, unavailable("the 'authority_hints' could not be obtained: %w", err)
		}
	}

	if len(e.config.TrustAnchorHints) != 0 {
		anchors = e.config.TrustAnchorHints
	}

	switch {
	case len(authorities) == 0 && !e.config.TrustAnchor:
		return nil, nil, fault("the Entity is not a Trust Anchor and has no 'authority_hints'")
	case len(authorities) == 0 && anchors != nil:
		return nil, nil, fault("the Entity is a Trust Anchor with no Immediate Superior and has 'trust_anchor_hints'")
	case len(authorities) == 0:
		return nil, anchors, nil
	case slices.Contains(authorities, e.config.EntityID):
		return nil, nil, fault("the 'authority_hints' have the Entity Identifier of the Entity")
	}

	for i, authority := range authorities {
		if slices.Contains(authorities[:i], authority) {
			return nil, nil, fault("the 'authority_hints' have the Entity Identifier '%s' more than once", authority)
		}
	}

	return authorities, anchors, nil
}

func (e *Entity) marks(ctx context.Context, now time.Time, c *configuration) (marks []federation.TrustMarkEntry, err error) {
	var held []federation.TrustMarkEntry

	if e.config.TrustMarks != nil {
		if held, err = e.config.TrustMarks(ctx); err != nil {
			return nil, unavailable("the Trust Marks could not be obtained: %w", err)
		}
	}

	for i, entry := range held {
		var mark *federation.TrustMark

		opts := e.config.Options

		if issuer, _ := federation.UnverifiedTrustMarkIssuer(entry.TrustMark); issuer == e.config.EntityID {
			opts = e.own(now)

			opts.TrustMarkTypes = e.markTypes
		}

		if mark, err = federation.ParseTrustMark(entry.TrustMark, opts); err != nil {
			c.dropped = append(c.dropped, &markError{index: i, cause: err})

			continue
		}

		switch expires := time.Unix(mark.ExpiresAt, 0); {
		case mark.Type != entry.Type:
			c.dropped = append(c.dropped, &markError{index: i, rule: true, cause: errors.New("its 'trust_mark_type' Claim is not the 'trust_mark_type' of its element")})
		case mark.Subject != e.config.EntityID:
			c.dropped = append(c.dropped, &markError{index: i, rule: true, cause: errors.New("it is about another Entity")})
		case mark.ExpiresAt == 0:
			marks = append(marks, entry)
		case expires.After(now):
			marks, c.fresh, c.stale = append(marks, entry), earliest(c.fresh, expires), earliest(c.stale, expires)
		}
	}

	return marks, nil
}

func earliest(a, b time.Time) (t time.Time) {
	if b.Before(a) {
		return b
	}

	return a
}

var configuredParameters = func() (names []string) {
	endpoints := (Endpoints{}).all()

	names = make([]string, 0, 2*len(endpoints)+4)

	for _, endpoint := range endpoints {
		names = append(names, endpoint.parameter, endpoint.parameter+federation.MetadataAuthMethodsSuffix)
	}

	return append(names, parameterJWKS, parameterJWKSURI, parameterSignedJWKS, federation.MetadataEndpointAuthSigningAlgValuesSupported)
}()
