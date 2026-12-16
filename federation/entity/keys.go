// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"fmt"
	"net/http"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

// ServeHistoricalKeys answers a request to the historical keys endpoint of the Entity. An HTTP GET request is answered
// with the status code 200, the content type 'application/jwk-set+jwt' and the historical keys JWT which
// federation.SignHistoricalKeys signs with the Signer: the 'iss' Claim is the EntityID, 'iat' is the current time by
// the clock of the Entity, and 'keys' has the keys which Config.HistoricalKeys returns, in their order, each with its
// 'kid' and 'exp', its 'iat' and 'nbf' when they are not 0 and its 'revoked' when it is not nil. An HTTP HEAD request
// is answered with the same without the body. The parameters of the request are ignored.
//
// The JWT has no 'exp' Claim. The keys are those which expired and those which were revoked. A key which is still a
// Federation Entity Key of the Entity is published when it is returned, and a list without a key is published as the
// empty array: the specification requires neither a key nor that a key is no longer in use.
//
// The endpoint obtains the keys and signs for every request and keeps no response. The 'Cache-Control' header of the
// response is 'max-age' with 60 seconds, and with a tenth of the Lifespan when that is less. Every other response
// has 'no-store'.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request of an Entity without Config.HistoricalKeys is answered with the status code 404 and the
// error 'not_found'. An error of Config.HistoricalKeys, whichever error it wraps, and a key which
// federation.SignHistoricalKeys refuses, which is a key that is not a valid public key, has private or symmetric key
// material, has no 'kid' or the 'kid' of another key, has no ExpiresAt after the epoch or has a revocation without a
// RevokedAt after the epoch, are answered with the status code 500 and the error 'server_error', without the cause,
// which Config.OnError receives once, and nothing is signed. A request which was cancelled when Config.HistoricalKeys
// returned is not signed, and one which was cancelled when Config.HistoricalKeys or the Signer returned is not given
// to Config.OnError. Nothing which Config.HistoricalKeys returned is changed. A panic of Config.HistoricalKeys is not
// recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for
// 'federation_historical_keys_endpoint'. Where the endpoint accepts 'private_key_jwt', an HTTP POST request with the
// parameters of the endpoint and of the client authentication in its body is answered as well, and the response to a
// request which is authenticated has the 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeHistoricalKeys(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameHistoricalEndpoint, federation.MetadataHistoricalKeysEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.HistoricalKeys == nil {
		x.refuse(federation.ErrNotFound.WithDescription("The Entity does not publish its historical keys."))

		return
	}

	compact, err := e.historicalKeys(r.Context())
	if err != nil {
		x.refuse(err)

		return
	}

	x.answer(federation.MediaTypeJWKSet, e.cacheControl(), compact)
}

// ServeSignedJWKS returns the handler which answers a request to the URL of the 'signed_jwks_uri' metadata parameter
// of the Entity Type of the Entity. It panics for an Entity Type Identifier which is not in Config.SignedJWKS: it is
// called when the integrator mounts its routes, and the handler does not panic for a request.
//
// An HTTP GET request is answered with the status code 200, the content type 'application/jwk-set+jwt' and the signed
// JWK Set which federation.SignJWKS signs with the Signer, a Federation Entity Key: the 'keys' Claim has the keys
// which the function of Config.SignedJWKS returns, in their order, the 'iss' and 'sub' Claims are the EntityID, 'iat'
// is the current time by the clock of the Entity and 'exp' is the Lifespan after it. The JWT has no other Claim. An
// HTTP HEAD request is answered with the same without the body. The parameters of the request are ignored.
//
// The handler obtains the keys and signs for every request and keeps no response. The 'Cache-Control' header of the
// response is 'max-age' with 60 seconds, and with a tenth of the Lifespan when that is less. Every other response
// has 'no-store'. A signed JWK Set which was issued is valid until its 'exp' Claim: a key which is removed from the
// set is used by an Entity which obtained the set for as long as the Lifespan after the last response which had it,
// and a key which is added is not known to that Entity for as long. A protocol key which is rotated is published for
// the Lifespan before it is used, and the key which it replaces is not withdrawn sooner than the Lifespan after it is
// removed. A key has no 'exp', 'nbf' or 'iat' member of its own, which a jose.JSONWebKey does not have.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. Every other error is answered with the status code 500 and the error 'server_error', without
// the cause, which Config.OnError receives once, and nothing is signed: an error of the function, whichever error it
// wraps, no set without an error, a set without a key, a key which is not a valid public key or has private or
// symmetric key material, a key which is a Federation Entity Key that the Signer returns, compared by the JWK
// Thumbprint using the SHA-256 hash function, a set with a signing key and an encryption key in which a key has no
// 'use', and a Signer which returns an error or no public key. The keys of the Signer are compared before the set is
// signed, and the key which signed and the keys which the Signer returned when it signed are compared afterwards: a
// set which a Signer that changed its keys during the request signed with a key of the set, or with a Federation
// Entity Key in it, is not served. A request which was cancelled when the function returned is not signed, and one
// which was cancelled when the function or the Signer returned is not given to Config.OnError. Nothing which the
// function returned is changed. A panic of the function is not recovered.
//
// The request is never authenticated: ClientAuthenticationConfig has no method for it, and the parameters of a client
// authentication are ignored as every other parameter.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeSignedJWKS(entityType string) (handler http.HandlerFunc) {
	source, ok := e.config.SignedJWKS[entityType]
	if !ok {
		panic(fmt.Sprintf("entity: ServeSignedJWKS is called for the Entity Type %q, which is not in the SignedJWKS of the Config", entityType))
	}

	return func(rw http.ResponseWriter, r *http.Request) {
		x := e.receive(rw, r, nameSignedJWKSEndpoint, "", http.MethodGet)
		if x == nil {
			return
		}

		compact, err := e.signedJWKS(r.Context(), entityType, source)
		if err != nil {
			x.refuse(err)

			return
		}

		x.answer(federation.MediaTypeJWKSet, e.cacheControl(), compact)
	}
}

func (e *Entity) historicalKeys(ctx context.Context) (compact string, err error) {
	keys, err := e.config.HistoricalKeys.ListHistoricalKeys(ctx)

	switch {
	case ctx.Err() != nil:
		return "", ended(ctx)
	case err != nil:
		return "", fault("the historical keys could not be obtained: %w", err)
	}

	switch compact, err = federation.SignHistoricalKeys(ctx, e.signer(), e.config.EntityID, keys, e.at(e.now(ctx))); {
	case err == nil:
		return compact, nil
	case ctx.Err() != nil:
		return "", ended(ctx)
	default:
		return "", fault("the historical keys could not be signed: %w", err)
	}
}

func (e *Entity) signedJWKS(ctx context.Context, entityType string, source func(ctx context.Context) (jwks *jose.JSONWebKeySet, err error)) (compact string, err error) {
	now := e.now(ctx)

	jwks, err := source(ctx)

	switch {
	case ctx.Err() != nil:
		return "", ended(ctx)
	case err != nil:
		return "", fault("the JWK Set of the Entity Type %q could not be obtained: %w", entityType, err)
	case jwks == nil:
		return "", fault("the SignedJWKS of the Entity Type %q returned nil and no error", entityType)
	}

	signer := &witness{signer: e.signer()}

	if _, err = signer.PublicKeys(ctx); ctx.Err() != nil {
		return "", ended(ctx)
	} else if err != nil {
		return "", fault("the public Federation Entity Keys could not be obtained: %w", err)
	}

	if err = signer.separated(entityType, jwks); err != nil {
		return "", err
	}

	switch compact, err = federation.SignJWKS(ctx, signer, e.config.EntityID, jwks, e.config.Lifespan, e.at(now)); {
	case err == nil:
		if err = signer.separated(entityType, jwks); err != nil {
			return "", err
		}

		return compact, nil
	case ctx.Err() != nil:
		return "", ended(ctx)
	default:
		return "", fault("the JWK Set of the Entity Type %q could not be signed: %w", entityType, err)
	}
}

type witness struct {
	signer  federation.Signer
	signing *jose.JSONWebKey
	public  *jose.JSONWebKeySet
	asked   bool
}

func (w *witness) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	w.asked = true

	if key, err = w.signer.SigningKey(ctx); err == nil {
		w.signing = key
	}

	return key, err
}

func (w *witness) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	if keys, err = w.signer.PublicKeys(ctx); err == nil {
		w.public = keys
	}

	return keys, err
}

func (w *witness) separated(entityType string, jwks *jose.JSONWebKeySet) (err error) {
	if w.public == nil || len(w.public.Keys) == 0 {
		return fault("the Signer has no public Federation Entity Keys")
	}

	var thumbprints []string

	if w.signing != nil {
		if thumbprints, _, err = identify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{w.signing.Public()}}); err != nil {
			return err
		}

		for i := range jwks.Keys {
			if federationKey(thumbprints, &jwks.Keys[i]) {
				return fault("the JWK Set of the Entity Type %q is signed with a Federation Entity Key which is the key at index %d of it", entityType, i)
			}
		}
	}

	if thumbprints, _, err = identify(w.public); err != nil {
		return err
	}

	for i := range jwks.Keys {
		if federationKey(thumbprints, &jwks.Keys[i]) {
			return fault("the JWK Set of the Entity Type %q has the Federation Entity Key at index %d", entityType, i)
		}
	}

	return nil
}
