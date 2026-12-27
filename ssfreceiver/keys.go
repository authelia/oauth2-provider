// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
)

// keyFunc returns the function which resolves the key that verifies a SET received on the stream of the record. The
// Transmitter is the Issuer of the record and never a value of the SET.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-4.1.4
// See: https://www.rfc-editor.org/rfc/rfc8417#section-5.1
func (r *Receiver) keyFunc(record *StreamRecord) jwt.KeyFuncJWS {
	var issuer string

	if record != nil {
		issuer = record.Issuer
	}

	return func(ctx context.Context, token *josejwt.JSONWebToken, _ jwt.MapClaims) (key *jose.JSONWebKey, err error) {
		// ASVS v5.0.0-9.1.3: Keys come only from a trusted source for the issuer. The key is resolved for the issuer of
		// the stream record and never from a header such as 'jwk' or 'jku'.
		if token == nil || len(token.Headers) != 1 {
			return nil, fmt.Errorf("%w: the token does not have exactly one header", ErrSigningKey)
		}

		return r.signingKey(ctx, issuer, token.Headers[0].KeyID, token.Headers[0].Algorithm)
	}
}

// signingKey returns the public key of the Transmitter for the 'kid' and 'alg'. The JSON Web Key Set is the
// 'jwks_uri' of the validated metadata, and is fetched again, once, when it has no such key. Under the CAEP
// Interoperability Profile a key that is not an RSA key of at least 2048 bits is no such key. When the fetcher is a
// jwt.JWKSRefreshStrategy and could not fetch the set again, as it was fetched within its refresh interval, the error
// is ErrSigningKeyNotRefreshed and not ErrSigningKey.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys
func (r *Receiver) signingKey(ctx context.Context, issuer, kid, alg string) (key *jose.JSONWebKey, err error) {
	// RFC 8417 Section 5.1: no secret is shared with a Transmitter, so only an asymmetric signature is accepted.
	// ASVS v5.0.0-9.1.2: Only permitted algorithms verify a token. 'none' and the symmetric algorithms are refused.
	if alg == "" || alg == jwt.JSONWebTokenAlgNone || jwt.IsSignedJWTClientSecretAlgStr(alg) {
		return nil, fmt.Errorf("%w: the algorithm is not an asymmetric signature algorithm", ErrSigningKey)
	}

	var configuration *oauth2.SSFConfiguration

	if configuration, err = r.Discover(ctx, issuer); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-1.3.6: Outbound requests are protected against SSRF. The key set is fetched with the special-use
	// address guard, except for the networks SpecialUseAddressGuard permits.
	fetcher := oauth2.SpecialUseAddressGuardJWKSFetcherStrategy(ctx, r.Config.SpecialUseAddressGuard, r.jwksFetcher())

	for _, refresh := range []bool{false, true} {
		var (
			jwks    *jose.JSONWebKeySet
			fetched = true
		)

		if refresher, ok := fetcher.(jwt.JWKSRefreshStrategy); ok && refresh {
			// ASVS v5.0.0-9.1.3: Keys come only from a trusted source for the issuer. The location is the 'jwks_uri' of
			// the validated metadata of the issuer.
			jwks, fetched, err = refresher.Refresh(ctx, configuration.JWKSURI)
		} else {
			jwks, err = fetcher.Resolve(ctx, configuration.JWKSURI, refresh)
		}

		if err != nil {
			return nil, fmt.Errorf("ssfreceiver: the keys of the transmitter could not be fetched: %w", err)
		}

		if key, err = searchSigningKey(jwks, kid, alg); err != nil {
			// OpenID Connect Core Section 10.1.1: a key the Transmitter has started to use is fetched on its first use.
			// One which could not be fetched yet is not a fault of the SET, which is delivered again.
			if refresh && !fetched && len(jwks.Key(kid)) == 0 {
				return nil, fmt.Errorf("%w: the key set has no key '%s'", ErrSigningKeyNotRefreshed, kid)
			}

			continue
		}

		// MISS ASVS v5.0.0-11.2.3: Cryptography needs at least 128 bits of security. Only the CAEP Interoperability
		// Profile checks the size of an RSA key, from 2048 bits. Otherwise 1024 bits, the least Go accepts, is enough.
		if !r.Config.EnforceCAEPInteroperabilityProfile || isInteroperabilityProfileKey(key) {
			return key, nil
		}

		err = fmt.Errorf("%w: the key is not an RSA key of at least %d bits", ErrSigningKey, interoperabilityProfileKeyBits)
	}

	return nil, err
}

func searchSigningKey(jwks *jose.JSONWebKeySet, kid, alg string) (key *jose.JSONWebKey, err error) {
	if key, err = jwt.SearchJWKS(jwks, kid, alg, jwt.JSONWebTokenUseSignature, true); err != nil {
		return nil, signingKeyError(err)
	}

	// A key labeled with the 'use' and 'alg' is selected by the labels alone. Searching for it again without them has
	// the key itself checked: a symmetric key, a key of another type and a key whose 'key_ops' omit 'verify' are not
	// found.
	unlabeled := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Key, KeyID: key.KeyID, KeyOps: key.KeyOps}}}

	// ASVS v5.0.0-9.1.2: A key is not used with an algorithm of another type. A key labeled with the algorithm must
	// also have the matching key type and curve.
	if _, err = jwt.SearchJWKS(unlabeled, key.KeyID, alg, jwt.JSONWebTokenUseSignature, true); err != nil {
		return nil, signingKeyError(err)
	}

	// RFC 7517 Section 4.3: the key is used to verify, which 'key_ops' of 'sign' alone does not permit.
	// ASVS v5.0.0-9.1.3: Only keys meant for verification verify a token. A key whose 'key_ops' does not include
	// 'verify' is refused.
	if key.KeyOps != nil && !slices.Contains(key.KeyOps, "verify") {
		return nil, fmt.Errorf("%w: the 'key_ops' of the key do not include 'verify'", ErrSigningKey)
	}

	public := key.Public()

	return &public, nil
}

// isInteroperabilityProfileKey returns true when the key is an RSA key of at least 2048 bits, measured by its modulus.
//
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.6
func isInteroperabilityProfileKey(key *jose.JSONWebKey) bool {
	if key == nil {
		return false
	}

	public, ok := key.Public().Key.(*rsa.PublicKey)

	return ok && public != nil && public.N != nil && public.N.BitLen() >= interoperabilityProfileKeyBits
}

func signingKeyError(err error) error {
	if lookup, ok := errors.AsType[*jwt.JWKLookupError](err); ok {
		return fmt.Errorf("%w: %s", ErrSigningKey, lookup.Description)
	}

	return fmt.Errorf("%w: %w", ErrSigningKey, err)
}

// jwksFetcher returns Config.JWKSFetcher, or the default strategy, which caches a JSON Web Key Set for an hour and
// forces at most one refresh of a location per minute.
func (r *Receiver) jwksFetcher() (fetcher jwt.JWKSFetcherStrategy) {
	if r.Config.JWKSFetcher != nil {
		return r.Config.JWKSFetcher
	}

	r.fetcherOnce.Do(func() {
		r.fetcher = oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClientSource(func(context.Context) *resilient.Client {
			return r.baseHTTPClient()
		}))
	})

	return r.fetcher
}
