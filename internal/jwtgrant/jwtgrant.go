// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwtgrant

import (
	"context"
	"errors"
	"slices"
	"time"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Keys is the key material and the permitted algorithms of a trusted issuer. JSONWebKeys takes precedence over
// JSONWebKeysURI.
type Keys struct {
	Issuer         string
	JSONWebKeys    *jose.JSONWebKeySet
	JSONWebKeysURI string
	SigningAlgs    []string
}

// TimeOptions is the clock skew allowed for the 'nbf' and 'iat' claims, the longest lifetime a grant may have, and the
// current time, which is the system time when zero.
type TimeOptions struct {
	Skew, MaxDuration time.Duration
	Now               time.Time
}

// Parse parses a compact serialized grant signed with one of the algorithms and returns it with its unverified 'iss'
// claim, which selects the trusted issuer.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
func Parse(name string, algs []jose.SignatureAlgorithm, assertion string) (token *josejwt.JSONWebToken, issuer string, err error) {
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The grant is not parsed when its 'alg' is not
	// one of algs.
	token, err = josejwt.ParseSigned(assertion, algs)
	if err != nil {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("Unable to parse the %s.", name).WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. Exactly one is required, so none is left unverified.
	if len(token.Headers) != 1 {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s must have exactly one signature.", name))
	}

	var unverified josejwt.Claims

	if err = token.UnsafeClaimsWithoutVerification(&unverified); err != nil || unverified.Issuer == "" {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s must contain an 'iss' claim.", name))
	}

	return token, unverified.Issuer, nil
}

// UnverifiedClaims returns the claims of a grant without verifying its signature. It is only for a grant Verify has
// already accepted in the same request.
func UnverifiedClaims(name string, algs []jose.SignatureAlgorithm, assertion string) (claims josejwt.Claims, raw map[string]any, err error) {
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist are accepted, here as in Parse.
	token, err := josejwt.ParseSigned(assertion, algs)
	if err != nil {
		return claims, nil, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("Unable to parse the %s.", name).WithWrap(err).WithDebugError(err))
	}

	raw = map[string]any{}

	if err = token.UnsafeClaimsWithoutVerification(&claims, &raw); err != nil {
		return claims, nil, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("Unable to parse the %s.", name).WithWrap(err).WithDebugError(err))
	}

	return claims, raw, nil
}

// CheckAlgorithm requires the algorithm of the header to be one the issuer permits, which is only RS256 when the
// issuer lists none.
func CheckAlgorithm(keys Keys, header jose.Header) (err error) {
	algs := keys.SigningAlgs
	if len(algs) == 0 {
		// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not
		// one. RS256 is what is permitted when the issuer lists no algorithm, for interoperability. The SigningAlgs of
		// the issuer replace it.
		algs = []string{string(jose.RS256)}
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The 'alg' must be one the trusted issuer is
	// configured with.
	if !slices.Contains(algs, header.Algorithm) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The algorithm '%s' is not permitted for the issuer '%s'.", header.Algorithm, keys.Issuer))
	}

	return nil
}

// Verify requires the algorithm of the grant to be one the issuer permits, verifies its signature with a key of the
// issuer, and returns its claims and the 'kid' of the key that verified it. The fetcher is only called when the issuer
// has no static keys. A fetched key set is refetched once, ignoring the cache, unless a cached key the grant names by
// 'kid' failed to verify it.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
func Verify(ctx context.Context, name string, token *josejwt.JSONWebToken, keys Keys, fetcher func(ctx context.Context) jwt.JWKSFetcherStrategy) (claims josejwt.Claims, raw map[string]any, kid string, err error) {
	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. Exactly one is required, so none is left unverified.
	if len(token.Headers) != 1 {
		return claims, nil, "", errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s must have exactly one signature.", name))
	}

	header := token.Headers[0]

	if err = CheckAlgorithm(keys, header); err != nil {
		return claims, nil, "", err
	}

	// ASVS v5.0.0-9.1.3: Keys come from sources configured for the issuer. Only its own key set or 'jwks_uri' is used,
	// never a key or URL from the header.
	switch {
	case keys.JSONWebKeys != nil:
		claims, raw, kid, err = verifyWithKeys(token, keys.JSONWebKeys, header)
	case keys.JSONWebKeysURI == "":
		return claims, nil, "", errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The trusted issuer '%s' has no keys.", keys.Issuer))
	default:
		strategy := fetcher(ctx)

		for _, ignoreCache := range []bool{false, true} {
			var jwks *jose.JSONWebKeySet

			// ASVS v5.0.0-16.5.3: Fail closed. A key set which cannot be fetched is an error, and the grant is not
			// accepted.
			if jwks, err = strategy.Resolve(ctx, keys.JSONWebKeysURI, ignoreCache); err != nil {
				if failure, transient := oauth2.TransientKeySetFetchError(err, "The JSON Web Key Set of the issuer could not be retrieved."); transient {
					return claims, nil, "", errorsx.WithStack(failure)
				}

				return claims, nil, "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
			}

			if claims, raw, kid, err = verifyWithKeys(token, jwks, header); err == nil || (header.KeyID != "" && !errors.Is(err, errNoCandidateKey)) {
				break
			}
		}
	}

	if err != nil {
		return josejwt.Claims{}, nil, "", errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("No key of the issuer verifies the %s.", name).WithWrap(err).WithDebugError(err))
	}

	return claims, raw, kid, nil
}

// ValidateTime checks the 'exp', 'nbf' and 'iat' claims of a verified grant. A grant without an 'iat' claim has its
// lifetime measured from now.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
func ValidateTime(name string, claims josejwt.Claims, opts TimeOptions) (err error) {
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'exp' claim is required.
	if claims.Expiry == nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s must contain an 'exp' claim.", name))
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	skewed := now.Add(max(opts.Skew, 0))

	issued := now
	if claims.IssuedAt != nil {
		issued = claims.IssuedAt.Time()
	}

	switch {
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An expired grant is refused, without clock
	// skew.
	case claims.Expiry.Time().Before(now):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s is expired.", name))
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'nbf' beyond the clock skew is refused.
	case claims.NotBefore != nil && claims.NotBefore.Time().After(skewed):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s is not yet valid.", name))
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'iat' beyond the clock skew is refused.
	case claims.IssuedAt != nil && issued.After(skewed):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The 'iat' claim of the %s is in the future.", name))
	// ASVS v5.0.0-9.2.1: The validity period of a token is limited. An 'exp' further away than the configured duration
	// is refused.
	case claims.Expiry.Time().Sub(issued) > opts.MaxDuration:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The 'exp' claim of the %s is unreasonably far in the future.", name))
	}

	return nil
}

// CheckUnused rejects a grant the used callback reports as already redeemed.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
func CheckUnused(ctx context.Context, name string, used func(ctx context.Context) (bool, error)) (err error) {
	var ok bool

	// ASVS v5.0.0-2.3.4: A single-use value is not redeemed twice. A grant already marked as used is refused, and a
	// failed lookup is an error.
	if ok, err = used(ctx); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	} else if ok {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s was already redeemed.", name))
	}

	return nil
}

// Consume marks a grant as redeemed with the mark callback, which MUST be atomic and return oauth2.ErrJTIKnown, as
// its outermost oauth2.RFC6749Error, for a grant already marked. Any other error is answered as a failure of the
// server.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
func Consume(ctx context.Context, name string, mark func(ctx context.Context) error) (err error) {
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A single-use value is consumed atomically. The callback must mark the grant in
	// one operation, and the second of two concurrent requests is refused.
	if err = mark(ctx); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrJTIKnown) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The %s was already redeemed.", name))
		}

		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return nil
}

// CapExpiry returns the expiry of an access token limited to the expiry of the grant plus the allowance, truncated to
// the second so the access token never outlives that limit.
//
// See: https://datatracker.ietf.org/doc/html/rfc7521#section-4.1
func CapExpiry(expires, grant time.Time, allowance time.Duration) (capped time.Time) {
	// ASVS v5.0.0-9.2.1: Validity periods are enforced. The access token does not outlive the grant by more than the
	// allowance.
	if limit := grant.UTC().Add(allowance); limit.Before(expires) {
		return limit.Truncate(time.Second)
	}

	return expires
}

func verifyWithKeys(token *josejwt.JSONWebToken, jwks *jose.JSONWebKeySet, header jose.Header) (claims josejwt.Claims, raw map[string]any, kid string, err error) {
	if jwks == nil {
		return claims, nil, "", errNoCandidateKey
	}

	err = errNoCandidateKey

	for _, candidate := range jwks.Keys {
		if header.KeyID != "" && candidate.KeyID != header.KeyID {
			continue
		}

		// ASVS v5.0.0-9.1.2, v5.0.0-9.1.3: Key confusion is prevented. A key labeled for encryption does not verify a
		// signature.
		if candidate.Use != "" && candidate.Use != consts.JSONWebTokenUseSignature {
			continue
		}

		// ASVS v5.0.0-9.1.2: Key confusion is prevented. A key labeled for another algorithm is not tried.
		if candidate.Algorithm != "" && candidate.Algorithm != header.Algorithm {
			continue
		}

		verified := map[string]any{}

		var verifiedClaims josejwt.Claims

		// ASVS v5.0.0-9.1.1: The signature is verified before the contents of the token are accepted. The claims
		// returned are those the key verified.
		if err = token.Claims(&candidate, &verifiedClaims, &verified); err != nil {
			continue
		}

		return verifiedClaims, verified, candidate.KeyID, nil
	}

	return claims, nil, "", err
}
