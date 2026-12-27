// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

// StrategyOpts holds the options used by the JWT strategy when encoding and decoding tokens.
type StrategyOpts struct {
	client Client

	headers, headersJWE Mapper

	sigAlgorithm      []jose.SignatureAlgorithm
	keyAlgorithm      []jose.KeyAlgorithm
	contentEncryption []jose.ContentEncryption

	jwsKeyFunc KeyFuncJWS
	jweKeyFunc KeyFuncJWE

	allowUnverified        bool
	allowUnsignedEncrypted bool
	refuseUnsigned         bool
	idTokenHint            bool
	issuerSigningAlg       string
	issuerSigningKeyID     string
}

type (
	// KeyFuncJWS resolves the JSON Web Key used to verify a JWS.
	KeyFuncJWS func(ctx context.Context, token *jwt.JSONWebToken, claims MapClaims) (jwk *jose.JSONWebKey, err error)
	// KeyFuncJWE resolves the JSON Web Key used to decrypt a JWE.
	KeyFuncJWE func(ctx context.Context, jwe *jose.JSONWebEncryption, kid, alg string) (jwk *jose.JSONWebKey, err error)
	// StrategyOpt configures StrategyOpts.
	StrategyOpt func(opts *StrategyOpts) (err error)
)

// WithAllowUnverified permits decoding a token without verifying its signature when no client is supplied. The decoded
// token is not marked as having a valid signature.
func WithAllowUnverified() StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.allowUnverified = true

		return nil
	}
}

// WithAllowUnsignedEncrypted permits Encode to produce a JWE whose plaintext is the JSON claims set, which is not
// signed, for a client whose signing algorithm is 'none' and which has an encryption algorithm. It is only for the
// UserInfo Response.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
func WithAllowUnsignedEncrypted() StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.allowUnsignedEncrypted = true

		return nil
	}
}

// WithRefuseUnsigned makes Encode refuse to produce an unsigned JWT, including one WithAllowUnsignedEncrypted permits,
// without restricting the signature algorithms.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
func WithRefuseUnsigned() StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.refuseUnsigned = true

		return nil
	}
}

// WithHeaders sets the JWS headers used when encoding a token.
func WithHeaders(headers Mapper) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.headers = headers

		return nil
	}
}

// WithHeadersJWE sets the JWE headers used when encoding a token which is encrypted.
func WithHeadersJWE(headers Mapper) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.headersJWE = headers

		return nil
	}
}

// WithClient sets the client whose signing and encryption configuration is used.
func WithClient(client Client) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.client = client

		return nil
	}
}

// WithIDTokenClient sets the client using its ID Token signing and encryption configuration. It has no effect when the
// client is not an IDTokenClient.
func WithIDTokenClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewIDTokenClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithIDTokenHintClient sets the client as WithIDTokenClient does for decoding an 'id_token_hint'. An ID Token signed
// with the client secret also verifies when the client is registered for that algorithm with no signing key identifier,
// which is the condition Encode signs one under. The client holds that secret and so can forge such a token, which means
// it may only be used for a value which is a hint and never to establish the identity of an End-User.
func WithIDTokenHintClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewIDTokenClient(client); c != nil {
			opts.client = c
			opts.idTokenHint = true
		}

		return nil
	}
}

// WithUserInfoClient sets the client using its UserInfo signing and encryption configuration. It has no effect when the
// client is not a UserInfoClient.
func WithUserInfoClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewUserInfoClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithIntrospectionClient sets the client using its Introspection signing and encryption configuration. It has no
// effect when the client is not an IntrospectionClient.
func WithIntrospectionClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewIntrospectionClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithJARMClient sets the client using its JARM signing and encryption configuration. It has no effect when the client
// is not a JARMClient.
func WithJARMClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewJARMClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithJARClient sets the client using its JAR signing and encryption configuration. It has no effect when the client is
// not a JARClient.
func WithJARClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewJARClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithJWTProfileAccessTokenClient sets the client using its JWT Profile Access Token signing and encryption
// configuration. It has no effect when the client is not a JWTProfileAccessTokenClient.
func WithJWTProfileAccessTokenClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewJWTProfileAccessTokenClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithStatelessJWTProfileIntrospectionClient sets the client using its Introspection signing and encryption
// configuration when it is an IntrospectionClient, otherwise its JWT Profile Access Token configuration when it is a
// JWTProfileAccessTokenClient. It has no effect when the client is neither.
func WithStatelessJWTProfileIntrospectionClient(client any) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		if c := NewStatelessJWTProfileIntrospectionClient(client); c != nil {
			opts.client = c
		}

		return nil
	}
}

// WithSigAlgorithm sets the signature algorithms accepted when decoding a signed token. When encoding it sets the only
// signature algorithms a token may be signed with, and an unsigned token is refused.
func WithSigAlgorithm(algs ...jose.SignatureAlgorithm) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.sigAlgorithm = algs

		return nil
	}
}

// WithKeyAlgorithm sets the key management algorithms accepted when decoding an encrypted token, and those a token may be
// encrypted with when encoding one, where any algorithm is permitted without this option.
func WithKeyAlgorithm(algs ...jose.KeyAlgorithm) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.keyAlgorithm = algs

		return nil
	}
}

// WithContentEncryption sets the content encryption algorithms accepted when decoding an encrypted token, and those a
// token may be encrypted with when encoding one, where any algorithm is permitted without this option. It has no effect on
// an integrated encryption algorithm, which has no content encryption algorithm.
func WithContentEncryption(enc ...jose.ContentEncryption) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.contentEncryption = enc

		return nil
	}
}

// WithKeyFunc sets the function which returns the key used to verify the signature when decoding a token. The claims
// given to it are not verified, so they must only be used to select the key.
func WithKeyFunc(f KeyFuncJWS) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.jwsKeyFunc = f

		return nil
	}
}

// WithKeyFuncJWE sets the function which returns the key used to decrypt an encrypted token.
func WithKeyFuncJWE(f KeyFuncJWE) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.jweKeyFunc = f

		return nil
	}
}

// WithIssuerSigningAlg selects the issuer key by JWS algorithm when no client is supplied. RS256 is used when alg is
// empty.
func WithIssuerSigningAlg(alg string) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.issuerSigningAlg = alg

		return nil
	}
}

// WithIssuerSigningKeyID selects the issuer key by 'kid' when no client is supplied. The key must have the algorithm
// WithIssuerSigningAlg selects and a 'use' of 'sig', and encoding fails rather than use another key when none matches.
// An empty kid selects the first issuer key for the algorithm.
func WithIssuerSigningKeyID(kid string) StrategyOpt {
	return func(opts *StrategyOpts) (err error) {
		opts.issuerSigningKeyID = kid

		return nil
	}
}
