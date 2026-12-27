// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/jwt"
)

// Signer provides the Federation Entity Keys of an Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type Signer interface {
	// SigningKey returns the private Federation Entity Key which signs. The key has a 'kid'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3
	SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error)

	// PublicKeys returns the public Federation Entity Keys which are published in the 'jwks' Claim of the Entity
	// Configuration. Every key has a unique 'kid'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error)
}

// StaticSigner is a Signer with a fixed set of Federation Entity Keys.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type StaticSigner struct {
	signing jose.JSONWebKey
	public  []jose.JSONWebKey
}

// NewStaticSigner returns a StaticSigner which signs with the signing key and publishes its public key followed by the
// public keys of the published keys. The signing key is a private RSA, ECDSA, Ed25519 or ML-DSA key. A key without a 'kid' is
// given the JWK Thumbprint of the key using the SHA-256 hash function. A signing key which Sign refuses is an error.
// Two keys with the same 'kid' are an error unless they are the same key, which is published once.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func NewStaticSigner(signing jose.JSONWebKey, published ...jose.JSONWebKey) (signer *StaticSigner, err error) {
	if _, err = signingAlgorithm(&signing); err != nil {
		return nil, err
	}

	if signing.KeyID == "" {
		if signing.KeyID, err = jwt.ThumbprintJWK(&signing); err != nil {
			return nil, fmt.Errorf("federation: the thumbprint of the signing key could not be computed: %w", err)
		}
	}

	signer = &StaticSigner{signing: signing, public: make([]jose.JSONWebKey, 0, len(published)+1)}

	if _, err = Sign(context.Background(), signer, TypeEntityStatement, map[string]any{}, nil); err != nil {
		return nil, causeOf(err)
	}

	thumbprints := map[string]string{}

	for i, key := range append([]jose.JSONWebKey{signing}, published...) {
		name := "signing key"

		if i != 0 {
			name = fmt.Sprintf("published key at index %d", i-1)
		}

		key = key.Public()

		// ASVS v5.0.0-15.3.1: Only the required fields of an object are returned. Only the public part of an asymmetric
		// key is published, and a symmetric key is refused.
		if !key.Valid() {
			return nil, fmt.Errorf("federation: the %s is not an asymmetric key", name)
		}

		var thumbprint string

		if thumbprint, err = jwt.ThumbprintJWK(&key); err != nil {
			return nil, fmt.Errorf("federation: the thumbprint of the %s could not be computed: %w", name, err)
		}

		if key.KeyID == "" {
			key.KeyID = thumbprint
		}

		// ASVS v5.0.0-9.1.3: Tokens are verified with unambiguous key material of their issuer. Two keys with one 'kid'
		// are refused.
		if existing, ok := thumbprints[key.KeyID]; ok {
			if existing == thumbprint {
				continue
			}

			return nil, fmt.Errorf("federation: the 'kid' value '%s' is not unique", key.KeyID)
		}

		thumbprints[key.KeyID] = thumbprint

		signer.public = append(signer.public, key)
	}

	return signer, nil
}

func causeOf(err error) (cause error) {
	if cause = errors.Unwrap(err); cause == nil {
		return err
	}

	return cause
}

// SigningKey returns a copy of the private Federation Entity Key which signs.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
func (s *StaticSigner) SigningKey(_ context.Context) (key *jose.JSONWebKey, err error) {
	if s == nil {
		return nil, errors.New("federation: the signer is nil")
	}

	signing := s.signing

	return &signing, nil
}

// PublicKeys returns a copy of the set of the public Federation Entity Keys, the key which signs first.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (s *StaticSigner) PublicKeys(_ context.Context) (keys *jose.JSONWebKeySet, err error) {
	if s == nil {
		return nil, errors.New("federation: the signer is nil")
	}

	return &jose.JSONWebKeySet{Keys: slices.Clone(s.public)}, nil
}

// Sign returns the JWS Compact Serialization of the claims, signed with the signing key of the Signer. The header has
// the given 'typ', the 'kid' of the signing key, the 'alg' which matches the signing key, and the given header
// parameters. The claims marshal to a JSON object without duplicate member names, in which '<', '>' and '&' are not
// escaped. A header parameter named 'typ', 'alg', 'kid', 'jwk', 'crit' or 'b64' is an error. Every error is an
// ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
func Sign(ctx context.Context, signer Signer, typ string, claims any, header map[string]any) (compact string, err error) {
	return signBounded(ctx, signer, typ, claims, header, 0)
}

func signBounded(ctx context.Context, signer Signer, typ string, claims any, header map[string]any, limit int) (compact string, err error) {
	if signer == nil {
		return "", ErrServerError.WithCause(errors.New("federation: the signer is nil"))
	}

	var (
		options *jose.SignerOptions
		payload []byte
	)

	if options, err = signerOptions(typ, header); err != nil {
		return "", err
	}

	if payload, err = encodeValue(claims); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the claims could not be marshaled: %w", err))
	}

	if _, err = decodeObject(payload); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the claims are not a JSON object without duplicate member names: %w", err))
	}

	var key *jose.JSONWebKey

	if key, err = signer.SigningKey(ctx); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the signing key could not be obtained: %w", err))
	}

	if key == nil {
		return "", ErrServerError.WithCause(errors.New("federation: the signer has no signing key"))
	}

	if key.KeyID == "" {
		return "", ErrServerError.WithCause(errors.New("federation: the signing key has no 'kid'"))
	}

	var alg jose.SignatureAlgorithm

	if alg, err = signingAlgorithm(key); err != nil {
		return "", ErrServerError.WithCause(err)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A token which would be too
	// large is refused before it is signed.
	if limit > 0 && compactLength(key, alg, options.ExtraHeaders, len(payload)) > limit {
		return "", ErrServerError.WithCause(errors.New("federation: the JWS is larger than is permitted"))
	}

	var (
		joseSigner jose.Signer
		signed     *jose.JSONWebSignature
	)

	// ASVS v5.0.0-11.2.1: Cryptographic operations use industry-validated implementations. Signatures are made by the
	// JOSE library with the Go cryptography packages.
	if joseSigner, err = jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: *key}, options); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the signing key could not be used: %w", err))
	}

	// ASVS v5.0.0-9.1.1: Self-contained tokens are protected by a digital signature. Everything which an Entity issues
	// is signed here.
	if signed, err = joseSigner.Sign(payload); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the JWS could not be signed: %w", err))
	}

	if compact, err = signed.CompactSerialize(); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the JWS could not be serialized: %w", err))
	}

	return compact, nil
}

func signerOptions(typ string, header map[string]any) (options *jose.SignerOptions, err error) {
	if typ == "" {
		return nil, ErrServerError.WithCause(errors.New("federation: the 'typ' header parameter is empty"))
	}

	options = &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{headerType: typ}}

	for name, value := range header {
		// ASVS v5.0.0-9.1.3: Tokens do not specify the keys which verify them. A caller cannot add 'jwk' or replace the
		// 'alg', 'kid' or 'typ' of a token.
		if slices.Contains(reservedHeaderParameters, name) {
			return nil, ErrServerError.WithCause(fmt.Errorf("federation: the header parameter '%s' is not permitted", name))
		}

		options.ExtraHeaders[jose.HeaderKey(name)] = value
	}

	return options, nil
}

func compactLength(key *jose.JSONWebKey, alg jose.SignatureAlgorithm, extra map[jose.HeaderKey]any, payload int) (length int) {
	header := map[string]any{headerAlgorithm: string(alg), headerKeyID: key.KeyID}

	for name, value := range extra {
		header[string(name)] = value
	}

	data, err := json.Marshal(header)
	if err != nil {
		return math.MaxInt
	}

	var signature int

	switch k := key.Key.(type) {
	case *rsa.PrivateKey:
		signature = k.Size()
	case *ecdsa.PrivateKey:
		signature = 2 * ((k.Curve.Params().BitSize + 7) / 8)
	case ed25519.PrivateKey:
		signature = ed25519.SignatureSize
	case *mldsa.PrivateKey:
		signature = k.PublicKey().Parameters().SignatureSize()
	default:
		return math.MaxInt
	}

	encoding := base64.RawURLEncoding

	return encoding.EncodedLen(len(data)) + encoding.EncodedLen(payload) + encoding.EncodedLen(signature) + 2
}

func signingAlgorithm(key *jose.JSONWebKey) (alg jose.SignatureAlgorithm, err error) {
	var permitted []jose.SignatureAlgorithm

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist create self-contained tokens. Each type of private key, and
	// each curve, has its own asymmetric algorithms.
	switch k := key.Key.(type) {
	case *rsa.PrivateKey:
		permitted = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512}
	case *ecdsa.PrivateKey:
		if k != nil {
			switch k.Curve {
			case elliptic.P256():
				permitted = []jose.SignatureAlgorithm{jose.ES256}
			case elliptic.P384():
				permitted = []jose.SignatureAlgorithm{jose.ES384}
			case elliptic.P521():
				permitted = []jose.SignatureAlgorithm{jose.ES512}
			}
		}
	case ed25519.PrivateKey:
		permitted = []jose.SignatureAlgorithm{jose.EdDSA}
	case *mldsa.PrivateKey:
		if key.Valid() {
			permitted = []jose.SignatureAlgorithm{jose.SignatureAlgorithm(k.PublicKey().Parameters().String())}
		}
	}

	if len(permitted) == 0 || !key.Valid() {
		return "", errors.New("federation: the signing key is not a private RSA, ECDSA, Ed25519 or ML-DSA key")
	}

	if key.Algorithm == "" {
		// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved algorithms generate digital signatures. An RSA key without an
		// 'alg' signs with RS256, which is RSASSA-PKCS1-v1_5 and is disallowed by ASVS Appendix C. A key with the 'alg'
		// PS256, or an EC or Ed25519 key, meets this.
		return permitted[0], nil
	}

	if alg = jose.SignatureAlgorithm(key.Algorithm); !slices.Contains(permitted, alg) {
		return "", fmt.Errorf("federation: the signing key does not permit the 'alg' value '%s'", key.Algorithm)
	}

	return alg, nil
}
