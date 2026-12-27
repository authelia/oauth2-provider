// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"reflect"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

// IsSignedJWT returns true if a given token string meets the basic criteria of a compact serialized signed JWT.
func IsSignedJWT(tokenString string) (signed bool) {
	return reSignedJWT.MatchString(tokenString)
}

// IsEncryptedJWT returns true if a given token string meets the basic criteria of a compact serialized encrypted JWT.
// The JWE Encrypted Key may be empty, as it is for direct encryption and direct key agreement, or both the JWE
// Initialization Vector and the JWE Authentication Tag may be, as they are for integrated encryption. See RFC 7516
// Section 7.1 and draft-ietf-jose-hpke-encrypt-22 Section 5.
func IsEncryptedJWT(tokenString string) (encrypted bool) {
	return reEncryptedJWT.MatchString(tokenString)
}

// IsNoneAlg returns true if the given alg string is empty or 'none'.
func IsNoneAlg(alg string) (none bool) {
	return alg == "" || alg == "none"
}

// IsSignedJWTClientSecretAlgStr returns true if the given alg string is a client secret based signature algorithm.
func IsSignedJWTClientSecretAlgStr(alg string) (csa bool) {
	return IsSignedJWTClientSecretAlg(jose.SignatureAlgorithm(alg))
}

// IsSignedJWTClientSecretAlg returns true if a given alg is a client secret based encryption algorithm i.e. symmetric.
func IsSignedJWTClientSecretAlg(alg jose.SignatureAlgorithm) (csa bool) {
	switch alg {
	case jose.HS256, jose.HS384, jose.HS512:
		return true
	default:
		return false
	}
}

// IsEncryptedJWTClientSecretAlgStr returns true if a given alg string is a client secret based encryption algorithm
// i.e. symmetric.
func IsEncryptedJWTClientSecretAlgStr(alg string) (csa bool) {
	return IsEncryptedJWTClientSecretAlg(jose.KeyAlgorithm(alg))
}

// IsEncryptedJWTClientSecretAlg returns true if a given alg is a client secret based encryption algorithm i.e.
// symmetric, which includes the Password Based Algorithms.
func IsEncryptedJWTClientSecretAlg(alg jose.KeyAlgorithm) (csa bool) {
	switch alg {
	case jose.A128KW, jose.A192KW, jose.A256KW, jose.DIRECT, jose.A128GCMKW, jose.A192GCMKW, jose.A256GCMKW:
		return true
	default:
		return IsEncryptedJWTPasswordBasedAlg(alg)
	}
}

// IsEncryptedJWTPasswordBasedAlg returns true if a given jose.KeyAlgorithm is a Password Based Algorithm.
func IsEncryptedJWTPasswordBasedAlg(alg jose.KeyAlgorithm) (pba bool) {
	switch alg {
	case jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW:
		return true
	default:
		return false
	}
}

func headerValidateJWS(headers []jose.Header) (kid, alg string, err error) {
	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. Exactly one is required.
	switch len(headers) {
	case 1:
		break
	case 0:
		return "", "", fmt.Errorf("jws header is missing")
	default:
		return "", "", fmt.Errorf("jws header is malformed")
	}

	if headers[0].Algorithm == "" && headers[0].KeyID == "" {
		return "", "", fmt.Errorf("jws header 'alg' and 'kid' values are missing or empty")
	}

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. A token which brings its own key in the 'jwk' header is
	// refused.
	if headers[0].JSONWebKey != nil {
		return "", "", fmt.Errorf("jws header 'jwk' value is present but not supported")
	}

	return headers[0].KeyID, headers[0].Algorithm, nil
}

func headerValidateJWE(header jose.Header, minimum, maximum int) (kid, alg, enc, cty string, err error) {
	if header.KeyID == "" && !IsEncryptedJWTClientSecretAlgStr(header.Algorithm) {
		return "", "", "", "", fmt.Errorf("jwe header 'kid' value is missing or empty")
	}

	if header.Algorithm == "" {
		return "", "", "", "", fmt.Errorf("jwe header 'alg' value is missing or empty")
	}

	var (
		value any
		ok    bool
	)

	// ASVS v5.0.0-15.2.2: Expensive work is bounded. The sender chooses the PBKDF2 iterations, which are refused
	// outside of the configured range before the key is derived.
	if IsEncryptedJWTPasswordBasedAlg(jose.KeyAlgorithm(header.Algorithm)) {
		if value, ok = header.ExtraHeaders[JSONWebTokenHeaderPBES2Count]; ok {
			switch p2c := value.(type) {
			case float64:
				if p2c > float64(maximum) {
					return "", "", "", "", fmt.Errorf("jwe header 'p2c' has an invalid value '%d': more than %d", int(p2c), maximum)
				} else if p2c < float64(minimum) {
					return "", "", "", "", fmt.Errorf("jwe header 'p2c' has an invalid value '%d': less than %d", int(p2c), minimum)
				}
			default:
				return "", "", "", "", fmt.Errorf("jwe header 'p2c' value has invalid type %T", p2c)
			}
		}
	}

	if value, ok = header.ExtraHeaders[JSONWebTokenHeaderEncryptionAlgorithm]; ok {
		switch encv := value.(type) {
		case string:
			if encv != "" {
				enc = encv

				break
			}

			return "", "", "", "", fmt.Errorf("jwe header 'enc' value is empty")
		default:
			return "", "", "", "", fmt.Errorf("jwe header 'enc' value has invalid type %T", encv)
		}
	}

	if value, ok = header.ExtraHeaders[JSONWebTokenHeaderContentType]; ok {
		cty, _ = value.(string)
	}

	return header.KeyID, header.Algorithm, enc, cty, nil
}

// PrivateKey properly describes [crypto.PrivateKey].
type PrivateKey interface {
	// Public returns the public key corresponding to the private key.
	Public() crypto.PublicKey
	// Equal reports whether x is the same key as the private key.
	Equal(x crypto.PrivateKey) bool
}

// JWKLookupError is returned when a JSON Web Key cannot be found or used.
type JWKLookupError struct {
	Description string
	Errors      uint32 // bitfield.  see JWKLookupError... constants.
}

// GetDescription returns the description of the error.
func (e *JWKLookupError) GetDescription() string {
	return e.Description
}

// Error returns the error message, which includes the description.
func (e *JWKLookupError) Error() string {
	return fmt.Sprintf("Error occurred retrieving the JSON Web Key. %s", e.Description)
}

// IssuerKeyError is the error the DefaultStrategy wraps a failure of the Issuer to provide a verification or decryption
// key in, so that it can be told apart from a failure to find or retrieve a key of a client. A lookup which finds no
// key is a *JWKLookupError and is not wrapped, unless an error in its chain reports a 5xx or the 429 status with a
// StatusCode method, in which case it is a failure of the key source. A DefaultStrategy which has no Issuer wraps
// nothing, so a JWT which needs a key of the Issuer is answered as a rejection.
type IssuerKeyError struct {
	Err error
}

// Error returns the message of the wrapped error.
func (e *IssuerKeyError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the wrapped error.
func (e *IssuerKeyError) Unwrap() error {
	return e.Err
}

// ValidateRSAKeyMaximumSize returns an error if the JSON Web Key is an RSA key larger than RSAMaximumKeySize.
func ValidateRSAKeyMaximumSize(jwk *jose.JSONWebKey) (err error) {
	if key, ok := jwk.Public().Key.(*rsa.PublicKey); ok && key.N.BitLen() > RSAMaximumKeySize {
		return fmt.Errorf("the JSON Web Key is a %d bit RSA key but keys of at most %d bits are permitted", key.N.BitLen(), RSAMaximumKeySize)
	}

	return nil
}

// FindClientPublicJWK given a BaseClient, JWKSFetcherStrategy, and search parameters will return a *jose.JSONWebKey on
// a valid match. The *jose.JSONWebKey is guaranteed to match the alg and use values, and if strict is true it must
// match the kid value as well. An RSA key larger than RSAMaximumKeySize is rejected.
func FindClientPublicJWK(ctx context.Context, client BaseClient, fetcher JWKSFetcherStrategy, kid, alg, use string, strict bool) (key *jose.JSONWebKey, err error) {
	if key, err = findClientPublicJWK(ctx, client, fetcher, kid, alg, use, strict); err != nil {
		return nil, err
	}

	if err = ValidateRSAKeyMaximumSize(key); err != nil {
		return nil, &JWKLookupError{Description: err.Error()}
	}

	return key, nil
}

func findClientPublicJWK(ctx context.Context, client BaseClient, fetcher JWKSFetcherStrategy, kid, alg, use string, strict bool) (key *jose.JSONWebKey, err error) {
	var (
		keys *jose.JSONWebKeySet
	)

	// ASVS v5.0.0-9.1.3: Keys come from a source configured for the client. Only its registered key set or 'jwks_uri'
	// is used, never a key or URL from the header.
	if keys = client.GetJSONWebKeys(); keys != nil {
		return SearchJWKS(keys, kid, alg, use, strict)
	}

	if location := client.GetJSONWebKeysURI(); len(location) > 0 {
		if keys, err = fetcher.Resolve(ctx, location, false); err != nil {
			return nil, err
		}

		if key, err = SearchJWKS(keys, kid, alg, use, strict); err == nil {
			return key, nil
		}

		if keys, err = fetcher.Resolve(ctx, location, true); err != nil {
			return nil, err
		}

		return SearchJWKS(keys, kid, alg, use, strict)
	}

	return nil, &JWKLookupError{Description: "No JWKs have been registered for the client"}
}

// SearchJWKS returns the key from the jose.JSONWebKeySet which matches the alg and use values, and the kid value when
// it is not empty. A key naming both the alg and use values is preferred. Otherwise a key that omits either member
// matches when its key type can be used with the alg value, as RFC 7517 Sections 4.2 and 4.4 make both members optional,
// and is returned with both members set to these values. Such a key must also permit the operation in its 'key_ops'
// member when it has one, per RFC 7517 Section 4.3.
// When more than one key matches the first is returned, unless strict is true in which case an error is returned.
//
// See: https://www.rfc-editor.org/rfc/rfc7517#section-4.2
// See: https://www.rfc-editor.org/rfc/rfc7517#section-4.3
// See: https://www.rfc-editor.org/rfc/rfc7517#section-4.4
func SearchJWKS(jwks *jose.JSONWebKeySet, kid, alg, use string, strict bool) (key *jose.JSONWebKey, err error) {
	return searchJWKS(jwks, kid, alg, use, strict, true)
}

func searchJWKS(jwks *jose.JSONWebKeySet, kid, alg, use string, strict, optional bool) (key *jose.JSONWebKey, err error) {
	if jwks == nil || len(jwks.Keys) == 0 {
		return nil, &JWKLookupError{Description: "The retrieved JSON Web Key Set does not contain any key."}
	}

	var keys []jose.JSONWebKey

	if kid == "" {
		keys = jwks.Keys
	} else {
		keys = jwks.Key(kid)
	}

	if len(keys) == 0 {
		return nil, &JWKLookupError{Description: fmt.Sprintf("The JSON Web Token uses signing key with kid '%s' which was not found", kid)}
	}

	var matched, compatible []jose.JSONWebKey

	for _, k := range keys {
		switch {
		case k.Use == use && k.Algorithm == alg:
			matched = append(matched, k)
		case optional && isJWKCompatible(k, alg, use):
			k.Use, k.Algorithm = use, alg

			compatible = append(compatible, k)
		}
	}

	if len(matched) == 0 {
		matched = compatible
	}

	switch len(matched) {
	case 1:
		return &matched[0], nil
	case 0:
		return nil, &JWKLookupError{Description: fmt.Sprintf("Unable to find JSON web key with kid '%s', use '%s', and alg '%s' in JSON Web Key Set", kid, use, alg)}
	default:
		// ASVS v5.0.0-9.1.3: The key of a token is certain. When more than one matches, the strict search is an error.
		if strict {
			return nil, &JWKLookupError{Description: fmt.Sprintf("Unable to find JSON web key with kid '%s', use '%s', and alg '%s' in JSON Web Key Set", kid, use, alg)}
		}

		return &matched[0], nil
	}
}

func isJWKCompatible(jwk jose.JSONWebKey, alg, use string) bool {
	return (jwk.Use == "" || jwk.Use == use) && (jwk.Algorithm == "" || jwk.Algorithm == alg) && isJWKOperationPermitted(jwk, alg, use) && isJWKUsableWithAlg(jwk, alg, use)
}

func isJWKOperationPermitted(jwk jose.JSONWebKey, alg, use string) bool {
	if jwk.KeyOps == nil {
		return true
	}

	var operations []string

	switch {
	case use == JSONWebTokenUseSignature:
		operations = []string{"sign", "verify"}
	case slices.Contains([]jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW}, jose.KeyAlgorithm(alg)):
		operations = []string{"deriveKey"}
	case IsIntegratedEncryptionAlgStr(alg):
		operations = []string{"encrypt", "decrypt"}
	default:
		operations = []string{"wrapKey", "unwrapKey"}
	}

	// ASVS v5.0.0-9.1.2: A key is only used for its purpose. Its 'key_ops' must permit the operation.
	return slices.ContainsFunc(jwk.KeyOps, func(operation string) bool {
		return slices.Contains(operations, operation)
	})
}

func isJWKUsableWithAlg(jwk jose.JSONWebKey, alg, use string) bool {
	switch use {
	case JSONWebTokenUseSignature:
		return isKeyUsableWithSignatureAlgorithm(jwk.Public().Key, jose.SignatureAlgorithm(alg))
	case JSONWebTokenUseEncryption:
		return IsKeyUsableWithKeyAlgorithm(jwk.Public().Key, jose.KeyAlgorithm(alg))
	default:
		return false
	}
}

// isOptInJWKUsable returns false for a key with an algorithm which is only supported by opting in, when the key is not a
// private key which can perform it. A key with any other algorithm, and an opaque key, is not checked.
func isOptInJWKUsable(jwk jose.JSONWebKey) bool {
	switch jwk.Use {
	case JSONWebTokenUseSignature:
		if !slices.Contains(MLDSASignatureAlgorithms, jose.SignatureAlgorithm(jwk.Algorithm)) {
			return true
		}
	case JSONWebTokenUseEncryption:
		if !slices.Contains(hpkeKeyAlgorithms(), jose.KeyAlgorithm(jwk.Algorithm)) {
			return true
		}
	}

	switch jwk.Key.(type) {
	case jose.OpaqueSigner, jose.OpaqueKeyDecrypter:
		return true
	}

	return !jwk.IsPublic() && isJWKUsableWithAlg(jwk, jwk.Algorithm, jwk.Use)
}

func isKeyUsableWithSignatureAlgorithm(key any, alg jose.SignatureAlgorithm) bool {
	// ASVS v5.0.0-9.1.2: Key confusion is prevented. The type and curve of a key must be those of the algorithm.
	switch public := key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
			return true
		}
	case *ecdsa.PublicKey:
		switch alg {
		case jose.ES256:
			return public.Curve == elliptic.P256()
		case jose.ES384:
			return public.Curve == elliptic.P384()
		case jose.ES512:
			return public.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		switch alg {
		case jose.EdDSA, jose.Ed25519:
			return true
		}
	case *mldsa.PublicKey:
		// RFC 9964 Section 5.
		return public.Parameters().String() == string(alg)
	}

	return false
}

// IsKeyUsableWithKeyAlgorithm returns true if the type and the curve or parameter set of the public key are those which
// the asymmetric JWE key management algorithm uses.
func IsKeyUsableWithKeyAlgorithm(key any, alg jose.KeyAlgorithm) (usable bool) {
	// ASVS v5.0.0-11.3.2, v5.0.0-11.6.2: Key exchange has secure parameters. The type and curve of a key must be those
	// of the algorithm.
	switch public := key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case jose.RSA1_5, jose.RSA_OAEP, jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512:
			return true
		}
	case *ecdsa.PublicKey:
		switch alg {
		case jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW:
			return true
		case jose.HPKE_0, jose.HPKE_7, jose.HPKE_0_KE, jose.HPKE_7_KE:
			return public.Curve == elliptic.P256()
		case jose.HPKE_1, jose.HPKE_1_KE:
			return public.Curve == elliptic.P384()
		case jose.HPKE_2, jose.HPKE_2_KE:
			return public.Curve == elliptic.P521()
		}
	case *ecdh.PublicKey:
		switch alg {
		case jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW, jose.HPKE_3, jose.HPKE_4, jose.HPKE_3_KE:
			return public.Curve() == ecdh.X25519()
		}
	case hpke.PublicKey:
		kem, ok := hpkePostQuantumKEMs[alg]

		return ok && public.KEM().ID() == kem.ID()
	}

	return false
}

// NewClientSecretJWKFromClient returns a client secret based JWK from a client. OpenID Connect Core 1.0 Sections 10.1 and
// 10.2 state symmetric signatures and symmetric encryption MUST NOT be used by public clients, so there is no such JWK
// for one.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#Signing
// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
func NewClientSecretJWKFromClient(ctx context.Context, client BaseClient, kid, alg, enc, use string) (jwk *jose.JSONWebKey, err error) {
	var (
		secret []byte
		ok     bool
	)

	// ASVS v5.0.0-9.1.2: Symmetric keys are only for a client which can keep them. A public client has no usable
	// secret.
	if client.IsPublic() {
		return nil, &JWKLookupError{Description: descriptionPublicClientSymmetric}
	}

	if secret, ok, err = client.GetClientSecretPlainText(); err != nil {
		return nil, &JWKLookupError{Description: fmt.Sprintf("The client returned an error while trying to retrieve the plaintext client secret. %s", err.Error())}
	}

	if !ok {
		return nil, &JWKLookupError{Description: "The client is not configured with a client secret"}
	}

	// ASVS v5.0.0-13.3.4: Secrets expire. An expired client secret is not used as a key.
	if isClientSecretExpired(client) {
		return nil, &JWKLookupError{Description: "The client secret has expired"}
	}

	return NewClientSecretJWK(ctx, secret, kid, alg, enc, use)
}

// NewClientSecretJWK returns a client secret based JWK from a client secret value.
//
// The MAC key for a symmetric signature is the octets of the client_secret with no derivation applied, and the secret
// must carry at least the octets the algorithm's MAC key needs. The symmetric encryption key is the left-most bits of
// a truncated SHA-2 hash of the client_secret, and the secret must carry at least the octets of that key.
//
// See: https://www.rfc-editor.org/rfc/rfc7518#section-8.8
// See: https://openid.net/specs/openid-connect-core-1_0.html#Signing
// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
// See: https://openid.net/specs/openid-connect-core-1_0.html#SymmetricKeyEntropy
//
//nolint:gocyclo
func NewClientSecretJWK(ctx context.Context, secret []byte, kid, alg, enc, use string) (jwk *jose.JSONWebKey, err error) {
	if len(secret) == 0 {
		return nil, &JWKLookupError{Description: "The client is not configured with a client secret that can be used for symmetric algorithms"}
	}

	switch use {
	case JSONWebTokenUseSignature:
		var octets int

		switch jose.SignatureAlgorithm(alg) {
		case jose.HS256:
			octets = 32
		case jose.HS384:
			octets = 48
		case jose.HS512:
			octets = 64
		default:
			return nil, &JWKLookupError{Description: fmt.Sprintf("Unsupported algorithm '%s'", alg)}
		}

		// ASVS v5.0.0-11.2.3: Keys provide at least 128 bits of security. A MAC key is at least as long as the output
		// of its hash function.
		if len(secret) < octets {
			return nil, &JWKLookupError{Description: fmt.Sprintf("The client secret is %d octets long but the '%s' algorithm requires a MAC key of at least %d octets", len(secret), alg, octets)}
		}

		return &jose.JSONWebKey{
			Key:       secret,
			KeyID:     kid,
			Algorithm: alg,
			Use:       use,
		}, nil
	case JSONWebTokenUseEncryption:
		var (
			hasher hash.Hash
			bits   int
		)

		keyAlg := jose.KeyAlgorithm(alg)

		// ASVS v5.0.0-11.4.1: Only approved hash functions are used. The key is a SHA-2 hash of the secret without key
		// stretching, as OpenID Connect Core Section 10.2 requires for a client secret, which is not a password.
		switch keyAlg {
		case jose.A128KW, jose.A128GCMKW, jose.A192KW, jose.A192GCMKW, jose.A256KW, jose.A256GCMKW, jose.PBES2_HS256_A128KW:
			hasher = sha256.New()
		case jose.PBES2_HS384_A192KW:
			hasher = sha512.New384()
		case jose.PBES2_HS512_A256KW:
			hasher = sha512.New()
		case jose.DIRECT:
		default:
			return nil, &JWKLookupError{Description: fmt.Sprintf("Unsupported algorithm '%s'", alg)}
		}

		switch keyAlg {
		case jose.A128KW, jose.A128GCMKW, jose.PBES2_HS256_A128KW:
			bits = aes.BlockSize
		case jose.A192KW, jose.A192GCMKW, jose.PBES2_HS384_A192KW:
			bits = aes.BlockSize * 1.5
		case jose.A256KW, jose.A256GCMKW, jose.PBES2_HS512_A256KW:
			bits = aes.BlockSize * 2
		default:
			switch jose.ContentEncryption(enc) {
			case jose.A128CBC_HS256, "":
				bits = aes.BlockSize * 2
			case jose.A192CBC_HS384:
				bits = aes.BlockSize * 3
			case jose.A256CBC_HS512:
				bits = aes.BlockSize * 4
			case jose.A128GCM:
				bits = aes.BlockSize
			case jose.A192GCM:
				bits = aes.BlockSize * 1.5
			case jose.A256GCM:
				bits = aes.BlockSize * 2
			default:
				return nil, &JWKLookupError{Description: fmt.Sprintf("Unsupported content encryption for the direct key algorithm '%s'", enc)}
			}

			// OpenID Connect Core 1.0 Section 10.2: SHA-256 for keys of 256 or fewer bits, SHA-384 for 257-384 bits and
			// SHA-512 for 385-512 bits.
			switch {
			case bits <= sha256.Size:
				hasher = sha256.New()
			case bits <= sha512.Size384:
				hasher = sha512.New384()
			default:
				hasher = sha512.New()
			}
		}

		// RFC 7518 Section 8.8: a password is ideally at least as long as the derived key.
		// ASVS v5.0.0-11.2.3: Keys provide at least 128 bits of security. The secret is at least as long as the key
		// derived from it.
		if len(secret) < bits {
			return nil, &JWKLookupError{Description: fmt.Sprintf("The client secret is %d octets long but the '%s' algorithm requires a client secret of at least %d octets to derive its key", len(secret), alg, bits)}
		}

		if _, err = hasher.Write(secret); err != nil {
			return nil, &JWKLookupError{Description: fmt.Sprintf("Unable to derive key from hashing the client secret. %s", err.Error())}
		}

		return &jose.JSONWebKey{
			Key:       hasher.Sum(nil)[:bits],
			KeyID:     kid,
			Algorithm: alg,
			Use:       use,
		}, nil
	default:
		return &jose.JSONWebKey{
			Key:       secret,
			KeyID:     kid,
			Algorithm: alg,
			Use:       use,
		}, nil
	}
}

// EncodeCompactSigned helps to encode a token using a signature backed compact encoding.
func EncodeCompactSigned(ctx context.Context, claims Claims, headers Mapper, key *jose.JSONWebKey) (tokenString string, signature string, err error) {
	token := New()

	if headers == nil {
		headers = &Headers{}
	}

	token.SetJWS(headers, claims, key.KeyID, jose.SignatureAlgorithm(key.Algorithm))

	return token.CompactSigned(key)
}

// EncodeNestedCompactEncrypted helps to encode a token using a signature backed compact encoding, then nests that within
// an encrypted compact encoded JWT.
func EncodeNestedCompactEncrypted(ctx context.Context, claims Claims, headers, headersJWE Mapper, keySig, keyEnc *jose.JSONWebKey, enc jose.ContentEncryption) (tokenString string, signature string, err error) {
	token := New()

	if headers == nil {
		headers = &Headers{}
	}

	if headersJWE == nil {
		headersJWE = &Headers{}
	}

	token.SetJWS(headers, claims, keySig.KeyID, jose.SignatureAlgorithm(keySig.Algorithm))
	token.SetJWE(headersJWE, keyEnc.KeyID, jose.KeyAlgorithm(keyEnc.Algorithm), enc, jose.NONE)

	return token.CompactEncrypted(keySig, keyEnc)
}

// EncodeCompactEncrypted encodes the claims as the plaintext of a compact serialized JWE without signing them. The
// signature return value is always empty.
//
// See: https://www.rfc-editor.org/rfc/rfc7519#section-7.1
func EncodeCompactEncrypted(_ context.Context, claims Claims, headersJWE Mapper, keyEnc *jose.JSONWebKey, enc jose.ContentEncryption) (tokenString string, signature string, err error) {
	var plaintext []byte

	if plaintext, err = json.Marshal(claims.ToMapClaims().ToMap()); err != nil {
		return "", "", &ValidationError{Errors: ValidationErrorClaimsInvalid, Inner: err}
	}

	header := map[jose.HeaderKey]any{
		JSONWebTokenHeaderType: JSONWebTokenTypeJWT,
	}

	if headersJWE != nil {
		for k, v := range headersJWE.ToMap() {
			if k == JSONWebTokenHeaderKeyIdentifier {
				continue
			}

			header[jose.HeaderKey(k)] = v
		}
	}

	var encrypter jose.Encrypter

	// ASVS v5.0.0-11.3.3: Encrypted data is authenticated. Every JWE content encryption is authenticated encryption.
	if encrypter, err = jose.NewEncrypter(enc, jose.Recipient{Algorithm: jose.KeyAlgorithm(keyEnc.Algorithm), Key: keyEnc}, &jose.EncrypterOptions{ExtraHeaders: header}); err != nil {
		return "", "", fmt.Errorf("error initializing jwt encrypter using key algorithm '%s' and content encryption '%s' and key id '%s': %w", keyEnc.Algorithm, enc, keyEnc.KeyID, errors.WithStack(err))
	}

	var token *jose.JSONWebEncryption

	if token, err = encrypter.Encrypt(plaintext); err != nil {
		return "", "", fmt.Errorf("error encrypting jwt using key algorithm '%s' and content encryption '%s' and key id '%s': %w", keyEnc.Algorithm, enc, keyEnc.KeyID, errors.WithStack(err))
	}

	if tokenString, err = token.CompactSerialize(); err != nil {
		return "", "", errors.WithStack(err)
	}

	return tokenString, "", nil
}

func getJWTSignature(tokenString string) (signature string, err error) {
	switch segments := strings.SplitN(tokenString, ".", 5); len(segments) {
	case 5:
		return "", errors.WithStack(errors.New("invalid token: the token is probably encrypted"))
	case 3:
		return segments[2], nil
	default:
		return "", errors.WithStack(fmt.Errorf("invalid token: the format is unknown"))
	}
}

func assign(a, b map[string]any) {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}

		a[k] = w
	}
}

func getPublicJWK(jwk *jose.JSONWebKey) jose.JSONWebKey {
	if jwk == nil {
		return jose.JSONWebKey{}
	}

	if _, ok := jwk.Key.([]byte); ok && IsSignedJWTClientSecretAlgStr(jwk.Algorithm) {
		return jose.JSONWebKey{
			KeyID:                       jwk.KeyID,
			Key:                         jwk.Key,
			Algorithm:                   jwk.Algorithm,
			Use:                         jwk.Use,
			Certificates:                jwk.Certificates,
			CertificatesURL:             jwk.CertificatesURL,
			CertificateThumbprintSHA1:   jwk.CertificateThumbprintSHA1,
			CertificateThumbprintSHA256: jwk.CertificateThumbprintSHA256,
		}
	}

	return jwk.Public()
}

// UnsafeParseSignedAny is a function that will attempt to parse any signed token without any verification process.
// It's unsafe for production and should only be used for tests.
func UnsafeParseSignedAny(tokenString string, dest any) (token *jwt.JSONWebToken, err error) {
	if token, err = jwt.ParseSigned(tokenString, slices.Concat(SignatureAlgorithmsNone, MLDSASignatureAlgorithms)); err != nil {
		return nil, err
	}

	if err = token.UnsafeClaimsWithoutVerification(dest); err != nil {
		return nil, err
	}

	return token, nil
}

func newError(message string, err error, more ...error) error {
	var format strings.Builder
	format.WriteString("%w")

	args := make([]any, 0, 2+len(more))
	args = append(args, err)

	if message != "" {
		format.WriteString(": %s")

		args = append(args, message)
	}

	for _, e := range more {
		format.WriteString(": %w")

		args = append(args, e)
	}

	return fmt.Errorf(format.String(), args...)
}

func toMap(obj any) (result map[string]any) {
	result = map[string]any{}

	if obj == nil {
		return result
	}

	v := reflect.TypeOf(obj)

	reflectValue := reflect.ValueOf(obj)
	reflectValue = reflect.Indirect(reflectValue)

	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}

	for i := range v.NumField() {
		tag, opts := parseTag(v.Field(i).Tag.Get("json"))

		field := reflectValue.Field(i).Interface()
		if tag != "" && tag != "-" {
			if opts.Contains("omitempty") && isEmptyValue(reflect.ValueOf(field)) {
				continue
			}

			if v.Field(i).Type.Kind() == reflect.Struct {
				result[tag] = toMap(field)
			} else {
				result[tag] = field
			}
		}
	}

	return result
}

type tagOptionsJSON string

func parseTag(tag string) (string, tagOptionsJSON) {
	tag, opt, _ := strings.Cut(tag, ",")
	return tag, tagOptionsJSON(opt)
}

func (o tagOptionsJSON) Contains(optionName string) bool {
	for name := range strings.SplitSeq(string(o), ",") {
		if name != "" && name == optionName {
			return true
		}
	}

	return false
}

func isEmptyValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.Interface, reflect.Pointer:
		return v.IsZero()
	default:
		return false
	}
}

// ThumbprintJWK computes the RFC 7638 JWK SHA-256 Thumbprint of the given key and returns it as a base64url
// (no padding) string, suitable for use as the RFC 9449 DPoP 'jkt' confirmation value.
func ThumbprintJWK(key *jose.JSONWebKey) (jkt string, err error) {
	if key == nil {
		return "", errors.New("jwk must not be nil")
	}

	var sum []byte

	if sum, err = key.Thumbprint(crypto.SHA256); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(sum), nil
}
