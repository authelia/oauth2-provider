// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialEncryptionConfig is the encryption configuration of the Credential Endpoint and the Deferred Credential
// Endpoint. Requests are decrypted with Keys, and responses are encrypted to the key the request supplies. Compression
// is not supported. Request and response encryption are always advertised together, as a request which asks for an
// encrypted response must itself be encrypted.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialEncryptionConfig struct {
	// Keys is the private keys requests are encrypted to, advertised without their private parts as
	// 'credential_request_encryption.jwks'. Required. Each must be an EC, X25519, RSA or HPKE private key with a unique 'kid',
	// an 'alg' listed in AlgValues and suited to the key, and a 'use' of 'enc' or none.
	Keys []jose.JSONWebKey

	// AlgValues is the JWE 'alg' values of the keys, and the values a request may choose for its response, advertised
	// as 'credential_response_encryption.alg_values_supported'. Defaults to 'ECDH-ES'; 'ECDH-ES+A128KW',
	// 'ECDH-ES+A256KW', 'RSA-OAEP-256', 'RSA-OAEP-384' and 'RSA-OAEP-512' are also permitted, and so are the algorithms
	// of jwt.HPKEEncryptionKeyAlgorithms and jwt.HPKEPostQuantumEncryptionKeyAlgorithms, which are experimental and
	// need no other setting.
	AlgValues []jose.KeyAlgorithm

	// EncValues is the JWE 'enc' values of requests and responses, advertised as 'enc_values_supported'. Defaults to
	// 'A128GCM' and 'A256GCM', the only permitted values.
	EncValues []jose.ContentEncryption

	// RequestRequired refuses a request which is not encrypted.
	RequestRequired bool

	// ResponseRequired refuses a request without 'credential_response_encryption', at both endpoints. As such a
	// request must be encrypted, request encryption is then advertised as required too.
	ResponseRequired bool
}

// CredentialResponseEncryption is the validated 'credential_response_encryption' parameter of a request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
type CredentialResponseEncryption struct {
	// JWK is the public key of the Wallet the response is encrypted to.
	JWK *jose.JSONWebKey

	// Enc is the JWE 'enc' value of the response.
	Enc jose.ContentEncryption
}

// CredentialResponseEncryptionRequester is implemented by a CredentialRequester which carries the encryption
// parameters of its response. WriteCredentialResponse encrypts the response when they are present.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
type CredentialResponseEncryptionRequester interface {
	// GetResponseEncryption returns the encryption parameters of the response, or nil when it is not encrypted.
	GetResponseEncryption() (encryption *CredentialResponseEncryption)
}

// CredentialRequestEncryptionMetadata is the 'credential_request_encryption' Credential Issuer metadata parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialRequestEncryptionMetadata struct {
	JWKS               jose.JSONWebKeySet `json:"jwks"`
	EncValuesSupported []string           `json:"enc_values_supported"`
	EncryptionRequired bool               `json:"encryption_required"`
}

// CredentialResponseEncryptionMetadata is the 'credential_response_encryption' Credential Issuer metadata parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialResponseEncryptionMetadata struct {
	AlgValuesSupported []string `json:"alg_values_supported"`
	EncValuesSupported []string `json:"enc_values_supported"`
	EncryptionRequired bool     `json:"encryption_required"`
}

func (c *CredentialEncryptionConfig) algValues() []jose.KeyAlgorithm {
	if len(c.AlgValues) == 0 {
		// ASVS v5.0.0-11.3.1, v5.0.0-11.6.2: Only approved key exchange may be used, without PKCS #1 v1.5 padding. The
		// default is ECDH-ES.
		return defaultCredentialEncryptionKeyAlgorithms
	}

	return c.AlgValues
}

func (c *CredentialEncryptionConfig) encValues() []jose.ContentEncryption {
	if len(c.EncValues) == 0 {
		// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: Only approved, authenticated ciphers may be used. The defaults are
		// AES-GCM.
		return defaultCredentialEncryptionContentEncryptions
	}

	return c.EncValues
}

// metadata returns the 'credential_request_encryption' and 'credential_response_encryption' metadata parameters, with
// only the public parts of the keys.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func (c *CredentialEncryptionConfig) metadata() (request *CredentialRequestEncryptionMetadata, response *CredentialResponseEncryptionMetadata) {
	encs := make([]string, len(c.encValues()))

	for i, enc := range c.encValues() {
		encs[i] = string(enc)
	}

	algs := make([]string, len(c.algValues()))

	for i, alg := range c.algValues() {
		algs[i] = string(alg)
	}

	request = &CredentialRequestEncryptionMetadata{
		JWKS:               jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(c.Keys))},
		EncValuesSupported: encs,
		EncryptionRequired: c.RequestRequired || c.ResponseRequired,
	}

	for i, key := range c.Keys {
		// ASVS v5.0.0-15.3.1: Only the required data may be returned. The metadata gets the public part of the key
		// alone.
		public := key.Public()

		request.JWKS.Keys[i] = jose.JSONWebKey{Key: public.Key, KeyID: key.KeyID, Algorithm: key.Algorithm, Use: key.Use}
	}

	return request, &CredentialResponseEncryptionMetadata{
		AlgValuesSupported: algs,
		EncValuesSupported: slices.Clone(encs),
		EncryptionRequired: c.ResponseRequired,
	}
}

func cloneCredentialEncryptionConfig(config *CredentialEncryptionConfig) *CredentialEncryptionConfig {
	if config == nil {
		return nil
	}

	clone := *config

	clone.Keys = slices.Clone(config.Keys)
	clone.AlgValues = slices.Clone(config.AlgValues)
	clone.EncValues = slices.Clone(config.EncValues)

	return &clone
}

func validateCredentialIssuerEncryption(config *CredentialIssuerConfig) (err error) {
	encryption := config.Encryption

	if encryption == nil {
		return nil
	}

	for _, alg := range encryption.algValues() {
		// ASVS v5.0.0-11.3.1, v5.0.0-11.6.2: Only approved algorithms may be configured. The allowlist does not have
		// RSA1_5.
		if !slices.Contains(credentialEncryptionKeyAlgorithms, alg) && !jwt.IsHPKEKeyEncryptionAlg(alg) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption algorithm '%s' is not permitted.", alg))
		}
	}

	for _, enc := range encryption.encValues() {
		// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: Only approved, authenticated ciphers may be configured. The allowlist has
		// AES-GCM alone.
		if !slices.Contains(credentialEncryptionContentEncryptions, enc) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer content encryption algorithm '%s' is not permitted.", enc))
		}
	}

	// OpenID4VCI 1.0 Section 12.2.4.
	if len(encryption.Keys) == 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer encryption has no keys."))
	}

	kids := make(map[string]struct{}, len(encryption.Keys))

	for i, key := range encryption.Keys {
		if err = validateCredentialEncryptionKey(encryption, i, key); err != nil {
			return err
		}

		if _, ok := kids[key.KeyID]; ok {
			return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' is defined more than once.", key.KeyID))
		}

		kids[key.KeyID] = struct{}{}
	}

	return nil
}

func validateCredentialEncryptionKey(encryption *CredentialEncryptionConfig, index int, key jose.JSONWebKey) (err error) {
	switch {
	case key.KeyID == "":
		// OpenID4VCI 1.0 Section 12.2.4.
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key at index %d has no 'kid'.", index))
	case key.Algorithm == "":
		// OpenID4VCI 1.0 Section 10.
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' has no 'alg'.", key.KeyID))
	case key.Use != "" && key.Use != consts.JSONWebTokenUseEncryption:
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' has the 'use' '%s' which is not 'enc'.", key.KeyID, key.Use))
	}

	var public any

	switch private := key.Key.(type) {
	case *ecdsa.PrivateKey:
		if private != nil {
			public = &private.PublicKey
		}
	case *ecdh.PrivateKey:
		if private != nil {
			public = private.PublicKey()
		}
	case *rsa.PrivateKey:
		if private != nil {
			public = &private.PublicKey
		}
	case hpke.PrivateKey:
		public = private.PublicKey()
	}

	if public == nil {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' is not an EC, X25519, RSA or HPKE private key.", key.KeyID))
	}

	alg := jose.KeyAlgorithm(key.Algorithm)

	switch {
	// ASVS v5.0.0-11.6.2: A key must have an algorithm of the configured allowlist.
	case !slices.Contains(encryption.algValues(), alg):
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' has the 'alg' '%s' which is not an encryption algorithm of the Credential Issuer.", key.KeyID, key.Algorithm))
	case !isCredentialEncryptionKeySuitable(public, alg):
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer encryption key '%s' is not suitable for the 'alg' '%s'.", key.KeyID, key.Algorithm))
	default:
		return nil
	}
}

// isCredentialEncryptionKeySuitable reports whether the public key suits the JWE 'alg': an EC P-256 or
// X25519 key for 'ECDH-ES' and its key wrapping variants, or an RSA key of at least 2048 bits for 'RSA-OAEP-256',
// 'RSA-OAEP-384' and 'RSA-OAEP-512', or the key an HPKE algorithm uses.
func isCredentialEncryptionKeySuitable(public any, alg jose.KeyAlgorithm) bool {
	if jwt.IsHPKEKeyEncryptionAlg(alg) {
		return jwt.IsKeyUsableWithKeyAlgorithm(public, alg) && isHPKEKeyContributory(public)
	}

	switch alg {
	case jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A256KW:
		switch key := public.(type) {
		case *ecdsa.PublicKey:
			// ASVS v5.0.0-11.2.3, v5.0.0-11.6.2: Cryptography must have 128 bits of security. Only the P-256 curve is
			// accepted for an elliptic curve key.
			return key != nil && key.Curve == elliptic.P256()
		case *ecdh.PublicKey:
			return key != nil && isX25519KeyContributory(key)
		default:
			return false
		}
	case jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512:
		key, ok := public.(*rsa.PublicKey)

		return ok && key != nil && key.N != nil && key.N.BitLen() >= credentialEncryptionRSAMinimumBits && key.N.BitLen() <= jwt.RSAMaximumKeySize
	default:
		return false
	}
}

// isX25519KeyContributory reports whether the key is an X25519 key which can agree on a secret. A public key of small
// order makes the shared secret all zeros whatever the private key is, so no response can be encrypted to it.
//
// See: https://www.rfc-editor.org/rfc/rfc7748#section-6.1
func isX25519KeyContributory(key *ecdh.PublicKey) bool {
	// ASVS v5.0.0-11.6.2: A key exchange must use secure parameters. Only the X25519 curve is accepted for this key
	// type.
	if key.Curve() != ecdh.X25519() {
		return false
	}

	private, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.6.2: A key exchange must use secure parameters. A key of small order, which gives a known shared
	// secret, is refused.
	_, err = private.ECDH(key)

	return err == nil
}

// isHPKEKeyContributory reports whether an HPKE sender can encapsulate a secret to the key, which it can not when the
// X25519 key, or the X25519 part of the key, is of small order.
//
// See: https://www.rfc-editor.org/rfc/rfc9180#section-7.1.4
func isHPKEKeyContributory(public any) bool {
	switch key := public.(type) {
	case *ecdh.PublicKey:
		return isX25519KeyContributory(key)
	case hpke.PublicKey:
		_, _, err := hpke.NewSender(key, hpke.SHAKE256(), hpke.AES256GCM(), nil)

		return err == nil
	default:
		return true
	}
}

// credentialRequestMembers returns the members of a request body, decrypting it first when it is a JWE, which it
// must be when CredentialEncryptionConfig.RequestRequired is set.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func credentialRequestMembers(encryption *CredentialEncryptionConfig, body []byte, encrypted bool, name string) (members map[string]json.RawMessage, err error) {
	switch {
	case encrypted:
		// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3, v5.0.0-11.2.5: Only allowlisted, authenticated encryption is accepted, and
		// every decryption failure gives the client the same hint.
		if _, body, err = jwt.DecryptCompactJSON(string(body), encryption.Keys, encryption.algValues(), encryption.encValues()); err != nil {
			return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("The encrypted request could not be decrypted.").WithWrap(err).WithDebugError(err))
		}
	case encryption != nil && encryption.RequestRequired:
		// OpenID4VCI 1.0 Section 10.
		return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("The request must be encrypted."))
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON must be parsed safely and consistently. Repeated members are
	// refused.
	if members, err = decodeCredentialRequestObject(body); err != nil {
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The %s must be a JSON object without repeated parameters.", name).WithWrap(err).WithDebugError(err))
	}

	return members, nil
}

// credentialResponseEncryption returns the validated 'credential_response_encryption' parameter of a request, or nil
// when the response is not encrypted. Its 'jwk' must be a public key with an 'alg' listed in
// CredentialEncryptionConfig.AlgValues which suits the key, its 'enc' must be listed in
// CredentialEncryptionConfig.EncValues, and 'zip' is refused.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.1
func credentialResponseEncryption(encryption *CredentialEncryptionConfig, members map[string]json.RawMessage, encrypted bool) (parameters *CredentialResponseEncryption, err error) {
	raw, ok := members[vciParameterCredentialResponseEncryption]

	switch {
	case encryption == nil:
		if ok {
			return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("Credential Response encryption is not supported."))
		}

		return nil, nil
	case !ok:
		// OpenID4VCI 1.0 Section 8.3.1.2.
		if encryption.ResponseRequired {
			return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("The 'credential_response_encryption' parameter is required."))
		}

		return nil, nil
	// ASVS v5.0.0-2.2.3: Combined parameters must be consistent. An encrypted response is only available to an
	// encrypted request.
	case !encrypted:
		// OpenID4VCI 1.0 Section 8.2.
		return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("A request with 'credential_response_encryption' must be encrypted."))
	}

	if parameters, err = parseCredentialResponseEncryption(encryption, raw); err != nil {
		return nil, errorsx.WithStack(ErrInvalidEncryptionParameters.WithHint("The 'credential_response_encryption' parameter is invalid.").WithWrap(err).WithDebugError(err))
	}

	return parameters, nil
}

func parseCredentialResponseEncryption(encryption *CredentialEncryptionConfig, raw json.RawMessage) (parameters *CredentialResponseEncryption, err error) {
	var members map[string]json.RawMessage

	if members, err = decodeCredentialRequestObject(raw); err != nil {
		return nil, errors.New("the parameter is not a JSON object without repeated members")
	}

	// OpenID4VCI 1.0 Section 8.2: compression is not supported.
	// ASVS v5.0.0-15.2.2: Costly work must be bounded. Compression is refused, so there is no decompression to exhaust
	// memory.
	if _, ok := members[vciParameterZip]; ok {
		return nil, errors.New("the 'zip' member is not supported")
	}

	var enc string

	// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. The enc member must be a string.
	if value, ok := members[vciParameterEnc]; !ok || !isJSONKind(value, '"') || json.Unmarshal(value, &enc) != nil {
		return nil, errors.New("the 'enc' member must be a string")
	}

	// ASVS v5.0.0-11.3.2: Only an approved cipher of the configured allowlist can be requested.
	if !slices.Contains(encryption.encValues(), jose.ContentEncryption(enc)) {
		return nil, errors.New("the 'enc' member '" + enc + "' is not supported")
	}

	value, ok := members[vciParameterJWK]
	if !ok {
		return nil, errors.New("the 'jwk' member is required")
	}

	var key *jose.JSONWebKey

	if key, err = parseCredentialResponseEncryptionJWK(encryption, value); err != nil {
		return nil, err
	}

	return &CredentialResponseEncryption{JWK: key, Enc: jose.ContentEncryption(enc)}, nil
}

// parseCredentialResponseEncryptionJWK returns the public key of the 'jwk' member, which must have an 'alg' listed in
// CredentialEncryptionConfig.AlgValues which suits the key. The 'kid' is optional, and the response JWE carries it only
// when the key has one. Private key material is refused before the key is parsed.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func parseCredentialResponseEncryptionJWK(encryption *CredentialEncryptionConfig, value json.RawMessage) (key *jose.JSONWebKey, err error) {
	var jwk map[string]json.RawMessage

	if jwk, err = decodeCredentialRequestObject(value); err != nil {
		return nil, errors.New("the 'jwk' member is not a JSON object without repeated members")
	}

	for _, name := range credentialEncryptionPrivateJWKMembers {
		// ASVS v5.0.0-15.3.1: Private key material must not be handled when it is not needed. A key with a private
		// member is refused.
		if _, ok := jwk[name]; ok {
			return nil, errors.New("the 'jwk' member carries the private member '" + name + "'")
		}
	}

	key = &jose.JSONWebKey{}

	if err = json.Unmarshal(value, key); err != nil {
		return nil, fmt.Errorf("the 'jwk' member is not a valid JWK: %w", err)
	}

	alg := jose.KeyAlgorithm(key.Algorithm)

	switch {
	// ASVS v5.0.0-11.6.2: A key exchange must use secure parameters. The key of the client must be a valid public key.
	case !key.IsPublic() || !key.Valid():
		return nil, errors.New("the 'jwk' member is not a valid public key")
	case key.Algorithm == "":
		// OpenID4VCI 1.0 Section 10.
		return nil, errors.New("the 'jwk' member has no 'alg'")
	case key.Use != "" && key.Use != consts.JSONWebTokenUseEncryption:
		return nil, errors.New("the 'jwk' member has the 'use' '" + key.Use + "' which is not 'enc'")
	// ASVS v5.0.0-11.6.2: Only an approved key exchange of the configured allowlist can be requested.
	case !slices.Contains(encryption.algValues(), alg):
		return nil, errors.New("the 'jwk' member 'alg' '" + key.Algorithm + "' is not supported")
	case !isCredentialEncryptionKeySuitable(key.Key, alg):
		return nil, errors.New("the 'jwk' member is not suitable for the 'alg' '" + key.Algorithm + "'")
	}

	return key, nil
}

// encryptCredentialResponse returns the response body encrypted to the key of the request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func encryptCredentialResponse(response *CredentialResponse, encryption *CredentialResponseEncryption) (body []byte, err error) {
	var plaintext []byte

	if plaintext, err = json.Marshal(response); err != nil {
		return nil, err
	}

	var token string

	// ASVS v5.0.0-11.3.3: Encrypted data must be protected against modification. The response is a JWE with
	// authenticated encryption.
	if token, err = jwt.EncryptCompactJWK(plaintext, encryption.JWK, encryption.Enc); err != nil {
		return nil, err
	}

	return []byte(token), nil
}
