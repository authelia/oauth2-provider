// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/jwt"
)

func TestEncryptCompactJWKRoundTrip(t *testing.T) {
	testCases := []struct {
		name string
		alg  jose.KeyAlgorithm
		enc  jose.ContentEncryption
		rsa  bool
	}{
		{name: "ShouldRoundTripECDHESA128GCM", alg: jose.ECDH_ES, enc: jose.A128GCM},
		{name: "ShouldRoundTripECDHESA256GCM", alg: jose.ECDH_ES, enc: jose.A256GCM},
		{name: "ShouldRoundTripECDHESA128KW", alg: jose.ECDH_ES_A128KW, enc: jose.A128GCM},
		{name: "ShouldRoundTripECDHESA256KW", alg: jose.ECDH_ES_A256KW, enc: jose.A256GCM},
		{name: "ShouldRoundTripRSAOAEP256", alg: jose.RSA_OAEP_256, enc: jose.A128GCM, rsa: true},
		{name: "ShouldRoundTripRSAOAEP384", alg: jose.RSA_OAEP_384, enc: jose.A128GCM, rsa: true},
		{name: "ShouldRoundTripRSAOAEP512", alg: jose.RSA_OAEP_512, enc: jose.A128GCM, rsa: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			private := testEncryptJWKPrivate(t, "key-1", tc.alg, tc.rsa)
			public := private.Public()

			token, err := jwt.EncryptCompactJWK([]byte(`{"credential_configuration_id":"pid"}`), &public, tc.enc)
			require.NoError(t, err)

			header, plaintext, err := jwt.DecryptCompactJSON(token, []jose.JSONWebKey{*private}, []jose.KeyAlgorithm{tc.alg}, []jose.ContentEncryption{tc.enc})
			require.NoError(t, err)

			raw := testEncryptJWKHeader(t, token)

			assert.Equal(t, `{"credential_configuration_id":"pid"}`, string(plaintext))
			assert.Equal(t, "key-1", header.KeyID)
			assert.Equal(t, string(tc.alg), header.Algorithm)
			assert.Equal(t, "key-1", raw["kid"])
			assert.Equal(t, string(tc.alg), raw["alg"])
			assert.Equal(t, string(tc.enc), raw["enc"])
			assert.NotContains(t, raw, "typ")
			assert.NotContains(t, raw, "cty")
			assert.NotContains(t, raw, "zip")
		})
	}
}

func TestEncryptCompactJWKWithoutKeyID(t *testing.T) {
	private := testEncryptJWKPrivate(t, "", jose.ECDH_ES, false)
	public := private.Public()

	token, err := jwt.EncryptCompactJWK([]byte(`{}`), &public, jose.A128GCM)
	require.NoError(t, err)

	assert.NotContains(t, testEncryptJWKHeader(t, token), "kid")
}

func TestEncryptCompactJWKErrors(t *testing.T) {
	private := testEncryptJWKPrivate(t, "key-1", jose.ECDH_ES, false)
	public := private.Public()
	public.Algorithm = ""

	_, errNil := jwt.EncryptCompactJWK([]byte(`{}`), nil, jose.A128GCM)
	_, errAlg := jwt.EncryptCompactJWK([]byte(`{}`), &public, jose.A128GCM)

	assert.EqualError(t, errNil, "the JWE recipient key is nil")
	assert.EqualError(t, errAlg, "the JWE recipient key has no 'alg'")
}

func TestEncryptCompactJWKUnsuitableKey(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(key *jose.JSONWebKey)
	}{
		{"ShouldRefuseUseSig", func(key *jose.JSONWebKey) { key.Use = "sig" }},
		{"ShouldRefuseKeyOpsVerify", func(key *jose.JSONWebKey) { key.Use, key.KeyOps = "", []string{"verify"} }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			public := testEncryptJWKPrivate(t, "key-1", jose.ECDH_ES, false).Public()
			tc.mutate(&public)

			token, err := jwt.EncryptCompactJWK([]byte(`{}`), &public, jose.A128GCM)

			assert.Empty(t, token)
			assert.ErrorIs(t, err, jose.ErrUnsuitableKey)
		})
	}
}

func TestDecryptCompactJSONSharedKeyID(t *testing.T) {
	rsaKey := testEncryptJWKPrivate(t, "key-1", jose.RSA_OAEP_256, true)
	ecKey := testEncryptJWKPrivate(t, "key-1", jose.ECDH_ES, false)

	token := testEncryptJWKCompact(t, ecKey, "key-1", []byte(`{"a":1}`), nil)

	header, plaintext, err := jwt.DecryptCompactJSON(token, []jose.JSONWebKey{*rsaKey, *ecKey}, []jose.KeyAlgorithm{jose.ECDH_ES, jose.RSA_OAEP_256}, []jose.ContentEncryption{jose.A128GCM})

	require.NoError(t, err)
	assert.Equal(t, string(jose.ECDH_ES), header.Algorithm)
	assert.JSONEq(t, `{"a":1}`, string(plaintext))
}

func TestDecryptCompactJSONRefused(t *testing.T) {
	private := testEncryptJWKPrivate(t, "key-1", jose.ECDH_ES, false)
	other := testEncryptJWKPrivate(t, "key-2", jose.ECDH_ES, false)
	wrapped := *private
	wrapped.Algorithm = string(jose.ECDH_ES_A128KW)
	signing := *private
	signing.Use = "sig"
	verifying := *private
	verifying.Use, verifying.KeyOps = "", []string{"sign", "verify"}

	algs := []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW}
	encs := []jose.ContentEncryption{jose.A128GCM}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: testEncryptJWKPrivate(t, "sig", "", false).Key}, nil)
	require.NoError(t, err)

	jws, err := signer.Sign([]byte(`{"a":1}`))
	require.NoError(t, err)

	nested, err := jws.CompactSerialize()
	require.NoError(t, err)

	testCases := []struct {
		name     string
		token    string
		keys     []jose.JSONWebKey
		algs     []jose.KeyAlgorithm
		expected string
	}{
		{
			name:     "ShouldRefuseCompression",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{"a":1}`), &jose.EncrypterOptions{Compression: jose.DEFLATE}),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE uses compression which is not supported",
		},
		{
			name:     "ShouldRefuseNestedJWS",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(nested), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE plaintext is not a JSON object",
		},
		{
			name:     "ShouldRefuseJSONArray",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`[1]`), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE plaintext is not a JSON object",
		},
		{
			name:     "ShouldRefuseInvalidJSON",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{"a":`), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE plaintext is not a JSON object",
		},
		{
			name:     "ShouldRefuseUnknownKeyID",
			token:    testEncryptJWKCompact(t, private, "key-3", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{*private, *other},
			algs:     algs,
			expected: "the JWE 'kid' 'key-3' matches no decryption key",
		},
		{
			name:     "ShouldRefuseMissingKeyID",
			token:    testEncryptJWKCompact(t, private, "", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE has no 'kid'",
		},
		{
			name:     "ShouldRefuseAlgorithmMismatch",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{wrapped},
			algs:     algs,
			expected: "the JWE 'alg' 'ECDH-ES' is not the 'alg' 'ECDH-ES+A128KW' of the decryption key 'key-1'",
		},
		{
			name:     "ShouldRefuseAlgorithmNotPermitted",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     []jose.KeyAlgorithm{jose.ECDH_ES_A128KW},
			expected: "the JWE could not be parsed: go-jose/go-jose: recipient 0: unexpected key algorithm \"ECDH-ES\"; expected [\"ECDH-ES+A128KW\"]",
		},
		{
			name:     "ShouldRefuseWrongKey",
			token:    testEncryptJWKCompact(t, other, "key-1", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE could not be decrypted: go-jose/go-jose: error in cryptographic primitive",
		},
		{
			name:     "ShouldRefuseUseSig",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{signing},
			algs:     algs,
			expected: "the JWE could not be decrypted: go-jose/go-jose: key use or algorithm does not permit the operation",
		},
		{
			name:     "ShouldRefuseKeyOpsWithoutDeriveKey",
			token:    testEncryptJWKCompact(t, private, "key-1", []byte(`{}`), nil),
			keys:     []jose.JSONWebKey{verifying},
			algs:     algs,
			expected: "the JWE could not be decrypted: go-jose/go-jose: key use or algorithm does not permit the operation",
		},
		{
			name:     "ShouldRefuseMalformed",
			token:    "a.b.c",
			keys:     []jose.JSONWebKey{*private},
			algs:     algs,
			expected: "the JWE could not be parsed: go-jose/go-jose: compact JWE format must have five parts",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, plaintext, err := jwt.DecryptCompactJSON(tc.token, tc.keys, tc.algs, encs)

			assert.Nil(t, plaintext)
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func testEncryptJWKPrivate(t *testing.T, kid string, alg jose.KeyAlgorithm, useRSA bool) *jose.JSONWebKey {
	t.Helper()

	if useRSA {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		return &jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(alg), Use: "enc"}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return &jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(alg), Use: "enc"}
}

func testEncryptJWKCompact(t *testing.T, private *jose.JSONWebKey, kid string, plaintext []byte, opts *jose.EncrypterOptions) string {
	t.Helper()

	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: private.Public().Key, KeyID: kid}, opts)
	require.NoError(t, err)

	object, err := encrypter.Encrypt(plaintext)
	require.NoError(t, err)

	token, err := object.CompactSerialize()
	require.NoError(t, err)

	return token
}

func testEncryptJWKHeader(t *testing.T, token string) map[string]any {
	t.Helper()

	segment, _, _ := strings.Cut(token, ".")

	data, err := base64.RawURLEncoding.DecodeString(segment)
	require.NoError(t, err)

	header := map[string]any{}

	require.NoError(t, json.Unmarshal(data, &header))

	return header
}
