// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
)

func TestValidateCredentialIssuerConfigEncryption(t *testing.T) {
	ec := testEncryptionKey(t, "enc-1", jose.ECDH_ES)
	ecWrapped := testEncryptionKey(t, "enc-2", jose.ECDH_ES_A256KW)
	rsaKey := testEncryptionRSAKey(t, "enc-rsa", 2048)
	rsaSmall := testEncryptionRSAKey(t, "enc-rsa-small", 1024)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name       string
		encryption *CredentialEncryptionConfig
		expected   string
	}{
		{
			name:       "ShouldPassDefaults",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{ec}},
		},
		{
			name: "ShouldPassOptIn",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{ec, ecWrapped, rsaKey},
				AlgValues: []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A256KW, jose.RSA_OAEP_256, jose.ECDH_ES_A128KW},
				EncValues: []jose.ContentEncryption{jose.A256GCM},
			},
		},
		{
			name:       "ShouldPassX25519",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionX25519Key(t, "enc-x25519")}},
		},
		{
			name: "ShouldPassRSAOAEP384",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(rsaKey, string(jose.RSA_OAEP_384))},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_384},
			},
		},
		{
			name: "ShouldPassRSAOAEP512",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(rsaKey, string(jose.RSA_OAEP_512))},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_512},
			},
		},
		{
			name:       "ShouldPassEmptyUse",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionWithUse(ec, "")}},
		},
		{
			name:       "ShouldFailNoKeys",
			encryption: &CredentialEncryptionConfig{},
			expected:   "The Credential Issuer encryption has no keys.",
		},
		{
			name:       "ShouldFailNoKeyID",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionWithKeyID(ec, "")}},
			expected:   "The Credential Issuer encryption key at index 0 has no 'kid'.",
		},
		{
			name:       "ShouldFailDuplicateKeyID",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{ec, testEncryptionWithKeyID(testEncryptionKey(t, "x", jose.ECDH_ES), "enc-1")}},
			expected:   "The Credential Issuer encryption key 'enc-1' is defined more than once.",
		},
		{
			name:       "ShouldFailNoAlgorithm",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionWithAlgorithm(ec, "")}},
			expected:   "The Credential Issuer encryption key 'enc-1' has no 'alg'.",
		},
		{
			name:       "ShouldFailSigningUse",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionWithUse(ec, "sig")}},
			expected:   "The Credential Issuer encryption key 'enc-1' has the 'use' 'sig' which is not 'enc'.",
		},
		{
			name:       "ShouldFailPublicKey",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{ec.Public()}},
			expected:   "The Credential Issuer encryption key 'enc-1' is not an EC, X25519, RSA or HPKE private key.",
		},
		{
			name:       "ShouldFailSymmetricKey",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{{Key: make([]byte, 32), KeyID: "sym", Algorithm: string(jose.ECDH_ES)}}},
			expected:   "The Credential Issuer encryption key 'sym' is not an EC, X25519, RSA or HPKE private key.",
		},
		{
			name: "ShouldPassHPKE",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(ec, string(jose.HPKE_7_KE)), testEncryptionPostQuantumKey(t, "enc-pq")},
				AlgValues: []jose.KeyAlgorithm{jose.HPKE_7_KE, jose.HPKE_9_KE},
			},
		},
		{
			name:       "ShouldFailHPKENotListed",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionPostQuantumKey(t, "enc-pq")}},
			expected:   "The Credential Issuer encryption key 'enc-pq' has the 'alg' 'HPKE-9-KE' which is not an encryption algorithm of the Credential Issuer.",
		},
		{
			name: "ShouldFailHPKEForAnotherKey",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(ec, string(jose.HPKE_9_KE))},
				AlgValues: []jose.KeyAlgorithm{jose.HPKE_9_KE},
			},
			expected: "The Credential Issuer encryption key 'enc-1' is not suitable for the 'alg' 'HPKE-9-KE'.",
		},
		{
			name: "ShouldFailIntegratedEncryption",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(ec, string(jose.HPKE_0))},
				AlgValues: []jose.KeyAlgorithm{jose.HPKE_0},
			},
			expected: "The Credential Issuer encryption algorithm 'HPKE-0' is not permitted.",
		},
		{
			name:       "ShouldFailNilECKey",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{{Key: (*ecdsa.PrivateKey)(nil), KeyID: "nil-ec", Algorithm: string(jose.ECDH_ES)}}},
			expected:   "The Credential Issuer encryption key 'nil-ec' is not an EC, X25519, RSA or HPKE private key.",
		},
		{
			name:       "ShouldFailNilX25519Key",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{{Key: (*ecdh.PrivateKey)(nil), KeyID: "nil-x25519", Algorithm: string(jose.ECDH_ES)}}},
			expected:   "The Credential Issuer encryption key 'nil-x25519' is not an EC, X25519, RSA or HPKE private key.",
		},
		{
			name:       "ShouldFailNilRSAKey",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{{Key: (*rsa.PrivateKey)(nil), KeyID: "nil-rsa", Algorithm: string(jose.RSA_OAEP_256)}}},
			expected:   "The Credential Issuer encryption key 'nil-rsa' is not an EC, X25519, RSA or HPKE private key.",
		},
		{
			name:       "ShouldFailCurve",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{{Key: p384, KeyID: "p384", Algorithm: string(jose.ECDH_ES), Use: "enc"}}},
			expected:   "The Credential Issuer encryption key 'p384' is not suitable for the 'alg' 'ECDH-ES'.",
		},
		{
			name: "ShouldFailRSASize",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{rsaSmall},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_256},
			},
			expected: "The Credential Issuer encryption key 'enc-rsa-small' is not suitable for the 'alg' 'RSA-OAEP-256'.",
		},
		{
			name: "ShouldFailRSASizeOAEP384",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(rsaSmall, string(jose.RSA_OAEP_384))},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_384},
			},
			expected: "The Credential Issuer encryption key 'enc-rsa-small' is not suitable for the 'alg' 'RSA-OAEP-384'.",
		},
		{
			name: "ShouldFailRSASizeOAEP512",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(rsaSmall, string(jose.RSA_OAEP_512))},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_512},
			},
			expected: "The Credential Issuer encryption key 'enc-rsa-small' is not suitable for the 'alg' 'RSA-OAEP-512'.",
		},
		{
			name: "ShouldFailRSAForECDH",
			encryption: &CredentialEncryptionConfig{
				Keys: []jose.JSONWebKey{testEncryptionWithAlgorithm(rsaKey, string(jose.ECDH_ES))},
			},
			expected: "The Credential Issuer encryption key 'enc-rsa' is not suitable for the 'alg' 'ECDH-ES'.",
		},
		{
			name: "ShouldFailX25519ForRSA",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{testEncryptionWithAlgorithm(testEncryptionX25519Key(t, "enc-x25519"), string(jose.RSA_OAEP_256))},
				AlgValues: []jose.KeyAlgorithm{jose.RSA_OAEP_256},
			},
			expected: "The Credential Issuer encryption key 'enc-x25519' is not suitable for the 'alg' 'RSA-OAEP-256'.",
		},
		{
			name:       "ShouldFailKeyAlgorithmNotListed",
			encryption: &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{ecWrapped}},
			expected:   "The Credential Issuer encryption key 'enc-2' has the 'alg' 'ECDH-ES+A256KW' which is not an encryption algorithm of the Credential Issuer.",
		},
		{
			name: "ShouldFailRSA15",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{ec},
				AlgValues: []jose.KeyAlgorithm{jose.ECDH_ES, jose.RSA1_5},
			},
			expected: "The Credential Issuer encryption algorithm 'RSA1_5' is not permitted.",
		},
		{
			name: "ShouldFailRSAOAEP",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{ec},
				AlgValues: []jose.KeyAlgorithm{jose.ECDH_ES, jose.RSA_OAEP},
			},
			expected: "The Credential Issuer encryption algorithm 'RSA-OAEP' is not permitted.",
		},
		{
			name: "ShouldFailCBC",
			encryption: &CredentialEncryptionConfig{
				Keys:      []jose.JSONWebKey{ec},
				EncValues: []jose.ContentEncryption{jose.A128CBC_HS256},
			},
			expected: "The Credential Issuer content encryption algorithm 'A128CBC-HS256' is not permitted.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := testCredentialIssuerConfig()
			config.Encryption = tc.encryption

			err := ValidateCredentialIssuerConfig(testCredentialIssuer, config)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrServerError)
				assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).DebugField)
			}
		})
	}
}

func TestNewCredentialIssuerMetadataEncryption(t *testing.T) {
	testCases := []struct {
		name               string
		encryption         *CredentialEncryptionConfig
		requestAlg         string
		responseAlgs       []any
		encs               []any
		requestRequired    bool
		responseRequired   bool
		expectedAdvertised bool
	}{
		{
			name:               "ShouldAdvertiseDefaults",
			encryption:         &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionKey(t, "enc-1", jose.ECDH_ES)}},
			requestAlg:         "ECDH-ES",
			responseAlgs:       []any{"ECDH-ES"},
			encs:               []any{"A128GCM", "A256GCM"},
			expectedAdvertised: true,
		},
		{
			name: "ShouldAdvertiseRequestRequired",
			encryption: &CredentialEncryptionConfig{
				Keys:            []jose.JSONWebKey{testEncryptionRSAKey(t, "enc-1", 2048)},
				AlgValues:       []jose.KeyAlgorithm{jose.RSA_OAEP_256, jose.ECDH_ES},
				EncValues:       []jose.ContentEncryption{jose.A256GCM},
				RequestRequired: true,
			},
			requestAlg:         "RSA-OAEP-256",
			responseAlgs:       []any{"RSA-OAEP-256", "ECDH-ES"},
			encs:               []any{"A256GCM"},
			requestRequired:    true,
			expectedAdvertised: true,
		},
		{
			name: "ShouldRequireRequestEncryptionWithResponseEncryption",
			encryption: &CredentialEncryptionConfig{
				Keys:             []jose.JSONWebKey{testEncryptionKey(t, "enc-1", jose.ECDH_ES)},
				ResponseRequired: true,
			},
			requestAlg:         "ECDH-ES",
			responseAlgs:       []any{"ECDH-ES"},
			encs:               []any{"A128GCM", "A256GCM"},
			requestRequired:    true,
			responseRequired:   true,
			expectedAdvertised: true,
		},
		{
			name: "ShouldNotAdvertiseWhenNotConfigured",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := testCredentialIssuerConfig()
			config.Encryption = tc.encryption

			provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

			metadata, err := provider.NewCredentialIssuerMetadata(t.Context())
			require.NoError(t, err)

			data, err := json.Marshal(metadata)
			require.NoError(t, err)

			decoded := map[string]any{}

			require.NoError(t, json.Unmarshal(data, &decoded))

			if !tc.expectedAdvertised {
				assert.NotContains(t, decoded, "credential_request_encryption")
				assert.NotContains(t, decoded, "credential_response_encryption")

				return
			}

			request, ok := decoded["credential_request_encryption"].(map[string]any)
			require.True(t, ok, string(data))

			response, ok := decoded["credential_response_encryption"].(map[string]any)
			require.True(t, ok, string(data))

			jwks, ok := request["jwks"].(map[string]any)
			require.True(t, ok)

			keys, ok := jwks["keys"].([]any)
			require.True(t, ok)
			require.Len(t, keys, 1)

			key, ok := keys[0].(map[string]any)
			require.True(t, ok)

			assert.Equal(t, "enc-1", key["kid"])
			assert.Equal(t, tc.requestAlg, key["alg"])
			assert.Equal(t, "enc", key["use"])

			for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
				assert.NotContains(t, key, member)
			}

			assert.Equal(t, tc.encs, request["enc_values_supported"])
			assert.Equal(t, tc.requestRequired, request["encryption_required"])
			assert.NotContains(t, request, "zip_values_supported")
			assert.NotContains(t, request, "alg_values_supported")
			assert.Equal(t, tc.responseAlgs, response["alg_values_supported"])
			assert.Equal(t, tc.encs, response["enc_values_supported"])
			assert.Equal(t, tc.responseRequired, response["encryption_required"])
			assert.NotContains(t, response, "zip_values_supported")
		})
	}
}

func TestNewCredentialIssuerMetadataEncryptionPublicKey(t *testing.T) {
	key := testEncryptionKey(t, "enc-1", jose.ECDH_ES)

	config := testCredentialIssuerConfig()
	config.Encryption = &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{key.Public()}}

	provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

	metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

	assert.Nil(t, metadata)
	require.ErrorIs(t, err, ErrServerError)
	assert.Equal(t, "The Credential Issuer encryption key 'enc-1' is not an EC, X25519, RSA or HPKE private key.", ErrorToRFC6749Error(err).DebugField)
}

func testEncryptionKey(t *testing.T, kid string, alg jose.KeyAlgorithm) jose.JSONWebKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(alg), Use: "enc"}
}

func testEncryptionX25519Key(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(jose.ECDH_ES), Use: "enc"}
}

func testEncryptionPostQuantumKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()

	key, err := hpke.MLKEM768X25519().GenerateKey()
	require.NoError(t, err)

	return jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(jose.HPKE_9_KE), Use: "enc"}
}

func testEncryptionRSAKey(t *testing.T, kid string, bits int) jose.JSONWebKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(jose.RSA_OAEP_256), Use: "enc"}
}

func testEncryptionWithKeyID(key jose.JSONWebKey, kid string) jose.JSONWebKey {
	key.KeyID = kid

	return key
}

func testEncryptionWithAlgorithm(key jose.JSONWebKey, alg string) jose.JSONWebKey {
	key.Algorithm = alg

	return key
}

func testEncryptionWithUse(key jose.JSONWebKey, use string) jose.JSONWebKey {
	key.Use = use

	return key
}
