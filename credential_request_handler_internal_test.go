// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestCredentialRequestConfigurationDerivedDetail(t *testing.T) {
	config := &CredentialIssuerConfig{
		Configurations: []*CredentialConfiguration{
			{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
			{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
		},
	}

	members := map[string]json.RawMessage{vciParameterCredentialIdentifier: json.RawMessage(`"mdl"`)}

	t.Run("ShouldRefuseADerivedDetailWithoutItsScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(true), members)

		rfc := ErrorToRFC6749Error(err)

		assert.Nil(t, configuration)
		assert.Empty(t, identifier)
		assert.Equal(t, ErrInsufficientScope.ErrorField, rfc.ErrorField)
		assert.Equal(t, "mdl_scope", rfc.ScopeField)
		assert.Equal(t, "The request requires higher privileges than provided by the Access Token. The credential used to authenticate the request is not granted the scope of the credential identifier.", rfc.GetDescription())
	})

	t.Run("ShouldAcceptADerivedDetailWithItsScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(true, "mdl_scope"), members)

		require.NoError(t, err)
		assert.Equal(t, "mdl", configuration.ID)
		assert.Equal(t, "mdl", identifier)
	})

	t.Run("ShouldAcceptAnExplicitDetailWithoutTheScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(false), members)

		require.NoError(t, err)
		assert.Equal(t, "mdl", configuration.ID)
		assert.Equal(t, "mdl", identifier)
	})
}

func TestCredentialRequestProofs(t *testing.T) {
	testCases := []struct {
		name     string
		raw      string
		limit    int
		expected *CredentialProofs
	}{
		{
			name:     "ShouldParseJWTProofs",
			raw:      `{"jwt":["a","b"]}`,
			limit:    2,
			expected: &CredentialProofs{Type: CredentialProofTypeJWT, Values: []string{"a", "b"}},
		},
		{
			name:     "ShouldParseAnAttestation",
			raw:      `{"attestation":["a"]}`,
			limit:    1,
			expected: &CredentialProofs{Type: CredentialProofTypeAttestation, Values: []string{"a"}},
		},
		{
			name:  "ShouldRefuseTwoAttestations",
			raw:   `{"attestation":["a","b"]}`,
			limit: 3,
		},
		{
			name:  "ShouldRefuseNoAttestation",
			raw:   `{"attestation":[]}`,
			limit: 3,
		},
		{
			name:  "ShouldRefuseTwoProofTypes",
			raw:   `{"jwt":["a"],"attestation":["b"]}`,
			limit: 3,
		},
		{
			name:  "ShouldRefuseAnUnknownProofType",
			raw:   `{"di_vp":["a"]}`,
			limit: 3,
		},
		{
			name:  "ShouldRefuseMoreJWTProofsThanTheLimit",
			raw:   `{"jwt":["a","b"]}`,
			limit: 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			proofs, err := credentialRequestProofs(json.RawMessage(tc.raw), tc.limit)

			if tc.expected == nil {
				assert.Nil(t, proofs)
				assert.Equal(t, ErrInvalidCredentialRequest.ErrorField, ErrorToRFC6749Error(err).ErrorField)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, proofs)
		})
	}
}

func TestCredentialRequestHolderKeys_BatchCut(t *testing.T) {
	keyA, keyB, keyC := newTestBatchCutKey(t), newTestBatchCutKey(t), newTestBatchCutKey(t)
	attestation := &KeyAttestation{}

	configuration := &CredentialConfiguration{ID: "pid", CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK}, AttestationProofSigningAlgValuesSupported: []jose.SignatureAlgorithm{jose.ES256}}
	members := map[string]json.RawMessage{vciParameterProofs: json.RawMessage(`{"attestation":["a"]}`)}

	testCases := []struct {
		name         string
		result       *CredentialProofResult
		required     bool
		keys         []*ecdsa.PrivateKey
		attestations []*KeyAttestation
	}{
		{
			name:         "ShouldCutToTheBatchSize",
			result:       &CredentialProofResult{Keys: []*jose.JSONWebKey{{Key: keyA}, {Key: keyB}, {Key: keyC}}, Attestations: []*KeyAttestation{attestation, attestation, attestation}},
			keys:         []*ecdsa.PrivateKey{keyA, keyB},
			attestations: []*KeyAttestation{attestation, attestation},
		},
		{
			name:   "ShouldFailWithMismatchedAttestations",
			result: &CredentialProofResult{Keys: []*jose.JSONWebKey{{Key: keyA}, {Key: keyB}}, Attestations: []*KeyAttestation{attestation}},
		},
		{
			name:   "ShouldFailWithoutKeys",
			result: &CredentialProofResult{},
		},
		{
			name: "ShouldFailWithoutAResult",
		},
		{
			name:   "ShouldFailWithANilKey",
			result: &CredentialProofResult{Keys: []*jose.JSONWebKey{nil}, Attestations: []*KeyAttestation{nil}},
		},
		{
			name:     "ShouldFailWithAnUnattestedKeyWhenRequired",
			result:   &CredentialProofResult{Keys: []*jose.JSONWebKey{{Key: keyA}, {Key: keyB}}, Attestations: []*KeyAttestation{attestation, nil}},
			required: true,
		},
		{
			name:         "ShouldIgnoreAnUnattestedKeyPastTheBatchSizeWhenRequired",
			result:       &CredentialProofResult{Keys: []*jose.JSONWebKey{{Key: keyA}, {Key: keyB}, {Key: keyC}}, Attestations: []*KeyAttestation{attestation, attestation, nil}},
			required:     true,
			keys:         []*ecdsa.PrivateKey{keyA, keyB},
			attestations: []*KeyAttestation{attestation, attestation},
		},
		{
			name:         "ShouldPassAnUnattestedKeyWhenNotRequired",
			result:       &CredentialProofResult{Keys: []*jose.JSONWebKey{{Key: keyA}}, Attestations: []*KeyAttestation{nil}},
			keys:         []*ecdsa.PrivateKey{keyA},
			attestations: []*KeyAttestation{nil},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &CredentialIssuerConfig{BatchSize: 2, Strategy: &testBatchCutStrategy{result: tc.result}, KeyAttestations: &CredentialKeyAttestationConfig{}}

			configuration := *configuration

			if tc.required {
				configuration.KeyAttestationsRequired = &KeyAttestationRequirement{}
			}

			keys, attestations, err := credentialRequestHolderKeys(t.Context(), config, nil, &configuration, members)

			if tc.keys == nil {
				assert.Nil(t, keys)
				assert.Nil(t, attestations)
				assert.Equal(t, ErrServerError.ErrorField, ErrorToRFC6749Error(err).ErrorField)

				return
			}

			require.NoError(t, err)
			require.Len(t, keys, len(tc.keys))

			for i, key := range tc.keys {
				assert.True(t, key.PublicKey.Equal(keys[i].Key))
			}

			assert.Equal(t, tc.attestations, attestations)
		})
	}
}

func newTestCredentialRequestAccessRequest(derived bool, scopes ...string) *AccessRequest {
	detail := AuthorizationDetail{Type: AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{
		CredentialMemberConfigurationID: "mdl",
		CredentialMemberIdentifiers:     []any{"mdl"},
	}}

	if derived {
		detail.Extra[CredentialMemberDerivedFromScope] = "mdl_scope"
	}

	request := NewAccessRequest(nil)
	request.SetGrantedAuthorizationDetails(AuthorizationDetails{detail})

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	return request
}

type testBatchCutStrategy struct {
	CredentialIssuerStrategy

	result *CredentialProofResult
}

func (s *testBatchCutStrategy) ValidateCredentialProofs(_ context.Context, _ Client, _ *CredentialConfiguration, _ *CredentialProofs) (*CredentialProofResult, error) {
	return s.result, nil
}

func newTestBatchCutKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	require.NoError(t, err)

	return key
}
