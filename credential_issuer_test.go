// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/token/claimspath"
)

func TestValidateCredentialIssuerConfig(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   string
		mutate   func(config *CredentialIssuerConfig)
		expected string
	}{
		{
			name:   "ShouldPassHAIPConfiguration",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {},
		},
		{
			name:   "ShouldPassWithoutBinding",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].CryptographicBindingMethodsSupported = nil
				config.Configurations[0].ProofSigningAlgValuesSupported = nil
				config.NonceEndpoint = ""
			},
		},
		{
			name:     "ShouldFailNilConfig",
			issuer:   testCredentialIssuer,
			expected: "The Credential Issuer is not configured.",
		},
		{
			name:     "ShouldFailHTTPIssuer",
			issuer:   "http://issuer.example.com",
			mutate:   func(config *CredentialIssuerConfig) {},
			expected: "The Credential Issuer identifier 'http://issuer.example.com' must be an absolute 'https' URL without a query or fragment component.",
		},
		{
			name:     "ShouldFailIssuerWithQuery",
			issuer:   "https://issuer.example.com?a=b",
			mutate:   func(config *CredentialIssuerConfig) {},
			expected: "The Credential Issuer identifier 'https://issuer.example.com?a=b' must be an absolute 'https' URL without a query or fragment component.",
		},
		{
			name:   "ShouldFailNoConfigurations",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations = nil
			},
			expected: "The Credential Issuer has no credential configurations.",
		},
		{
			name:   "ShouldFailHTTPCredentialEndpoint",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.CredentialEndpoint = "http://issuer.example.com/credential"
			},
			expected: "The Credential Endpoint 'http://issuer.example.com/credential' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailMissingCredentialEndpoint",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.CredentialEndpoint = ""
			},
			expected: "The Credential Endpoint '' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailHTTPNonceEndpoint",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.NonceEndpoint = "http://issuer.example.com/nonce"
			},
			expected: "The Nonce Endpoint 'http://issuer.example.com/nonce' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailMissingNonceEndpointWithBinding",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.NonceEndpoint = ""
			},
			expected: "The Nonce Endpoint '' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailBatchSizeOne",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.BatchSize = 1
			},
			expected: "The Credential Issuer batch size 1 must be 2 or greater.",
		},
		{
			name:   "ShouldFailNegativeBatchSize",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.BatchSize = -1
			},
			expected: "The Credential Issuer batch size -1 must be 2 or greater.",
		},
		{
			name:   "ShouldFailDuplicateIssuerDisplayLocale",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Display = append(config.Display, CredentialIssuerDisplay{Name: "Other", Locale: "en-US"})
			},
			expected: "The Credential Issuer display has more than one object for the locale 'en-US'.",
		},
		{
			name:   "ShouldFailDuplicateIssuerDisplayLocaleDifferentCase",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Display = append(config.Display, CredentialIssuerDisplay{Name: "Other", Locale: "en-us"})
			},
			expected: "The Credential Issuer display has more than one object for the locale 'en-us'.",
		},
		{
			name:   "ShouldFailRepeatedEmptyIssuerDisplayLocale",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Display = []CredentialIssuerDisplay{{Name: "One"}, {Name: "Two"}}
			},
			expected: "The Credential Issuer display has more than one object for the locale ''.",
		},
		{
			name:   "ShouldFailIssuerLogoWithoutURI",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Display[0].Logo = &CredentialLogo{AltText: "logo"}
			},
			expected: "The Credential Issuer display logo has no URI.",
		},
		{
			name:   "ShouldFailNilConfiguration",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations = append(config.Configurations, nil)
			},
			expected: "The credential configuration at index 1 is nil.",
		},
		{
			name:   "ShouldFailMissingID",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ID = ""
			},
			expected: "The credential configuration at index 0 has no identifier.",
		},
		{
			name:   "ShouldFailDuplicateID",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				other := *config.Configurations[0]
				other.Scope = "other"
				config.Configurations = append(config.Configurations, &other)
			},
			expected: "The credential configuration 'IdentityCredential' is defined more than once.",
		},
		{
			name:   "ShouldFailMissingScope",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = ""
			},
			expected: "The credential configuration 'IdentityCredential' has no scope.",
		},
		{
			name:   "ShouldFailScopeWithSpace",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = "identity credential"
			},
			expected: "The credential configuration 'IdentityCredential' has the scope 'identity credential' which is not a single scope token.",
		},
		{
			name:   "ShouldFailScopeWithQuote",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = "identity\"credential"
			},
			expected: "The credential configuration 'IdentityCredential' has the scope 'identity\"credential' which is not a single scope token.",
		},
		{
			name:   "ShouldFailScopeWithBackslash",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = "identity\\credential"
			},
			expected: "The credential configuration 'IdentityCredential' has the scope 'identity\\credential' which is not a single scope token.",
		},
		{
			name:   "ShouldFailScopeWithControlCharacter",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = "identity\tcredential"
			},
			expected: "The credential configuration 'IdentityCredential' has the scope 'identity\tcredential' which is not a single scope token.",
		},
		{
			name:   "ShouldFailScopeWithNonASCII",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Scope = "identité"
			},
			expected: "The credential configuration 'IdentityCredential' has the scope 'identité' which is not a single scope token.",
		},
		{
			name:   "ShouldFailDuplicateScope",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				other := *config.Configurations[0]
				other.ID = "Other"
				config.Configurations = append(config.Configurations, &other)
			},
			expected: "The credential configuration 'Other' has the scope 'identity_credential' of another credential configuration.",
		},
		{
			name:   "ShouldFailFormat",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Format = "jwt_vc_json"
			},
			expected: "The credential configuration 'IdentityCredential' has the unsupported format 'jwt_vc_json'.",
		},
		{
			name:   "ShouldFailMissingVCT",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].VCT = ""
			},
			expected: "The credential configuration 'IdentityCredential' has no 'vct'.",
		},
		{
			name:   "ShouldFailBindingMethod",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].CryptographicBindingMethodsSupported = []string{"cose_key"}
			},
			expected: "The credential configuration 'IdentityCredential' has the unsupported cryptographic binding method 'cose_key'.",
		},
		{
			name:   "ShouldFailBindingWithoutProofAlgorithms",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = nil
			},
			expected: "The credential configuration 'IdentityCredential' must have proof signing algorithms if and only if it has cryptographic binding methods.",
		},
		{
			name:   "ShouldFailProofAlgorithmsWithoutBinding",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].CryptographicBindingMethodsSupported = nil
			},
			expected: "The credential configuration 'IdentityCredential' must have proof signing algorithms if and only if it has cryptographic binding methods.",
		},
		{
			name:   "ShouldFailSymmetricProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.HS256}
			},
			expected: "The credential configuration 'IdentityCredential' has the proof signing algorithm 'HS256' which is not an asymmetric algorithm.",
		},
		{
			name:   "ShouldFailKeyManagementProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{"RSA-OAEP"}
			},
			expected: "The credential configuration 'IdentityCredential' has the proof signing algorithm 'RSA-OAEP' which is not a supported signature algorithm.",
		},
		{
			name:   "ShouldPassMLDSAProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ML_DSA_44}
			},
		},
		{
			name:   "ShouldFailUnknownProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{"ES265"}
			},
			expected: "The credential configuration 'IdentityCredential' has the proof signing algorithm 'ES265' which is not a supported signature algorithm.",
		},
		{
			name:   "ShouldFailNoneProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{"none"}
			},
			expected: "The credential configuration 'IdentityCredential' has the proof signing algorithm 'none' which is not an asymmetric algorithm.",
		},
		{
			name:   "ShouldFailDuplicateDisplayLocale",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Display = append(config.Configurations[0].Display, CredentialDisplay{Name: "Other", Locale: "en-US"})
			},
			expected: "The credential configuration 'IdentityCredential' display has more than one object for the locale 'en-US'.",
		},
		{
			name:   "ShouldFailDuplicateDisplayLocaleDifferentCase",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Display = append(config.Configurations[0].Display, CredentialDisplay{Name: "Other", Locale: "EN-us"})
			},
			expected: "The credential configuration 'IdentityCredential' display has more than one object for the locale 'EN-us'.",
		},
		{
			name:   "ShouldFailDisplayWithoutName",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Display[0].Name = ""
			},
			expected: "The credential configuration 'IdentityCredential' display has no name.",
		},
		{
			name:   "ShouldFailBackgroundImageWithoutURI",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Display[0].BackgroundImage = &CredentialLogo{}
			},
			expected: "The credential configuration 'IdentityCredential' display background image has no URI.",
		},
		{
			name:   "ShouldFailEmptyClaimPath",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims = append(config.Configurations[0].Claims, CredentialClaimDescription{})
			},
			expected: "The credential configuration 'IdentityCredential' claim at index 2 has an invalid path: claims path pointer must not be empty.",
		},
		{
			name:   "ShouldFailDuplicateClaimPath",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims = append(config.Configurations[0].Claims, CredentialClaimDescription{Path: claimspath.Pointer{claimspath.Key("given_name")}})
			},
			expected: "The credential configuration 'IdentityCredential' claims at index 0 and 2 are repeated or contradictory.",
		},
		{
			name:   "ShouldFailWildcardAndIndexClaimPath",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims = []CredentialClaimDescription{
					{Path: claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Wildcard()}},
					{Path: claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(0)}},
				}
			},
			expected: "The credential configuration 'IdentityCredential' claims at index 0 and 1 are repeated or contradictory.",
		},
		{
			name:   "ShouldFailArrayAndObjectClaimPath",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims = []CredentialClaimDescription{
					{Path: claimspath.Pointer{claimspath.Key("address"), claimspath.Index(0)}},
					{Path: claimspath.Pointer{claimspath.Key("address"), claimspath.Key("locality")}},
				}
			},
			expected: "The credential configuration 'IdentityCredential' claims at index 0 and 1 are repeated or contradictory.",
		},
		{
			name:   "ShouldPassNestedAndDistinctClaimPaths",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims = []CredentialClaimDescription{
					{Path: claimspath.Pointer{claimspath.Key("address")}},
					{Path: claimspath.Pointer{claimspath.Key("address"), claimspath.Key("locality")}},
					{Path: claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(0)}},
					{Path: claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(1)}},
				}
			},
		},
		{
			name:   "ShouldFailDuplicateClaimDisplayLocale",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims[0].Display = append(config.Configurations[0].Claims[0].Display, CredentialClaimDisplay{Name: "Other", Locale: "de-DE"})
			},
			expected: "The credential configuration 'IdentityCredential' claim at index 0 display has more than one object for the locale 'de-DE'.",
		},
		{
			name:   "ShouldFailDuplicateClaimDisplayLocaleDifferentCase",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Claims[0].Display = append(config.Configurations[0].Claims[0].Display, CredentialClaimDisplay{Name: "Other", Locale: "de-de"})
			},
			expected: "The credential configuration 'IdentityCredential' claim at index 0 display has more than one object for the locale 'de-de'.",
		},
		{
			name:   "ShouldFailExtraCollision",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].Extra = map[string]any{"vct": "other"}
			},
			expected: "The credential configuration 'IdentityCredential' extra parameter 'vct' collides with a defined parameter.",
		},
		{
			name:   "ShouldPassTxCodeSettings",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.TxCodeLength = 4
				config.TxCodeMaxAttempts = 1
			},
		},
		{
			name:   "ShouldFailShortTxCodeLength",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.TxCodeLength = 3
			},
			expected: "The Credential Offer 'tx_code' length 3 must be 4 or greater.",
		},
		{
			name:   "ShouldFailNegativeTxCodeMaxAttempts",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.TxCodeMaxAttempts = -1
			},
			expected: "The Credential Offer 'tx_code' maximum attempts must not be negative.",
		},
		{
			name:   "ShouldPassDeferredSettings",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.DeferredCredentialEndpoint = testCredentialIssuer + "/deferred_credential"
				config.DeferredLifespan = time.Hour
				config.DeferredInterval = time.Second
			},
		},
		{
			name:   "ShouldFailHTTPDeferredCredentialEndpoint",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.DeferredCredentialEndpoint = "http://issuer.example.com/deferred_credential"
			},
			expected: "The Deferred Credential Endpoint 'http://issuer.example.com/deferred_credential' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailNegativeDeferredLifespan",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.DeferredLifespan = -time.Second
			},
			expected: "The deferred issuance lifespan and interval must not be negative.",
		},
		{
			name:   "ShouldFailNegativeDeferredInterval",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.DeferredInterval = -time.Second
			},
			expected: "The deferred issuance lifespan and interval must not be negative.",
		},
		{
			name:   "ShouldPassNotificationSettings",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.NotificationEndpoint = testCredentialIssuer + "/notification"
				config.NotificationLifespan = time.Hour
			},
		},
		{
			name:   "ShouldFailHTTPNotificationEndpoint",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.NotificationEndpoint = "http://issuer.example.com/notification"
			},
			expected: "The Notification Endpoint 'http://issuer.example.com/notification' must be an absolute 'https' URL without a fragment component.",
		},
		{
			name:   "ShouldFailNegativeNotificationLifespan",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.NotificationLifespan = -time.Second
			},
			expected: "The notification lifespan must not be negative.",
		},
		{
			name:   "ShouldPassWithKeyAttestations",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}
				config.Configurations[0].KeyAttestationsRequired = &KeyAttestationRequirement{KeyStorage: []string{"iso_18045_high"}}
				config.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}
			},
		},
		{
			name:   "ShouldFailKeyAttestationsRequiredWithoutKeyAttestations",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].KeyAttestationsRequired = &KeyAttestationRequirement{}
			},
			expected: "The credential configuration 'IdentityCredential' uses key attestations but the Credential Issuer has no key attestation configuration.",
		},
		{
			name:   "ShouldFailAttestationProofTypeWithoutKeyAttestations",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}
			},
			expected: "The credential configuration 'IdentityCredential' uses key attestations but the Credential Issuer has no key attestation configuration.",
		},
		{
			name:   "ShouldFailKeyAttestationsWithoutAnchors",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{}
			},
			expected: "The key attestation configuration has no trust anchors.",
		},
		{
			name:   "ShouldFailKeyAttestationRequirementWithAnEmptyValue",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}
				config.Configurations[0].KeyAttestationsRequired = &KeyAttestationRequirement{UserAuthentication: []string{""}}
			},
			expected: "The credential configuration 'IdentityCredential' key attestation requirement has an empty value.",
		},
		{
			name:   "ShouldFailSymmetricAttestationProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}
				config.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.HS256}
			},
			expected: "The credential configuration 'IdentityCredential' has the attestation proof signing algorithm 'HS256' which is not an asymmetric algorithm.",
		},
		{
			name:   "ShouldFailUnknownAttestationProofAlgorithm",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}
				config.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{"RSA-OAEP"}
			},
			expected: "The credential configuration 'IdentityCredential' has the attestation proof signing algorithm 'RSA-OAEP' which is not a supported JWS algorithm.",
		},
		{
			name:   "ShouldFailKeyAttestationsWithoutBinding",
			issuer: testCredentialIssuer,
			mutate: func(config *CredentialIssuerConfig) {
				config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}
				config.Configurations[0].CryptographicBindingMethodsSupported = nil
				config.Configurations[0].ProofSigningAlgValuesSupported = nil
				config.Configurations[0].KeyAttestationsRequired = &KeyAttestationRequirement{}
			},
			expected: "The credential configuration 'IdentityCredential' uses key attestations but does not require cryptographic binding.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var config *CredentialIssuerConfig

			if tc.mutate != nil {
				config = testCredentialIssuerConfig()
				tc.mutate(config)
			}

			err := ValidateCredentialIssuerConfig(tc.issuer, config)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrServerError)
				assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).DebugField)
			}
		})
	}
}

func TestConfigGetCredentialIssuerConfig(t *testing.T) {
	t.Run("ShouldReturnNilWhenUnset", func(t *testing.T) {
		config := &Config{Issuer: testCredentialIssuer}

		assert.Nil(t, config.GetCredentialIssuerConfig(t.Context()))
	})

	t.Run("ShouldApplyDefaults", func(t *testing.T) {
		original := &CredentialIssuerConfig{
			Configurations: []*CredentialConfiguration{
				{ID: "Bound", Scope: "bound", VCT: "urn:bound", CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK}},
				{ID: "Unbound", Scope: "unbound", VCT: "urn:unbound"},
			},
		}

		config := &Config{Issuer: testCredentialIssuer + "/", CredentialIssuer: original}

		actual := config.GetCredentialIssuerConfig(t.Context())

		require.NotNil(t, actual)
		assert.NotSame(t, original, actual)
		assert.NotSame(t, original.Configurations[0], actual.Configurations[0])
		assert.Equal(t, "", original.Configurations[0].Format)
		assert.Nil(t, original.Configurations[0].ProofSigningAlgValuesSupported)
		assert.Equal(t, "", original.CredentialEndpoint)
		assert.Equal(t, testCredentialIssuer+"/credential", actual.CredentialEndpoint)
		assert.Equal(t, testCredentialIssuer+"/nonce", actual.NonceEndpoint)
		assert.Equal(t, 5*time.Minute, actual.NonceLifespan)
		assert.Equal(t, "", actual.DeferredCredentialEndpoint)
		assert.Equal(t, 24*time.Hour, actual.DeferredLifespan)
		assert.Equal(t, 5*time.Second, actual.DeferredInterval)
		assert.Equal(t, "", actual.NotificationEndpoint)
		assert.Equal(t, 7*24*time.Hour, actual.NotificationLifespan)
		assert.Equal(t, FormatSDJWTVC, actual.Configurations[0].Format)
		assert.Equal(t, []jose.SignatureAlgorithm{jose.ES256}, actual.Configurations[0].ProofSigningAlgValuesSupported)
		assert.Equal(t, FormatSDJWTVC, actual.Configurations[1].Format)
		assert.Nil(t, actual.Configurations[1].ProofSigningAlgValuesSupported)
		assert.NoError(t, ValidateCredentialIssuerConfig(testCredentialIssuer, actual))
	})

	t.Run("ShouldKeepExplicitValues", func(t *testing.T) {
		config := &Config{Issuer: testCredentialIssuer, CredentialIssuer: &CredentialIssuerConfig{
			Configurations: []*CredentialConfiguration{
				{ID: "Bound", Format: "custom", Scope: "bound", VCT: "urn:bound", CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK}, ProofSigningAlgValuesSupported: []jose.SignatureAlgorithm{jose.ES384}},
			},
			CredentialEndpoint: "https://credential.example.com/credential",
			NonceEndpoint:      "https://credential.example.com/nonce",
			NonceLifespan:      time.Minute,
		}}

		actual := config.GetCredentialIssuerConfig(t.Context())

		require.NotNil(t, actual)
		assert.Equal(t, "https://credential.example.com/credential", actual.CredentialEndpoint)
		assert.Equal(t, "https://credential.example.com/nonce", actual.NonceEndpoint)
		assert.Equal(t, time.Minute, actual.NonceLifespan)
		assert.Equal(t, "custom", actual.Configurations[0].Format)
		assert.Equal(t, []jose.SignatureAlgorithm{jose.ES384}, actual.Configurations[0].ProofSigningAlgValuesSupported)
	})

	t.Run("ShouldCarryTheStrategy", func(t *testing.T) {
		config := &Config{Issuer: testCredentialIssuer, CredentialIssuer: testCredentialIssuerConfig()}
		config.CredentialIssuer.Strategy = compose.NewOpenID4VCIStrategy(config)

		actual := config.GetCredentialIssuerConfig(t.Context())

		require.NotNil(t, actual)
		assert.Equal(t, config.CredentialIssuer.Strategy, actual.Strategy)
	})
}

func TestCredentialIssuerConfigLookup(t *testing.T) {
	config := testCredentialIssuerConfig()

	var nilConfig *CredentialIssuerConfig

	assert.Same(t, config.Configurations[0], config.Configuration("IdentityCredential"))
	assert.Nil(t, config.Configuration("Unknown"))
	assert.Same(t, config.Configurations[0], config.ConfigurationByScope("identity_credential"))
	assert.Nil(t, config.ConfigurationByScope("unknown"))
	assert.Nil(t, config.ConfigurationByScope(""))
	assert.Nil(t, nilConfig.Configuration("IdentityCredential"))
	assert.Nil(t, nilConfig.ConfigurationByScope("identity_credential"))
}

func TestCredentialConfigurationRequiresBinding(t *testing.T) {
	var nilConfiguration *CredentialConfiguration

	assert.True(t, (&CredentialConfiguration{CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK}}).RequiresBinding())
	assert.False(t, (&CredentialConfiguration{}).RequiresBinding())
	assert.False(t, nilConfiguration.RequiresBinding())
}

func testCredentialIssuerConfig() *CredentialIssuerConfig {
	return &CredentialIssuerConfig{
		Configurations: []*CredentialConfiguration{
			{
				ID:                                   "IdentityCredential",
				Format:                               FormatSDJWTVC,
				Scope:                                "identity_credential",
				VCT:                                  "urn:eudi:pid:1",
				CredentialSigningAlgValuesSupported:  []string{"ES256"},
				CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK},
				ProofSigningAlgValuesSupported:       []jose.SignatureAlgorithm{jose.ES256},
				Display: []CredentialDisplay{
					{
						Name:            "Identity Credential",
						Locale:          "en-US",
						Description:     "An identity credential.",
						BackgroundColor: "#12107c",
						TextColor:       "#FFFFFF",
						Logo:            &CredentialLogo{URI: "https://issuer.example.com/logo.png", AltText: "a logo"},
					},
				},
				Claims: []CredentialClaimDescription{
					{
						Path:      claimspath.Pointer{claimspath.Key("given_name")},
						Mandatory: true,
						Display: []CredentialClaimDisplay{
							{Name: "Given Name", Locale: "en-US"},
							{Name: "Vorname", Locale: "de-DE"},
						},
					},
					{Path: claimspath.Pointer{claimspath.Key("family_name")}},
				},
			},
		},
		Display: []CredentialIssuerDisplay{
			{Name: "Example Issuer", Locale: "en-US", Logo: &CredentialLogo{URI: "https://issuer.example.com/issuer.png"}},
		},
		BatchSize:          10,
		CredentialEndpoint: testCredentialIssuer + "/credential",
		NonceEndpoint:      testCredentialIssuer + "/nonce",
	}
}
