// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestHMACKeyIDFallbackStrategyGenerate(t *testing.T) {
	testCases := []struct {
		name      string
		config    *oauth2.Config
		have      string
		expected  string
		signature int
		err       string
	}{
		{
			name:      "ShouldGenerateTokenOfHMACKeyIDStrategy",
			config:    newKeyIDTestConfig("", nil, 40),
			expected:  "key-0001",
			signature: sha512.Size256,
		},
		{
			name:      "ShouldGenerateWithConfiguredAlgorithm",
			config:    newKeyIDTestConfig(oauth2.HMACAlgorithmHS512, nil, 64),
			expected:  "key-0001",
			signature: sha512.Size,
		},
		{
			name:      "ShouldGenerateWithGivenAlgorithm",
			config:    newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, nil, 32),
			have:      oauth2.HMACAlgorithmHS256,
			expected:  "key-0001",
			signature: sha256.Size,
		},
		{
			name:   "ShouldFailWithoutKeyForGivenAlgorithm",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, nil, 32),
			have:   oauth2.HMACAlgorithmHS384,
			err:    "a secret key for signing HS384 is expected to be defined, but none was",
		},
		{
			name:   "ShouldFailWithoutKeyID",
			config: &oauth2.Config{GlobalSecret: []byte(validSecret)},
			err:    "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &HMACKeyIDFallbackStrategy{Config: tc.config}

			token, signature, err := strategy.GenerateWithAlgorithm(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Empty(t, token)
				assert.Empty(t, signature)

				if tc.have == "" {
					_, _, err = strategy.Generate(t.Context())
					assert.EqualError(t, err, tc.err)
				}

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, strategy.KeyID(token))
			assert.Equal(t, signature, strategy.Signature(token))

			raw, err := b64.DecodeString(signature)
			require.NoError(t, err)
			assert.Len(t, raw, tc.signature)

			assert.NoError(t, strategy.Validate(t.Context(), token))
			assert.NoError(t, (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), token))

			token, _, err = strategy.Generate(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tc.expected, strategy.KeyID(token))
			assert.NoError(t, (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), token))
		})
	}
}

func TestHMACKeyIDFallbackStrategyValidate(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:      []byte(rotatedSecret),
		GlobalSecretKeyID: "key-0002",
		RotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "key-0001", Secret: []byte(validSecret)},
		},
	}

	token, signature, err := (&HMACKeyIDStrategy{Config: config}).Generate(t.Context())
	require.NoError(t, err)

	testCases := []struct {
		name     string
		config   HMACStrategyConfigurator
		have     string
		strict   error
		expected error
		err      string
	}{
		{
			name:   "ShouldValidateTokenOfHMACKeyIDStrategy",
			config: config,
			have:   token,
		},
		{
			name:   "ShouldValidateTokenOfTheCurrentSecret",
			config: config,
			have:   fixtureTokenRotatedSecret,
			strict: oauth2.ErrInvalidTokenFormat,
		},
		{
			name:   "ShouldValidateTokenOfTheCurrentSecretWithSeparator",
			config: config,
			have:   fixtureTokenRotatedSecretSeparator,
			strict: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:   "ShouldValidateTokenOfARotatedSecret",
			config: config,
			have:   fixtureTokenValidSecret,
			strict: oauth2.ErrInvalidTokenFormat,
		},
		{
			name:   "ShouldValidateTokenOfARotatedSecretWithSeparator",
			config: config,
			have:   fixtureTokenValidSecretSeparator,
			strict: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfAnUnknownSecret",
			config:   config,
			have:     fixtureTokenOtherSecret,
			strict:   oauth2.ErrInvalidTokenFormat,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfAnUnknownSecretWithSeparator",
			config:   config,
			have:     fixtureTokenOtherSecretSeparator,
			strict:   oauth2.ErrTokenSignatureMismatch,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfHMACKeyIDStrategyWithTamperedEntropy",
			config:   config,
			have:     "key-0002_AAAAAAA." + signature,
			strict:   oauth2.ErrTokenSignatureMismatch,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfHMACKeyIDStrategyWithUnknownKeyID",
			config:   config,
			have:     "key-0009" + strings.TrimPrefix(token, "key-0002"),
			strict:   oauth2.ErrTokenSignatureMismatch,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailMalformedToken",
			config:   config,
			have:     "not-a-token",
			strict:   oauth2.ErrInvalidTokenFormat,
			expected: oauth2.ErrInvalidTokenFormat,
		},
		{
			name:   "ShouldNotFallBackWhenTheLookupFails",
			config: &keyLookupTestConfig{Config: config, err: errors.New("lookup failed")},
			have:   fixtureTokenValidSecretSeparator,
			err:    "lookup failed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := (&HMACKeyIDFallbackStrategy{Config: tc.config}).Validate(t.Context(), tc.have)

			switch {
			case tc.err != "":
				assert.EqualError(t, err, tc.err)
			case tc.expected != nil:
				assert.ErrorIs(t, err, tc.expected)
			default:
				assert.NoError(t, err)
			}

			err = (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), tc.have)

			switch {
			case tc.err != "":
				assert.EqualError(t, err, tc.err)
			case tc.strict != nil:
				assert.ErrorIs(t, err, tc.strict)
			default:
				assert.NoError(t, err)
			}
		})
	}
}

func TestHMACKeyIDFallbackStrategyGenerateHMACForString(t *testing.T) {
	testCases := []struct {
		name     string
		have     *oauth2.Config
		expected string
		fallback string
		err      string
		errOther string
	}{
		{
			name:     "ShouldGenerateTheSameForBothWith32ByteSecret",
			have:     newKeyIDTestConfig("", nil, 32),
			expected: fixtureHMACForString,
			fallback: fixtureHMACForString,
		},
		{
			name:     "ShouldGenerateWithTheWholeSecretAndFallbackWithItsFirst32Bytes",
			have:     newKeyIDTestConfig("", nil, 40),
			expected: fixtureHMACForStringLongSecret,
			fallback: fixtureHMACForString,
		},
		{
			name:     "ShouldGenerateFallbackWithoutKeyID",
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 32))},
			fallback: fixtureHMACForString,
			err:      "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
		},
		{
			name:     "ShouldFailBothWithShortSecret",
			have:     newKeyIDTestConfig("", nil, 31),
			err:      "secret for signing HMAC is expected to be at least 32 byte long, got 31 byte",
			errOther: "secret for signing HMAC-SHA512/256 is expected to be 32 byte long, got 31 byte",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &HMACKeyIDFallbackStrategy{Config: tc.have}

			actual, err := strategy.GenerateHMACForString(t.Context(), "example")

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, actual)

			actual, err = strategy.GenerateFallbackHMACForString(t.Context(), "example")

			if tc.errOther != "" {
				assert.EqualError(t, err, tc.errOther)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.fallback, actual)
		})
	}
}
