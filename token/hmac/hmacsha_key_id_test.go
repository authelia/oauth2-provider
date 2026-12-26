// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestHMACKeyIDStrategyGenerate(t *testing.T) {
	testCases := []struct {
		name     string
		have     *oauth2.Config
		expected string
		err      string
	}{
		{
			name:     "ShouldGenerateWith32ByteEntropy",
			have:     &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001", TokenEntropy: 32},
			expected: "key-0001",
		},
		{
			name:     "ShouldGenerateWith64ByteEntropy",
			have:     &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001", TokenEntropy: 64},
			expected: "key-0001",
		},
		{
			name:     "ShouldGenerateWithUUIDKeyID",
			have:     &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "0b0f4f0e-4f5a-4a55-9d1e-3a3f0c1d2e3f"},
			expected: "0b0f4f0e-4f5a-4a55-9d1e-3a3f0c1d2e3f",
		},
		{
			name:     "ShouldGenerateWithShortestKeyID",
			have:     &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "12345678"},
			expected: "12345678",
		},
		{
			name:     "ShouldGenerateWithLongestKeyID",
			have:     &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: strings.Repeat("a", 64)},
			expected: strings.Repeat("a", 64),
		},
		{
			name: "ShouldFailWhenSecretTooShort",
			have: &oauth2.Config{GlobalSecret: []byte("foo"), GlobalSecretKeyID: "key-0001"},
			err:  "secret for signing HMAC is expected to be at least 32 byte long, got 3 byte",
		},
		{
			name: "ShouldFailWhenKeyIDEmpty",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret)},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
		},
		{
			name: "ShouldFailWhenKeyIDContainsSeparator",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key_0001"},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got 'key_0001'",
		},
		{
			name: "ShouldFailWhenKeyIDContainsPeriod",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key.0001"},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got 'key.0001'",
		},
		{
			name: "ShouldFailWhenKeyIDTooShort",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "1234567"},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got '1234567'",
		},
		{
			name: "ShouldFailWhenKeyIDTooLong",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: strings.Repeat("a", 65)},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got '" + strings.Repeat("a", 65) + "'",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &HMACKeyIDStrategy{Config: tc.have}

			token, signature, err := strategy.Generate(t.Context())

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Empty(t, token)
				assert.Empty(t, signature)

				return
			}

			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(token, tc.expected+"_"), "got %q", token)
			assert.Equal(t, 1, strings.Count(token, "."))
			assert.Equal(t, signature, strategy.Signature(token))
			assert.Equal(t, tc.expected, strategy.KeyID(token))

			require.NoError(t, strategy.Validate(t.Context(), token))
		})
	}
}

func TestHMACKeyIDStrategyGenerateWithAlgorithm(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:      []byte(strings.Repeat("a", 32)),
		GlobalSecretKeyID: "key-hs256",
		HMACAlgorithm:     oauth2.HMACAlgorithmHS256,
		AdditionalGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "key-hs512", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte(strings.Repeat("b", 64))},
			{ID: "key-hs512-second", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte(strings.Repeat("c", 64))},
		},
	}

	testCases := []struct {
		name      string
		config    HMACStrategyConfigurator
		have      string
		expected  string
		signature int
		err       string
	}{
		{
			name:      "ShouldUseConfiguredAlgorithm",
			config:    config,
			expected:  "key-hs256",
			signature: sha256.Size,
		},
		{
			name:      "ShouldUseHS256",
			config:    config,
			have:      oauth2.HMACAlgorithmHS256,
			expected:  "key-hs256",
			signature: sha256.Size,
		},
		{
			name:      "ShouldUseFirstKeyOfHS512",
			config:    config,
			have:      oauth2.HMACAlgorithmHS512,
			expected:  "key-hs512",
			signature: sha512.Size,
		},
		{
			name:   "ShouldFailWithoutKeyForHS384",
			config: config,
			have:   oauth2.HMACAlgorithmHS384,
			err:    "a secret key for signing HS384 is expected to be defined, but none was",
		},
		{
			name:   "ShouldFailWithoutKeyForUnknownAlgorithm",
			config: config,
			have:   "RS256",
			err:    "a secret key for signing RS256 is expected to be defined, but none was",
		},
		{
			name:   "ShouldFailWhenTheConfiguredAlgorithmHasNoKey",
			config: &signingKeyTestConfig{Config: config},
			err:    "a secret key for signing HS256 is expected to be defined, but none was",
		},
		{
			name:   "ShouldFailWhenTheKeyProvidedHasAnotherAlgorithm",
			config: &signingKeyTestConfig{Config: config, key: &oauth2.HMACKey{ID: "key-hs512", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte(strings.Repeat("b", 64))}},
			err:    "a secret key for signing HS256 is expected, but the one provided with the identifier 'key-hs512' has the algorithm 'HS512'",
		},
		{
			name:   "ShouldFailWithoutAnyKeyOrAlgorithm",
			config: &signingKeyTestConfig{Config: &oauth2.Config{}},
			err:    "a secret key for signing HMAC is expected to be defined, but none was",
		},
		{
			name:   "ShouldFailWhenTheProviderFails",
			config: &signingKeyTestConfig{Config: config, err: errors.New("lookup failed")},
			err:    "lookup failed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &HMACKeyIDStrategy{Config: tc.config}

			token, signature, err := strategy.GenerateWithAlgorithm(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Empty(t, token)
				assert.Empty(t, signature)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, strategy.KeyID(token))

			raw, err := b64.DecodeString(signature)
			require.NoError(t, err)
			assert.Len(t, raw, tc.signature)

			assert.NoError(t, strategy.Validate(t.Context(), token))
		})
	}
}

func TestHMACKeyIDStrategyAlgorithms(t *testing.T) {
	testCases := []struct {
		name     string
		have     *oauth2.Config
		expected int
		err      string
	}{
		{
			name:     "ShouldSignHS256",
			have:     newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, sha512.New512_256, 32),
			expected: sha256.Size,
		},
		{
			name:     "ShouldSignHS384",
			have:     newKeyIDTestConfig(oauth2.HMACAlgorithmHS384, sha512.New512_256, 48),
			expected: sha512.Size384,
		},
		{
			name:     "ShouldSignHS512",
			have:     newKeyIDTestConfig(oauth2.HMACAlgorithmHS512, sha512.New512_256, 64),
			expected: sha512.Size,
		},
		{
			name:     "ShouldSignHS256WithLongerSecret",
			have:     newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, sha512.New512_256, 64),
			expected: sha256.Size,
		},
		{
			name:     "ShouldSignWithoutAlgorithm",
			have:     newKeyIDTestConfig("", nil, 32),
			expected: sha512.Size256,
		},
		{
			name:     "ShouldSignWithoutAlgorithmWithSHA512Hasher",
			have:     newKeyIDTestConfig("", sha512.New, 64),
			expected: sha512.Size,
		},
		{
			name:     "ShouldSignWithoutAlgorithmWithSHA384Hasher",
			have:     newKeyIDTestConfig("", sha512.New384, 48),
			expected: sha512.Size384,
		},
		{
			name:     "ShouldSignWithoutAlgorithmWithSHA224Hasher",
			have:     newKeyIDTestConfig("", sha256.New224, 32),
			expected: sha256.Size224,
		},
		{
			name: "ShouldRejectHS256WithShortSecret",
			have: newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, nil, 31),
			err:  "secret for signing HS256 is expected to be at least 32 byte long, got 31 byte",
		},
		{
			name: "ShouldRejectHS384WithShortSecret",
			have: newKeyIDTestConfig(oauth2.HMACAlgorithmHS384, nil, 47),
			err:  "secret for signing HS384 is expected to be at least 48 byte long, got 47 byte",
		},
		{
			name: "ShouldRejectHS512WithShortSecret",
			have: newKeyIDTestConfig(oauth2.HMACAlgorithmHS512, nil, 63),
			err:  "secret for signing HS512 is expected to be at least 64 byte long, got 63 byte",
		},
		{
			name: "ShouldRejectWithoutAlgorithmWithShortSecret",
			have: newKeyIDTestConfig("", nil, 31),
			err:  "secret for signing HMAC is expected to be at least 32 byte long, got 31 byte",
		},
		{
			name: "ShouldRejectSHA512HasherWithShortSecret",
			have: newKeyIDTestConfig("", sha512.New, 63),
			err:  "secret for signing HMAC is expected to be at least 64 byte long, got 63 byte",
		},
		{
			name: "ShouldRejectSHA384HasherWithShortSecret",
			have: newKeyIDTestConfig("", sha512.New384, 47),
			err:  "secret for signing HMAC is expected to be at least 48 byte long, got 47 byte",
		},
		{
			name: "ShouldRejectSHA224HasherWithShortSecret",
			have: newKeyIDTestConfig("", sha256.New224, 28),
			err:  "secret for signing HMAC is expected to be at least 32 byte long, got 28 byte",
		},
		{
			name: "ShouldRejectUnknownAlgorithm",
			have: newKeyIDTestConfig("RS256", nil, 64),
			err:  "the algorithm of the secret key for signing HMAC with the identifier 'key-0001' is expected to be HS256, HS384, HS512 or empty, got 'RS256'",
		},
		{
			name: "ShouldRejectLowercaseAlgorithm",
			have: newKeyIDTestConfig("hs256", nil, 64),
			err:  "the algorithm of the secret key for signing HMAC with the identifier 'key-0001' is expected to be HS256, HS384, HS512 or empty, got 'hs256'",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &HMACKeyIDStrategy{Config: tc.have}

			token, signature, err := strategy.Generate(t.Context())

			_, errString := strategy.GenerateHMACForString(t.Context(), "example")

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.EqualError(t, errString, tc.err)
				assert.EqualError(t, strategy.Validate(t.Context(), "key-0001_AAAA.AAAA"), tc.err)

				return
			}

			require.NoError(t, err)
			require.NoError(t, errString)

			raw, err := b64.DecodeString(signature)
			require.NoError(t, err)
			assert.Len(t, raw, tc.expected)

			assert.NoError(t, strategy.Validate(t.Context(), token))
		})
	}
}

func TestHMACKeyIDStrategyValidate(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:      []byte(validSecret),
		GlobalSecretKeyID: "key-0001",
		RotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "key-0002", Secret: []byte(validSecret)},
		},
	}

	strategy := &HMACKeyIDStrategy{Config: config}

	token, signature, err := strategy.Generate(t.Context())
	require.NoError(t, err)

	first, _, _ := strings.Cut(token, ".")
	_, entropy, _ := strings.Cut(first, "_")

	testCases := []struct {
		name     string
		have     string
		expected error
	}{
		{name: "ShouldValidate", have: token},
		{name: "ShouldFailEmpty", have: "", expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithoutSignature", have: first, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithEmptySignature", have: first + ".", expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithThreeParts", have: token + ".foo", expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithoutKeyID", have: "AAAA." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithEmptyKeyID", have: "_" + entropy + "." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithEmptyEntropy", have: "key-0001_." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithShortKeyID", have: "key-001_" + entropy + "." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithInvalidKeyID", have: "key-000!_" + entropy + "." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithInvalidEntropyEncoding", have: "key-0001_!!." + signature, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithInvalidSignatureEncoding", have: first + ".!!", expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailWithUnknownKeyID", have: "key-0009_" + entropy + "." + signature, expected: oauth2.ErrTokenSignatureMismatch},
		{name: "ShouldFailWithAnotherKeyIDOfTheSameSecret", have: "key-0002_" + entropy + "." + signature, expected: oauth2.ErrTokenSignatureMismatch},
		{name: "ShouldFailWithTamperedEntropy", have: "key-0001_AAAA" + entropy + "." + signature, expected: oauth2.ErrTokenSignatureMismatch},
		{name: "ShouldFailWithMismatchedSignature", have: first + ".AAAA", expected: oauth2.ErrTokenSignatureMismatch},
		{name: "ShouldFailTokenOfHMACStrategyWithoutSeparator", have: fixtureTokenValidSecret, expected: oauth2.ErrInvalidTokenFormat},
		{name: "ShouldFailTokenOfHMACStrategyWithSeparator", have: fixtureTokenValidSecretSeparator, expected: oauth2.ErrTokenSignatureMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := strategy.Validate(t.Context(), tc.have)

			if tc.expected == nil {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

func TestHMACKeyIDStrategyValidateFixtures(t *testing.T) {
	testCases := []struct {
		name   string
		config *oauth2.Config
		have   string
		err    string
	}{
		{
			name:   "ShouldValidateSHA512256",
			config: newKeyIDTestConfig("", nil, 32),
			have:   fixtureKeyIDTokenDefault,
		},
		{
			name:   "ShouldValidateHS256",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, nil, 32),
			have:   fixtureKeyIDTokenHS256,
		},
		{
			name:   "ShouldValidateHS384",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS384, nil, 48),
			have:   fixtureKeyIDTokenHS384,
		},
		{
			name:   "ShouldValidateHS512",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS512, nil, 64),
			have:   fixtureKeyIDTokenHS512,
		},
		{
			name:   "ShouldFailHS256TokenWithSHA512256",
			config: newKeyIDTestConfig("", nil, 32),
			have:   fixtureKeyIDTokenHS256,
			err:    oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name:   "ShouldFailSHA512256TokenWithHS256",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS256, nil, 32),
			have:   fixtureKeyIDTokenDefault,
			err:    oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name:   "ShouldFailHS384TokenWithHS512",
			config: newKeyIDTestConfig(oauth2.HMACAlgorithmHS512, nil, 64),
			have:   fixtureKeyIDTokenHS384,
			err:    oauth2.ErrTokenSignatureMismatch.Error(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), tc.have)

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestHMACKeyIDStrategyValidateWithAnotherConfiguration(t *testing.T) {
	testCases := []struct {
		name   string
		have   *oauth2.Config
		config *oauth2.Config
		err    string
	}{
		{
			name: "ShouldValidateTokenFromRotatedKey",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{
				GlobalSecret:      []byte(rotatedSecret),
				GlobalSecretKeyID: "key-0003",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0002", Secret: []byte(otherSecret)},
					{ID: "key-0001", Secret: []byte(validSecret)},
				},
			},
		},
		{
			name: "ShouldValidateTokenFromRotatedKeyOfAnotherAlgorithm",
			have: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 32)), GlobalSecretKeyID: "key-0001", HMACAlgorithm: oauth2.HMACAlgorithmHS256},
			config: &oauth2.Config{
				GlobalSecret:      []byte(strings.Repeat("b", 64)),
				GlobalSecretKeyID: "key-0002",
				HMACAlgorithm:     oauth2.HMACAlgorithmHS512,
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0001", Algorithm: oauth2.HMACAlgorithmHS256, Secret: []byte(strings.Repeat("a", 32))},
				},
			},
		},
		{
			name: "ShouldValidateTokenFromAdditionalKey",
			have: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("b", 64)), GlobalSecretKeyID: "key-0002", HMACAlgorithm: oauth2.HMACAlgorithmHS512},
			config: &oauth2.Config{
				GlobalSecret:      []byte(strings.Repeat("a", 32)),
				GlobalSecretKeyID: "key-0001",
				HMACAlgorithm:     oauth2.HMACAlgorithmHS256,
				AdditionalGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0002", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte(strings.Repeat("b", 64))},
				},
			},
		},
		{
			name: "ShouldFailWhenTheRotatedKeyHasAnotherAlgorithm",
			have: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 48)), GlobalSecretKeyID: "key-0001", HMACAlgorithm: oauth2.HMACAlgorithmHS256},
			config: &oauth2.Config{
				GlobalSecret:      []byte(strings.Repeat("b", 64)),
				GlobalSecretKeyID: "key-0002",
				HMACAlgorithm:     oauth2.HMACAlgorithmHS512,
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0001", Algorithm: oauth2.HMACAlgorithmHS384, Secret: []byte(strings.Repeat("a", 48))},
				},
			},
			err: oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name: "ShouldFailWhenTheKeyWasRemoved",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{
				GlobalSecret:      []byte(rotatedSecret),
				GlobalSecretKeyID: "key-0003",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0002", Secret: []byte(otherSecret)},
				},
			},
			err: oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name: "ShouldFailWhenTheSecretIsUnderAnotherKeyID",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{
				GlobalSecret:      []byte(validSecret),
				GlobalSecretKeyID: "key-0003",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0001", Secret: []byte(otherSecret)},
				},
			},
			err: oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name:   "ShouldFailWhenTheSecretDiffersAfterItsFirst32Bytes",
			have:   &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 32) + "one"), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 32) + "two"), GlobalSecretKeyID: "key-0001"},
			err:    oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name:   "ShouldFailWhenTheHasherDiffers",
			have:   &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 64)), GlobalSecretKeyID: "key-0001", HMACHasher: sha512.New},
			config: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 64)), GlobalSecretKeyID: "key-0001"},
			err:    oauth2.ErrTokenSignatureMismatch.Error(),
		},
		{
			name: "ShouldFailWhenTheKeyIDIsNotUnique",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{
				GlobalSecret:      []byte(rotatedSecret),
				GlobalSecretKeyID: "key-0001",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0001", Secret: []byte(validSecret)},
				},
			},
			err: "the HMAC key identifier 'key-0001' is not unique: more than one key is configured with it",
		},
		{
			name: "ShouldFailWhenTheRotatedSecretIsTooShort",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"},
			config: &oauth2.Config{
				GlobalSecret:      []byte(rotatedSecret),
				GlobalSecretKeyID: "key-0003",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0001", Secret: []byte(shortSecret)},
				},
			},
			err: "secret for signing HMAC is expected to be at least 32 byte long, got 31 byte",
		},
		{
			name:   "ShouldFailWhenTheSecretIsTooShortForTheHasher",
			have:   &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 64)), GlobalSecretKeyID: "key-0001", HMACHasher: sha512.New384},
			config: &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 47)), GlobalSecretKeyID: "key-0001", HMACHasher: sha512.New384},
			err:    "secret for signing HMAC is expected to be at least 48 byte long, got 47 byte",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			token, _, err := (&HMACKeyIDStrategy{Config: tc.have}).Generate(t.Context())
			require.NoError(t, err)

			err = (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), token)

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestHMACKeyIDStrategyValidateKeyLookup(t *testing.T) {
	token, _, err := (&HMACKeyIDStrategy{Config: &oauth2.Config{GlobalSecret: []byte(validSecret), GlobalSecretKeyID: "key-0001"}}).Generate(t.Context())
	require.NoError(t, err)

	testCases := []struct {
		name     string
		config   *keyLookupTestConfig
		have     string
		expected []string
		err      string
	}{
		{
			name:     "ShouldLookUpOnlyTheNamedKey",
			config:   &keyLookupTestConfig{},
			have:     token,
			expected: []string{"key-0001"},
		},
		{
			name:   "ShouldNotLookUpAKeyForAMalformedToken",
			config: &keyLookupTestConfig{},
			have:   "not-a-token",
			err:    oauth2.ErrInvalidTokenFormat.Error(),
		},
		{
			name:     "ShouldFailWhenTheLookupFails",
			config:   &keyLookupTestConfig{err: errors.New("lookup failed")},
			have:     token,
			expected: []string{"key-0001"},
			err:      "lookup failed",
		},
		{
			name:     "ShouldFailWhenAnotherKeyIsProvided",
			config:   &keyLookupTestConfig{key: &oauth2.HMACKey{ID: "key-0002", Secret: []byte(validSecret)}},
			have:     token,
			expected: []string{"key-0001"},
			err:      "the secret key for signing HMAC with the identifier 'key-0001' was requested, but the one with the identifier 'key-0002' was provided",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.config.Config = &oauth2.Config{
				GlobalSecret:      []byte(rotatedSecret),
				GlobalSecretKeyID: "key-0003",
				RotatedGlobalSecretKeys: []oauth2.HMACKey{
					{ID: "key-0002", Secret: []byte(otherSecret)},
					{ID: "key-0001", Secret: []byte(validSecret)},
				},
			}

			err := (&HMACKeyIDStrategy{Config: tc.config}).Validate(t.Context(), tc.have)

			assert.Equal(t, tc.expected, tc.config.ids)

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestHMACKeyIDStrategyFallback(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:      []byte(rotatedSecret),
		GlobalSecretKeyID: "key-0002",
		RotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "key-0001", Secret: []byte(validSecret)},
		},
	}

	fallback := &HMACStrategy{Config: config}

	token, signature, err := (&HMACKeyIDStrategy{Config: config}).Generate(t.Context())
	require.NoError(t, err)

	testCases := []struct {
		name     string
		strategy *HMACKeyIDStrategy
		have     string
		expected error
		err      string
	}{
		{
			name:     "ShouldValidateOwnToken",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     token,
		},
		{
			name:     "ShouldValidateTokenOfTheCurrentSecret",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenRotatedSecret,
		},
		{
			name:     "ShouldValidateTokenOfTheCurrentSecretWithSeparator",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenRotatedSecretSeparator,
		},
		{
			name:     "ShouldValidateTokenOfARotatedSecret",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenValidSecret,
		},
		{
			name:     "ShouldValidateTokenOfARotatedSecretWithSeparator",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenValidSecretSeparator,
		},
		{
			name:     "ShouldFailTokenOfTheCurrentSecretWithoutFallback",
			strategy: &HMACKeyIDStrategy{Config: config},
			have:     fixtureTokenRotatedSecret,
			expected: oauth2.ErrInvalidTokenFormat,
		},
		{
			name:     "ShouldFailTokenOfTheCurrentSecretWithSeparatorWithoutFallback",
			strategy: &HMACKeyIDStrategy{Config: config},
			have:     fixtureTokenRotatedSecretSeparator,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfAnUnknownSecret",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenOtherSecret,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailTokenOfAnUnknownSecretWithSeparator",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     fixtureTokenOtherSecretSeparator,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailOwnTokenWithTamperedEntropy",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     "key-0002_AAAAA." + signature,
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailOwnTokenWithUnknownKeyID",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     "key-0009" + strings.TrimPrefix(token, "key-0002"),
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name:     "ShouldFailMalformedToken",
			strategy: &HMACKeyIDStrategy{Config: config, Fallback: fallback},
			have:     "not-a-token",
			expected: oauth2.ErrInvalidTokenFormat,
		},
		{
			name:     "ShouldNotFallBackWhenTheLookupFails",
			strategy: &HMACKeyIDStrategy{Config: &keyLookupTestConfig{Config: config, err: errors.New("lookup failed")}, Fallback: fallback},
			have:     fixtureTokenValidSecretSeparator,
			err:      "lookup failed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.strategy.Validate(t.Context(), tc.have)

			switch {
			case tc.err != "":
				assert.EqualError(t, err, tc.err)
			case tc.expected != nil:
				assert.ErrorIs(t, err, tc.expected)
			default:
				assert.NoError(t, err)
			}
		})
	}
}

func TestHMACKeyIDStrategyGenerateHMACForString(t *testing.T) {
	testCases := []struct {
		name     string
		have     *oauth2.Config
		expected string
		err      string
	}{
		{
			name:     "ShouldGenerateSHA512256",
			have:     newKeyIDTestConfig("", nil, 32),
			expected: fixtureHMACForString,
		},
		{
			name: "ShouldFailWithoutKeyID",
			have: &oauth2.Config{GlobalSecret: []byte(validSecret)},
			err:  "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := (&HMACKeyIDStrategy{Config: tc.have}).GenerateHMACForString(t.Context(), "example")

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Empty(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)

			legacy, err := (&HMACStrategy{Config: tc.have}).GenerateHMACForString(t.Context(), "example")
			require.NoError(t, err)
			assert.Equal(t, tc.expected, legacy)
		})
	}
}

func TestHMACKeyIDStrategyKeyIDAndSignature(t *testing.T) {
	testCases := []struct {
		name      string
		have      string
		expected  string
		signature string
	}{
		{name: "ShouldReturnBoth", have: "key-0001_abc.def", expected: "key-0001", signature: "def"},
		{name: "ShouldReturnSignatureWithoutKeyID", have: "abc.def", signature: "def"},
		{name: "ShouldReturnSignatureWithInvalidKeyID", have: "key_abc.def", signature: "def"},
		{name: "ShouldReturnNeitherWithoutSignature", have: "key-0001_abc"},
		{name: "ShouldReturnNeitherWithThreeParts", have: "key-0001_abc.def.ghi"},
		{name: "ShouldReturnNeitherWhenEmpty", have: ""},
	}

	strategy := &HMACKeyIDStrategy{}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, strategy.KeyID(tc.have))
			assert.Equal(t, tc.signature, strategy.Signature(tc.have))
		})
	}
}

func TestIsValidKeyID(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "ShouldAcceptLettersDigitsAndHyphens", have: "Key-0001", expected: true},
		{name: "ShouldAcceptShortest", have: "12345678", expected: true},
		{name: "ShouldAcceptLongest", have: strings.Repeat("a", 64), expected: true},
		{name: "ShouldRejectEmpty", have: ""},
		{name: "ShouldRejectTooShort", have: "1234567"},
		{name: "ShouldRejectTooLong", have: strings.Repeat("a", 65)},
		{name: "ShouldRejectSeparator", have: "key_0001"},
		{name: "ShouldRejectPeriod", have: "key.0001"},
		{name: "ShouldRejectSpace", have: "key 0001"},
		{name: "ShouldRejectNonASCII", have: "kéy-0001"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsValidKeyID(tc.have))
		})
	}
}

func TestGenerateHMACRFC4231(t *testing.T) {
	testCases := []struct {
		name     string
		key      string
		have     string
		expected map[string]string
	}{
		// RFC 4231 Section 4.2.
		{
			name: "ShouldComputeTestCase1",
			key:  strings.Repeat("0b", 20),
			have: "4869205468657265",
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
				oauth2.HMACAlgorithmHS384: "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
				oauth2.HMACAlgorithmHS512: "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
			},
		},
		// RFC 4231 Section 4.3.
		{
			name: "ShouldComputeTestCase2",
			key:  "4a656665",
			have: "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
				oauth2.HMACAlgorithmHS384: "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
				oauth2.HMACAlgorithmHS512: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
			},
		},
		// RFC 4231 Section 4.4.
		{
			name: "ShouldComputeTestCase3",
			key:  strings.Repeat("aa", 20),
			have: strings.Repeat("dd", 50),
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
				oauth2.HMACAlgorithmHS384: "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
				oauth2.HMACAlgorithmHS512: "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
			},
		},
		// RFC 4231 Section 4.5.
		{
			name: "ShouldComputeTestCase4",
			key:  "0102030405060708090a0b0c0d0e0f10111213141516171819",
			have: strings.Repeat("cd", 50),
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
				oauth2.HMACAlgorithmHS384: "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
				oauth2.HMACAlgorithmHS512: "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
			},
		},
		// RFC 4231 Section 4.7.
		{
			name: "ShouldComputeTestCase6",
			key:  strings.Repeat("aa", 131),
			have: "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
				oauth2.HMACAlgorithmHS384: "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
				oauth2.HMACAlgorithmHS512: "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
			},
		},
		// RFC 4231 Section 4.8.
		{
			name: "ShouldComputeTestCase7",
			key:  strings.Repeat("aa", 131),
			have: "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
			expected: map[string]string{
				oauth2.HMACAlgorithmHS256: "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
				oauth2.HMACAlgorithmHS384: "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
				oauth2.HMACAlgorithmHS512: "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
			},
		},
	}

	hashers := map[string]func() hash.Hash{
		oauth2.HMACAlgorithmHS256: sha256.New,
		oauth2.HMACAlgorithmHS384: sha512.New384,
		oauth2.HMACAlgorithmHS512: sha512.New,
	}

	strategy := &HMACKeyIDStrategy{Config: &oauth2.Config{}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := hex.DecodeString(tc.key)
			require.NoError(t, err)

			data, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			for algorithm, expected := range tc.expected {
				assert.Equal(t, expected, hex.EncodeToString(generateHMAC(hashers[algorithm], data, key)), algorithm)

				if len(key) < sha512.Size {
					continue
				}

				hasher, err := strategy.keyHasher(t.Context(), &oauth2.HMACKey{ID: "key-0001", Algorithm: algorithm, Secret: key})
				require.NoError(t, err)

				assert.Equal(t, expected, hex.EncodeToString(generateHMAC(hasher, data, key)), algorithm)
			}
		})
	}
}

func newKeyIDTestConfig(algorithm string, hasher func() hash.Hash, length int) *oauth2.Config {
	return &oauth2.Config{
		GlobalSecret:      []byte(strings.Repeat("a", length)),
		GlobalSecretKeyID: "key-0001",
		HMACAlgorithm:     algorithm,
		HMACHasher:        hasher,
	}
}

type keyLookupTestConfig struct {
	*oauth2.Config

	ids []string
	key *oauth2.HMACKey
	err error
}

func (c *keyLookupTestConfig) GetGlobalSecretKeyByID(ctx context.Context, id string) (*oauth2.HMACKey, error) {
	c.ids = append(c.ids, id)

	if c.err != nil {
		return nil, c.err
	}

	if c.key != nil {
		return c.key, nil
	}

	return c.Config.GetGlobalSecretKeyByID(ctx, id)
}

type signingKeyTestConfig struct {
	*oauth2.Config

	key *oauth2.HMACKey
	err error
}

func (c *signingKeyTestConfig) GetGlobalSecretKey(context.Context, string) (*oauth2.HMACKey, error) {
	return c.key, c.err
}
