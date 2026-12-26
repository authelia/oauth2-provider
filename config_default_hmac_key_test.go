// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2"
)

func TestConfigGetGlobalSecretKey(t *testing.T) {
	testCases := []struct {
		name     string
		config   *oauth2.Config
		have     string
		expected *oauth2.HMACKey
	}{
		{
			name:     "ShouldReturnTheGlobalSecretWithoutAnAlgorithm",
			config:   newHMACKeyTestConfig(),
			expected: &oauth2.HMACKey{ID: "k3", Algorithm: "HS256", Secret: []byte("current")},
		},
		{
			name:     "ShouldReturnTheGlobalSecretForTheConfiguredAlgorithm",
			config:   newHMACKeyTestConfig(),
			have:     oauth2.HMACAlgorithmHS256,
			expected: &oauth2.HMACKey{ID: "k3", Algorithm: "HS256", Secret: []byte("current")},
		},
		{
			name:     "ShouldReturnTheFirstAdditionalKeyOfTheAlgorithm",
			config:   newHMACKeyTestConfig(),
			have:     oauth2.HMACAlgorithmHS512,
			expected: &oauth2.HMACKey{ID: "k512", Algorithm: "HS512", Secret: []byte("longer")},
		},
		{
			name:   "ShouldReturnNoKeyForAnAlgorithmWithoutOne",
			config: newHMACKeyTestConfig(),
			have:   oauth2.HMACAlgorithmHS384,
		},
		{
			name:     "ShouldReturnTheGlobalSecretWithoutAConfiguredAlgorithm",
			config:   &oauth2.Config{GlobalSecret: []byte("current"), GlobalSecretKeyID: "k1"},
			expected: &oauth2.HMACKey{ID: "k1", Secret: []byte("current")},
		},
		{
			name:   "ShouldNotReturnARotatedKeyOfTheAlgorithm",
			config: &oauth2.Config{GlobalSecret: []byte("current"), GlobalSecretKeyID: "k2", RotatedGlobalSecretKeys: []oauth2.HMACKey{{ID: "k1", Algorithm: "HS512", Secret: []byte("first")}}},
			have:   oauth2.HMACAlgorithmHS512,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.config.GetGlobalSecretKey(t.Context(), tc.have)

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestConfigGetGlobalSecretKeyByID(t *testing.T) {
	testCases := []struct {
		name     string
		config   *oauth2.Config
		have     string
		expected *oauth2.HMACKey
		err      string
	}{
		{
			name:     "ShouldReturnTheGlobalSecret",
			config:   newHMACKeyTestConfig(),
			have:     "k3",
			expected: &oauth2.HMACKey{ID: "k3", Algorithm: "HS256", Secret: []byte("current")},
		},
		{
			name:     "ShouldReturnAnAdditionalKey",
			config:   newHMACKeyTestConfig(),
			have:     "k512",
			expected: &oauth2.HMACKey{ID: "k512", Algorithm: "HS512", Secret: []byte("longer")},
		},
		{
			name:     "ShouldReturnARotatedKey",
			config:   newHMACKeyTestConfig(),
			have:     "k1",
			expected: &oauth2.HMACKey{ID: "k1", Secret: []byte("first")},
		},
		{
			name:   "ShouldReturnNoKeyForAnEmptyIdentifier",
			config: &oauth2.Config{GlobalSecret: []byte("current")},
		},
		{
			name:   "ShouldReturnNoKeyForAnUnknownIdentifier",
			config: newHMACKeyTestConfig(),
			have:   "k4",
		},
		{
			name:   "ShouldReturnNoKeyForAClientRegistrationKey",
			config: newHMACKeyTestConfig(),
			have:   "r2",
		},
		{
			name:   "ShouldReturnNoKeyForARotatedClientRegistrationKey",
			config: newHMACKeyTestConfig(),
			have:   "r1",
		},
		{
			name:   "ShouldFailWhenARotatedKeyHasTheIdentifierOfTheGlobalSecret",
			config: newHMACKeyTestDuplicateConfig(),
			have:   "k1",
			err:    "the HMAC key identifier 'k1' is not unique: more than one key is configured with it",
		},
		{
			name:   "ShouldFailWhenTwoRotatedKeysHaveTheIdentifier",
			config: newHMACKeyTestDuplicateConfig(),
			have:   "k2",
			err:    "the HMAC key identifier 'k2' is not unique: more than one key is configured with it",
		},
		{
			name:   "ShouldFailWhenARotatedKeyHasTheIdentifierOfAnAdditionalKey",
			config: newHMACKeyTestDuplicateConfig(),
			have:   "k3",
			err:    "the HMAC key identifier 'k3' is not unique: more than one key is configured with it",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.config.GetGlobalSecretKeyByID(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestConfigGetRFC7591ClientRegistrationGlobalSecretKey(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected *oauth2.HMACKey
	}{
		{
			name:     "ShouldReturnTheSecretWithoutAnAlgorithm",
			expected: &oauth2.HMACKey{ID: "r2", Algorithm: "HS256", Secret: []byte("registration")},
		},
		{
			name:     "ShouldReturnTheSecretForTheConfiguredAlgorithm",
			have:     oauth2.HMACAlgorithmHS256,
			expected: &oauth2.HMACKey{ID: "r2", Algorithm: "HS256", Secret: []byte("registration")},
		},
		{
			name: "ShouldReturnNoKeyForAnotherAlgorithm",
			have: oauth2.HMACAlgorithmHS512,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := newHMACKeyTestConfig().GetRFC7591ClientRegistrationGlobalSecretKey(t.Context(), tc.have)

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestConfigGetRFC7591ClientRegistrationGlobalSecretKeyByID(t *testing.T) {
	testCases := []struct {
		name     string
		config   *oauth2.Config
		have     string
		expected *oauth2.HMACKey
		err      string
	}{
		{
			name:     "ShouldReturnTheSecret",
			config:   newHMACKeyTestConfig(),
			have:     "r2",
			expected: &oauth2.HMACKey{ID: "r2", Algorithm: "HS256", Secret: []byte("registration")},
		},
		{
			name:     "ShouldReturnARotatedKey",
			config:   newHMACKeyTestConfig(),
			have:     "r1",
			expected: &oauth2.HMACKey{ID: "r1", Secret: []byte("registration-first")},
		},
		{
			name:   "ShouldReturnNoKeyForAnEmptyIdentifier",
			config: &oauth2.Config{RFC7591ClientRegistrationGlobalSecret: []byte("registration")},
		},
		{
			name:   "ShouldReturnNoKeyForAGlobalSecretKey",
			config: newHMACKeyTestConfig(),
			have:   "k1",
		},
		{
			name:   "ShouldFailWhenARotatedKeyHasTheIdentifierOfTheSecret",
			config: newHMACKeyTestDuplicateConfig(),
			have:   "r1",
			err:    "the HMAC key identifier 'r1' is not unique: more than one key is configured with it",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.config.GetRFC7591ClientRegistrationGlobalSecretKeyByID(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestConfigGetRotatedSecretKeys(t *testing.T) {
	testCases := []struct {
		name         string
		have         *oauth2.Config
		expected     []oauth2.HMACKey
		registration []oauth2.HMACKey
		algorithm    string
	}{
		{
			name:         "ShouldReturnTheRotatedKeys",
			have:         newHMACKeyTestConfig(),
			expected:     []oauth2.HMACKey{{ID: "k2", Secret: []byte("second")}, {ID: "k1", Secret: []byte("first")}},
			registration: []oauth2.HMACKey{{ID: "r1", Secret: []byte("registration-first")}},
			algorithm:    oauth2.HMACAlgorithmHS256,
		},
		{
			name: "ShouldReturnNoneWithoutAny",
			have: &oauth2.Config{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.GetRotatedGlobalSecretKeys(t.Context())

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, actual)

			actual, err = tc.have.GetRFC7591ClientRegistrationRotatedGlobalSecretKeys(t.Context())

			assert.NoError(t, err)
			assert.Equal(t, tc.registration, actual)

			assert.Equal(t, tc.algorithm, tc.have.GetHMACAlgorithm(t.Context()))
		})
	}
}

func TestGetGlobalSecret(t *testing.T) {
	testCases := []struct {
		name     string
		have     oauth2.GlobalSecretKeyProvider
		expected []byte
		err      string
	}{
		{
			name:     "ShouldReturnTheSecretOfTheKey",
			have:     newHMACKeyTestConfig(),
			expected: []byte("current"),
		},
		{
			name: "ShouldReturnNoSecretWithoutOne",
			have: &oauth2.Config{},
		},
		{
			name: "ShouldReturnNoSecretWithoutAKey",
			have: &hmacKeyTestProvider{},
		},
		{
			name: "ShouldFailWhenTheProviderFails",
			have: &hmacKeyTestProvider{err: errors.New("lookup failed")},
			err:  "lookup failed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := oauth2.GetGlobalSecret(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestGetRotatedGlobalSecrets(t *testing.T) {
	testCases := []struct {
		name     string
		have     oauth2.GlobalSecretKeyProvider
		expected [][]byte
		err      string
	}{
		{
			name:     "ShouldReturnTheSecretOfEachKey",
			have:     newHMACKeyTestConfig(),
			expected: [][]byte{[]byte("second"), []byte("first")},
		},
		{
			name: "ShouldReturnNoSecretsWithoutAny",
			have: &oauth2.Config{},
		},
		{
			name: "ShouldFailWhenTheProviderFails",
			have: &hmacKeyTestProvider{err: errors.New("lookup failed")},
			err:  "lookup failed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := oauth2.GetRotatedGlobalSecrets(t.Context(), tc.have)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func newHMACKeyTestConfig() *oauth2.Config {
	return &oauth2.Config{
		GlobalSecret:      []byte("current"),
		GlobalSecretKeyID: "k3",
		HMACAlgorithm:     oauth2.HMACAlgorithmHS256,
		AdditionalGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "k512", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte("longer")},
			{ID: "k512-second", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte("longest")},
		},
		RotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "k2", Secret: []byte("second")},
			{ID: "k1", Secret: []byte("first")},
		},
		RFC7591ClientRegistrationGlobalSecret:      []byte("registration"),
		RFC7591ClientRegistrationGlobalSecretKeyID: "r2",
		RFC7591ClientRegistrationRotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "r1", Secret: []byte("registration-first")},
		},
	}
}

func newHMACKeyTestDuplicateConfig() *oauth2.Config {
	return &oauth2.Config{
		GlobalSecret:      []byte("current"),
		GlobalSecretKeyID: "k1",
		AdditionalGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "k3", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte("longer")},
		},
		RotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "k2", Secret: []byte("second")},
			{ID: "k2", Secret: []byte("another")},
			{ID: "k1", Secret: []byte("first")},
			{ID: "k3", Secret: []byte("third")},
		},
		RFC7591ClientRegistrationGlobalSecretKeyID: "r1",
		RFC7591ClientRegistrationRotatedGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "r1", Secret: []byte("registration-first")},
		},
	}
}

type hmacKeyTestProvider struct {
	err error
}

func (p *hmacKeyTestProvider) GetGlobalSecretKey(context.Context, string) (*oauth2.HMACKey, error) {
	return nil, p.err
}

func (p *hmacKeyTestProvider) GetGlobalSecretKeyByID(context.Context, string) (*oauth2.HMACKey, error) {
	return nil, p.err
}

func (p *hmacKeyTestProvider) GetRotatedGlobalSecretKeys(context.Context) ([]oauth2.HMACKey, error) {
	return nil, p.err
}
