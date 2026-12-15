// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"crypto/mldsa"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

func TestOptionsAlgorithms(t *testing.T) {
	s := testNewSimple(t)

	unsupported := func() *federation.Options {
		opts := s.f.Options()

		opts.Algorithms = []jose.SignatureAlgorithm{jose.HS256, "none", "ES256K"}

		return opts
	}

	anchors := []federation.TrustAnchor{s.ta.TrustAnchor()}

	testCases := []struct {
		name string
		call func(opts *federation.Options) error
	}{
		{"ShouldRefuseToParseEntityStatement", func(opts *federation.Options) error {
			_, err := federation.ParseEntityStatement(s.rp.Configuration(), federation.KindEntityStatement, opts)

			return err
		}},
		{"ShouldRefuseToValidateTrustChain", func(opts *federation.Options) error {
			_, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), anchors, opts)

			return err
		}},
		{"ShouldRefuseToMakeChainResolver", func(opts *federation.Options) error {
			_, err := federation.NewChainResolver(federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient()}, TrustAnchors: anchors, Options: opts})

			return err
		}},
		{"ShouldRefuseToParseTrustMark", func(opts *federation.Options) error {
			mark := testSignTyped(t, s.im, federation.TypeTrustMark, map[string]any{"iss": testIntermediateID, "sub": testLeafID, "trust_mark_type": testMarkOpen, "iat": s.f.Now().Unix()})

			_, err := federation.ParseTrustMark(mark, opts)

			return err
		}},
		{"ShouldRefuseToVerifySignedJWKS", func(opts *federation.Options) error {
			_, _, err := federation.VerifySignedJWKS("a.b.c", testLeafID, s.rp.TrustAnchor().Keys, opts)

			return err
		}},
		{"ShouldRefuseToVerifyEndpointClientAssertion", func(opts *federation.Options) error {
			_, _, _, err := federation.VerifyEndpointClientAssertion("a.b.c", testLeafID, s.rp.TrustAnchor().Keys, opts)

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call(unsupported())

			testAssertError(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "Algorithms")
		})
	}

	t.Run("ShouldAcceptAlgorithmsOfWhichOneIsSupported", func(t *testing.T) {
		opts := s.f.Options()

		opts.Algorithms = []jose.SignatureAlgorithm{jose.HS256, jose.EdDSA}

		_, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), anchors, opts)

		assert.NoError(t, err)
	})
}

func TestOptionsSignatureAlgorithms(t *testing.T) {
	defaults := []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

	testCases := []struct {
		name     string
		opts     *federation.Options
		expected []jose.SignatureAlgorithm
	}{
		{"ShouldReturnTheDefaultsForNilOptions", nil, defaults},
		{"ShouldReturnTheDefaultsWithoutAlgorithms", &federation.Options{}, defaults},
		{"ShouldReturnTheAlgorithmsInTheirOrder", &federation.Options{Algorithms: []jose.SignatureAlgorithm{jose.ES512, jose.RS384}}, []jose.SignatureAlgorithm{jose.ES512, jose.RS384}},
		{"ShouldLeaveOutWhatIsNeverAccepted", &federation.Options{Algorithms: []jose.SignatureAlgorithm{"none", jose.HS256, jose.ES256, "ES256K", jose.ES256}}, []jose.SignatureAlgorithm{jose.ES256}},
		{"ShouldReturnNoneForOptionsWhichAreRefused", &federation.Options{Algorithms: []jose.SignatureAlgorithm{jose.HS256, "none"}}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.opts.SignatureAlgorithms())
		})
	}

	t.Run("ShouldReturnACopy", func(t *testing.T) {
		(*federation.Options)(nil).SignatureAlgorithms()[0] = jose.HS256

		assert.Equal(t, defaults, (*federation.Options)(nil).SignatureAlgorithms())
	})
}

func TestTrustAnchorKeyWithoutUsableAlgorithm(t *testing.T) {
	s := testNewSimple(t)

	private, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	testCases := []struct {
		name string
		keys []jose.JSONWebKey
		opts func(opts *federation.Options)
		text string
	}{
		{"ShouldRefuseMLDSAKeyWithoutAlgorithm", []jose.JSONWebKey{{Key: private.PublicKey(), KeyID: "pq"}}, nil, "index 0"},
		{"ShouldRefuseMLDSAKeyBesideAKeyWhichIsUsable", append(s.ta.TrustAnchor().Keys.Keys, jose.JSONWebKey{Key: private.PublicKey(), KeyID: "pq"}), nil, "index 1"},
		{"ShouldRefuseKeyWithoutAlgorithmWhoseTypeHasNoAcceptedAlgorithm", s.ta.TrustAnchor().Keys.Keys, func(opts *federation.Options) {
			opts.Algorithms = []jose.SignatureAlgorithm{jose.ES256}
		}, "index 0"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := s.f.Options()

			if tc.opts != nil {
				tc.opts(opts)
			}

			anchors := []federation.TrustAnchor{{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{Keys: tc.keys}}}

			_, err := federation.NewChainResolver(federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient()}, TrustAnchors: anchors, Options: opts})

			testAssertError(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, tc.text)

			_, err = federation.ValidateTrustChain(s.rp.Chain(testAnchorID), anchors, opts)

			testAssertError(t, err, federation.ErrServerError)
		})
	}
}

func TestSuppliedStatementSize(t *testing.T) {
	s := testNewSimple(t)

	pad := func(size int) {
		s.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"pad": strings.Repeat("a", size)}})
	}

	anchors := []federation.TrustAnchor{s.ta.TrustAnchor()}

	t.Run("ShouldAcceptStatementOfTheLargestSize", func(t *testing.T) {
		size := 48600

		for pad(size); len(s.rp.Configuration()) < int(federation.DefaultMaxBodyBytes); pad(size) {
			size++
		}

		pad(size - 1)

		raw := s.rp.Chain(testAnchorID)

		require.LessOrEqual(t, len(raw[0]), int(federation.DefaultMaxBodyBytes))
		require.Greater(t, len(raw[0]), int(federation.DefaultMaxBodyBytes)-8)

		_, err := federation.ValidateTrustChain(raw, anchors, s.f.Options())

		assert.NoError(t, err)
	})

	pad(100000)

	raw := s.rp.Chain(testAnchorID)

	t.Run("ShouldRefuseToParseStatementWhichIsLarger", func(t *testing.T) {
		_, err := federation.ParseEntityStatement(raw[0], federation.KindEntityStatement, s.f.Options())

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "larger")
	})

	t.Run("ShouldRefuseTrustChainWithStatementWhichIsLarger", func(t *testing.T) {
		_, err := federation.ValidateTrustChain(raw, anchors, s.f.Options())

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "larger")
	})

	t.Run("ShouldRefuseTrustChainOfResolveOptionWithStatementWhichIsLarger", func(t *testing.T) {
		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseEntityConfigurationOfResolveOptionWhichIsLarger", func(t *testing.T) {
		before := s.f.Requests("")

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithEntityConfiguration(raw[0]))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "larger")
		assert.Zero(t, s.f.Requests("")-before)
	})
}
