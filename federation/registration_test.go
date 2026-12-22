// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestValidateRegistrationTrustChain(t *testing.T) {
	s := testNewSimple(t)

	anchors := []federation.TrustAnchor{s.ta.TrustAnchor()}

	request := testRegistrationRequest(t, s, nil)

	raw := s.rp.Chain(testAnchorID)

	raw[0] = request

	t.Run("ShouldAcceptRequestAsTheFirstStatement", func(t *testing.T) {
		for _, have := range [][]string{raw, raw[:3]} {
			chain, err := federation.ValidateRegistrationTrustChain(have, anchors, s.f.Options())
			require.NoError(t, err)

			assert.Equal(t, testLeafID, chain.Subject)
			assert.Equal(t, testAnchorID, chain.TrustAnchor)
			assert.Equal(t, []string{testProviderID}, chain.Statements[0].Audience)
			assert.Equal(t, have, chain.Raw())
			assert.True(t, chain.IsRegistrationRequest())
			assert.Equal(t, "a", chain.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_name"])
		}
	})

	t.Run("ShouldAcceptRequestWithTrustChainHeaders", func(t *testing.T) {
		have := s.rp.Chain(testAnchorID)

		have[0] = testRegistrationRequest(t, s, &federation.StatementSigning{TrustChain: raw, PeerTrustChain: s.im.Chain(testAnchorID)})

		chain, err := federation.ValidateRegistrationTrustChain(have, anchors, s.f.Options())
		require.NoError(t, err)

		assert.Equal(t, raw, chain.Statements[0].TrustChainHeader())
		assert.Equal(t, s.im.Chain(testAnchorID), chain.Statements[0].PeerTrustChainHeader())
	})

	t.Run("ShouldNotReportOrdinaryChainAsRequest", func(t *testing.T) {
		chain, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), anchors, s.f.Options())
		require.NoError(t, err)

		assert.False(t, chain.IsRegistrationRequest())
		assert.False(t, (*federation.TrustChain)(nil).IsRegistrationRequest())
	})

	t.Run("ShouldRefuseRequestByDefault", func(t *testing.T) {
		_, err := federation.ValidateTrustChain(raw, anchors, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'aud'")
	})

	t.Run("ShouldRefuseEntityConfigurationAsTheRequest", func(t *testing.T) {
		_, err := federation.ValidateRegistrationTrustChain(s.rp.Chain(testAnchorID), anchors, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'aud'")
	})

	t.Run("ShouldRefuseRequestAsAnotherStatement", func(t *testing.T) {
		have := []string{request, request, raw[1], raw[2]}

		_, err := federation.ValidateRegistrationTrustChain(have, anchors, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseRequestWhichAnotherKeySigns", func(t *testing.T) {
		statement := testRegistrationStatement(s)

		statement.JWKS = s.im.TrustAnchor().Keys

		forged, err := federation.SignEntityStatement(t.Context(), s.im.Signer(), statement, federation.KindExplicitRegistrationRequest, nil, s.f.Options())
		require.NoError(t, err)

		_, err = federation.ValidateRegistrationTrustChain([]string{forged, raw[1], raw[2]}, anchors, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseTrustChainOfARequestWhereTheEntityConfigurationOfItsSubjectIsUsed", func(t *testing.T) {
		chain, err := federation.ValidateRegistrationTrustChain(raw, anchors, s.f.Options())
		require.NoError(t, err)

		ordinary, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), anchors, s.f.Options())
		require.NoError(t, err)

		client := &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: s.f.HTTPClient()}}

		_, err = client.TrustMarkStatus(t.Context(), ordinary, "a.b.c", s.f.Options())
		testAssertError(t, err, federation.ErrInvalidMetadata)

		_, err = client.TrustMarkStatus(t.Context(), chain, "a.b.c", s.f.Options())
		testAssertError(t, err, federation.ErrServerError)

		_, err = federation.ValidateTrustChain(chain.Raw(), anchors, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		assert.Equal(t, 0, s.f.Requests(""))
	})
}

func TestResolveWithRegistrationRequest(t *testing.T) {
	t.Run("ShouldDiscoverTrustChainOfTheRequestAndNeverStoreIt", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		request := testRegistrationRequest(t, s, nil)

		chains, err := resolver.ResolveAll(t.Context(), testLeafID, federation.WithRegistrationRequest(request))
		require.NoError(t, err)
		require.Len(t, chains, 1)

		assert.Equal(t, request, chains[0].Raw()[0])
		assert.Equal(t, []string{testProviderID}, chains[0].Statements[0].Audience)
		assert.Equal(t, 0, s.f.Requests(testLeafHost))

		for _, key := range cache.keys() {
			assert.NotEqual(t, request, cache.get(key[0], key[1]))
			assert.NotEqual(t, [2]string{testLeafID, testLeafID}, key)
		}

		assert.NotEmpty(t, cache.keys())

		_, err = federation.ValidateTrustChain(chains[0].Raw(), []federation.TrustAnchor{s.ta.TrustAnchor()}, s.f.Options())
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		ordinary, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, s.rp.Configuration(), ordinary.Raw()[0])
		assert.Equal(t, 1, s.f.Requests(testLeafHost))
	})

	t.Run("ShouldRefuseRequestAsAnEntityConfiguration", func(t *testing.T) {
		s := testNewSimple(t)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithEntityConfiguration(testRegistrationRequest(t, s, nil)))
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		assert.Equal(t, 0, s.f.Requests(""))
	})

	t.Run("ShouldRefuseEntityConfigurationAsARequest", func(t *testing.T) {
		s := testNewSimple(t)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithRegistrationRequest(s.rp.Configuration()))
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		assert.Equal(t, 0, s.f.Requests(""))
	})

	t.Run("ShouldRefuseRequestOfAnotherSubject", func(t *testing.T) {
		s := testNewSimple(t)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testIntermediateID, federation.WithRegistrationRequest(testRegistrationRequest(t, s, nil)))
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		assert.Equal(t, 0, s.f.Requests(""))
	})

	t.Run("ShouldMakeNoRequestWithTrustChainOfTheRequest", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		raw := s.rp.Chain(testAnchorID)

		raw[0] = testRegistrationRequest(t, s, nil)

		chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithRegistrationRequest(raw[0]), federation.WithTrustChain(raw))
		require.NoError(t, err)

		assert.Equal(t, raw, chain.Raw())
		assert.Equal(t, 0, s.f.Requests(""))
		assert.Empty(t, cache.keys())
	})
}

func TestChainResolverValidateTrustChain(t *testing.T) {
	s := testNewSimple(t)

	other := s.f.AddEntity("https://other-ta.example")

	cache := &testCache{}

	resolver := testNewResolver(t, s.f, func(config *federation.ChainResolverConfig) { config.Cache, config.MaxPathLength = cache, 1 }, s.ta, other)

	raw := s.rp.Chain(testAnchorID)

	request := testRegistrationRequest(t, s, nil)

	registration := append([]string{request}, raw[1:]...)

	below := s.f.AddEntity("https://below.example", testLeafID)

	testCases := []struct {
		name string
		raw  []string
		opts []federation.ResolveOption
		err  *federation.Error
	}{
		{name: "ShouldAcceptTrustChain", raw: raw},
		{name: "ShouldAcceptTrustChainWithoutTheEntityConfigurationOfTheTrustAnchor", raw: raw[:3]},
		{name: "ShouldAcceptTrustChainOfAnotherSubject", raw: s.im.Chain(testAnchorID)},
		{name: "ShouldAcceptTrustChainToATrustAnchorWhichIsNamed", raw: raw, opts: []federation.ResolveOption{federation.WithTrustAnchors(testAnchorID)}},
		{name: "ShouldAcceptTrustChainWhichBeginsWithTheEntityConfiguration", raw: raw, opts: []federation.ResolveOption{federation.WithEntityConfiguration(raw[0])}},
		{name: "ShouldAcceptTrustChainOfARegistrationRequest", raw: registration, opts: []federation.ResolveOption{federation.WithRegistrationRequest(request)}},
		{name: "ShouldIgnoreTrustChainOfTheOptions", raw: raw, opts: []federation.ResolveOption{federation.WithTrustChain(s.im.Chain(testAnchorID))}},
		{name: "ShouldRefuseTrustChainWhichIsEmpty", err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustChainToATrustAnchorWhichIsNotNamed", raw: raw, opts: []federation.ResolveOption{federation.WithTrustAnchors(other.ID())}, err: federation.ErrInvalidTrustAnchor},
		{name: "ShouldRefuseTrustAnchorWhichIsNotTrusted", raw: raw, opts: []federation.ResolveOption{federation.WithTrustAnchors(testEvilID)}, err: federation.ErrInvalidTrustAnchor},
		{name: "ShouldRefuseTrustChainWhichDoesNotBeginWithTheEntityConfiguration", raw: raw, opts: []federation.ResolveOption{federation.WithEntityConfiguration(s.im.Configuration())}, err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustChainOfARegistrationRequestByDefault", raw: registration, err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustChainOfARegistrationRequestAsAnEntityConfiguration", raw: registration, opts: []federation.ResolveOption{federation.WithEntityConfiguration(request)}, err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustChainWithMoreIntermediateEntitiesThanMaxPathLength", raw: below.Chain(testAnchorID), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustChainWithAStatementWhichIsNotSigned", raw: []string{raw[0], testChangeSignature(t, raw[1]), raw[2]}, err: federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := resolver.ValidateTrustChain(tc.raw, tc.opts...)

			assert.Equal(t, 0, s.f.Requests(""))
			assert.Empty(t, cache.keys())
			assert.Equal(t, 0, cache.gets)

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Nil(t, chain)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, tc.raw, chain.Raw())
			assert.Equal(t, testAnchorID, chain.TrustAnchor)
		})
	}

	t.Run("ShouldRefuseResolverWhichWasNotMade", func(t *testing.T) {
		for _, have := range []*federation.ChainResolver{nil, {}} {
			_, err := have.ValidateTrustChain(raw)
			testAssertError(t, err, federation.ErrServerError)
		}
	})
}

func TestChainResolverTrustAnchors(t *testing.T) {
	s := testNewSimple(t)

	other := s.f.AddEntity("https://other-ta.example")

	resolver := testNewResolver(t, s.f, nil, s.ta, other)

	ids := resolver.TrustAnchors()

	assert.Equal(t, []string{testAnchorID, other.ID()}, ids)

	ids[0] = testEvilID

	assert.Equal(t, []string{testAnchorID, other.ID()}, resolver.TrustAnchors())

	_, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors(testAnchorID))
	require.NoError(t, err)

	assert.Nil(t, (*federation.ChainResolver)(nil).TrustAnchors())
	assert.Empty(t, (&federation.ChainResolver{}).TrustAnchors())
}

func TestChainResolverTrustAnchorKeys(t *testing.T) {
	s := testNewSimple(t)

	other := s.f.AddEntity("https://other-ta.example")

	resolver := testNewResolver(t, s.f, nil, s.ta, other)

	keys := resolver.TrustAnchorKeys(testAnchorID)

	require.NotNil(t, keys)
	require.Len(t, keys.Keys, 1)

	expected := s.ta.TrustAnchor().Keys.Keys[0]

	assert.Equal(t, expected.KeyID, keys.Keys[0].KeyID)
	assert.Equal(t, expected.Key, keys.Keys[0].Key)

	keys.Keys[0].KeyID = testEvilID
	keys.Keys = append(keys.Keys, other.TrustAnchor().Keys.Keys...)

	again := resolver.TrustAnchorKeys(testAnchorID)

	require.Len(t, again.Keys, 1)
	assert.Equal(t, expected.KeyID, again.Keys[0].KeyID)
	assert.NotSame(t, keys, again)

	_, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors(testAnchorID))
	require.NoError(t, err)

	assert.Equal(t, other.TrustAnchor().Keys.Keys[0].KeyID, resolver.TrustAnchorKeys(other.ID()).Keys[0].KeyID)
	assert.Nil(t, resolver.TrustAnchorKeys(testLeafID))
	assert.Nil(t, resolver.TrustAnchorKeys(""))
	assert.Nil(t, (*federation.ChainResolver)(nil).TrustAnchorKeys(testAnchorID))
	assert.Nil(t, (&federation.ChainResolver{}).TrustAnchorKeys(testAnchorID))
}

func TestChainResolverTrustAnchorKeysCopiesTheKeyMaterial(t *testing.T) {
	s := testNewSimple(t)

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	public := &private.PublicKey

	expected := new(big.Int).Set(public.N)

	resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: s.f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "rsa", Algorithm: string(jose.PS256)}}}}},
		Options:      s.f.Options(),
	})
	require.NoError(t, err)

	public.N.SetInt64(3)

	keys := resolver.TrustAnchorKeys(testAnchorID)

	require.NotNil(t, keys)
	require.Len(t, keys.Keys, 1)

	returned, ok := keys.Keys[0].Key.(*rsa.PublicKey)
	require.True(t, ok)

	assert.Equal(t, 0, expected.Cmp(returned.N))

	returned.N.SetInt64(5)

	again, ok := resolver.TrustAnchorKeys(testAnchorID).Keys[0].Key.(*rsa.PublicKey)
	require.True(t, ok)

	assert.Equal(t, 0, expected.Cmp(again.N))
}

func TestResolveNamesTheIssuerOfASubordinateStatement(t *testing.T) {
	s := testNewSimple(t)

	fetcher := &testIssuerFetcher{Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient()}}

	resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Fetcher = fetcher })

	_, err := resolver.Resolve(t.Context(), testLeafID)
	require.NoError(t, err)

	assert.ElementsMatch(t, [][3]string{
		{testAnchorID, testAnchorID + federationtest.FetchPath, testIntermediateID},
		{testIntermediateID, testIntermediateID + federationtest.FetchPath, testLeafID},
	}, fetcher.calls)
}

type testIssuerFetcher struct {
	federation.Fetcher

	calls [][3]string
}

func (f *testIssuerFetcher) SubordinateStatement(ctx context.Context, issuer, endpoint, subject string) (compact string, err error) {
	f.calls = append(f.calls, [3]string{issuer, endpoint, subject})

	return f.Fetcher.SubordinateStatement(ctx, issuer, endpoint, subject)
}

func testRegistrationStatement(s *testSimple) (statement *federation.EntityStatement) {
	statement = testStatement(s.f, s.rp, testLeafID)

	statement.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "a"}}
	statement.AuthorityHints = []string{testIntermediateID}
	statement.Audience = []string{testProviderID}

	return statement
}

func testRegistrationRequest(t *testing.T, s *testSimple, parts *federation.StatementSigning) (compact string) {
	t.Helper()

	compact, err := federation.SignEntityStatement(t.Context(), s.rp.Signer(), testRegistrationStatement(s), federation.KindExplicitRegistrationRequest, parts, s.f.Options())
	require.NoError(t, err)

	return compact
}
