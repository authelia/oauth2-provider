// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestVerifyTrustMark(t *testing.T) {
	m := testNewMarks(t)

	keys := m.tmi.TrustAnchor().Keys

	now := m.f.Now().Unix()

	testCases := []struct {
		name    string
		compact string
		keys    *jose.JSONWebKeySet
		skew    time.Duration
		err     *federation.Error
		expired bool
	}{
		{name: "ShouldAcceptTrustMark", compact: m.mark(t, m.tmi, testLeafID, testMarkListed)},
		{name: "ShouldAcceptTrustMarkWhichDoesNotExpire", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))},
		{name: "ShouldAcceptTrustMarkOfATypeWhichNoTrustAnchorLists", compact: m.mark(t, m.tmi, testLeafID, testMarkUnlisted)},
		{name: "ShouldAcceptTrustMarkWithADelegationWhichIsNotValidated", compact: m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", "a.b.c"))},
		{name: "ShouldAcceptTrustMarkWhichExpiredWithinTheClockSkew", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now-59)), skew: time.Minute},
		{name: "ShouldReportTrustMarkWhichIsExpired", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now)), err: federation.ErrInvalidTrustChain, expired: true},
		{name: "ShouldReportTrustMarkWhichExpiredBeforeTheClockSkew", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now-60)), skew: time.Minute, err: federation.ErrInvalidTrustChain, expired: true},
		{name: "ShouldRefuseTrustMarkWhichIsExpiredAndIsNotSignedByTheKeysAsInvalid", compact: m.mark(t, m.evil, testLeafID, testMarkListed, testPut("exp", now)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichIsExpiredAndIsIssuedInTheFutureAsInvalid", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now), testPut("iat", now+11)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichAnotherEntitySigns", compact: m.mark(t, m.evil, testLeafID, testMarkListed), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWithASignatureWhichIsChanged", compact: testChangeSignature(t, m.mark(t, m.tmi, testLeafID, testMarkListed)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichIsIssuedInTheFuture", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", now+11)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWithoutASubject", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("sub")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseJWTWhichIsNotATrustMark", compact: m.tmi.Configuration(), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseKeysWhichAreNil", compact: m.mark(t, m.tmi, testLeafID, testMarkListed), keys: nil, err: federation.ErrServerError},
		{name: "ShouldRefuseKeysWhichAreEmpty", compact: m.mark(t, m.tmi, testLeafID, testMarkListed), keys: &jose.JSONWebKeySet{}, err: federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.keys == nil && tc.name != "ShouldRefuseKeysWhichAreNil" {
				tc.keys = keys
			}

			opts := m.f.Options()

			opts.ClockSkew = tc.skew

			mark, err := federation.VerifyTrustMark(tc.compact, tc.keys, opts)

			assert.Equal(t, tc.expired, errors.Is(err, federation.ErrTrustMarkExpired))
			assert.Equal(t, 0, m.f.Requests(""))

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			parsed, err := federation.ParseTrustMark(tc.compact, opts)
			require.NoError(t, err)

			assert.Equal(t, parsed, mark)
			assert.True(t, mark.ValidUntil.IsZero())
		})
	}
}

func TestTrustMarkValidUntil(t *testing.T) {
	testCases := []struct {
		name       string
		mark       time.Duration
		delegation time.Duration
		chain      time.Duration
		key        time.Duration
		anchor     time.Duration
		expected   time.Duration
	}{
		{name: "ShouldBeTheExpirationOfTheTrustMark", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheDelegation", mark: 20 * time.Minute, delegation: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustChainOfTheIssuer", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustChainOfTheIssuerWhenNothingElseExpires", chain: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheDelegationWhenTheTrustMarkDoesNotExpire", delegation: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustMarkWhenTheDelegationDoesNotExpire", mark: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheKeyOfTheOwnerWhichVerifiedTheDelegation", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 40 * time.Minute, key: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldNotBeTheExpirationOfAKeyOfTheOwnerWhichExpiresLater", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, key: 40 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustAnchorWhichWasGiven", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 40 * time.Minute, anchor: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldNotBeTheExpirationOfATrustAnchorWhichExpiresLater", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, anchor: 40 * time.Minute, expected: 10 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			m.tmi.SetLifetime(tc.chain)

			now := m.f.Now()

			if tc.key != 0 {
				m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": testMarkOwnerID, "jwks": testKeysWhichExpire(t, m.owner.TrustAnchor().Keys, now.Add(tc.key))}})
			}

			claims := m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned)

			if tc.delegation != 0 {
				claims["exp"] = now.Add(tc.delegation).Unix()
			}

			mutate := []func(claims map[string]any){testPut("delegation", testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, claims)), testDelete("exp")}

			if tc.mark != 0 {
				mutate = append(mutate, testPut("exp", now.Add(tc.mark).Unix()))
			}

			if tc.anchor != 0 {
				m.ta.SetLifetime(tc.anchor)
			}

			compact, anchor := m.mark(t, m.tmi, testLeafID, testMarkOwned, mutate...), m.anchor(t)

			m.ta.SetLifetime(federationtest.DefaultLifetime)

			mark, err := m.validator.Validate(t.Context(), compact, testLeafID, anchor)
			require.NoError(t, err)

			chain, err := m.validator.Chains.Resolve(t.Context(), testMarkIssuerID)
			require.NoError(t, err)

			_, before := m.validator.Validate(t.Context(), compact, testLeafID, anchor, federation.WithTrustMarkClock(testClockFunc(func() time.Time { return mark.ValidUntil.Add(-time.Second) })))
			_, after := m.validator.Validate(t.Context(), compact, testLeafID, anchor, federation.WithTrustMarkClock(testClockFunc(func() time.Time { return mark.ValidUntil })))

			assert.True(t, mark.ValidUntil.Equal(now.Add(tc.expected)), "%s is not %s", mark.ValidUntil, now.Add(tc.expected))
			assert.False(t, mark.ValidUntil.After(chain.ExpiresAt))
			assert.NoError(t, before)
			assert.Error(t, after)
		})
	}
}

func TestValidateStatusWithTheOptionsOfTheValidator(t *testing.T) {
	t.Run("ShouldGiveStatusClientACopyOfTheOptionsOfTheValidator", func(t *testing.T) {
		m := testNewMarks(t)

		status := &testStatus{status: federation.StatusActive}

		m.validator.Status = status
		m.validator.Options.ClockSkew = 7 * time.Second
		m.validator.Options.Algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA, jose.RS256, jose.PS256}

		_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))
		require.NoError(t, err)

		require.NotNil(t, status.opts)

		assert.NotSame(t, m.validator.Options, status.opts)
		assert.Equal(t, m.validator.Options.ClockSkew, status.opts.ClockSkew)
		assert.Equal(t, m.validator.Options.Algorithms, status.opts.Algorithms)
		assert.Equal(t, m.f.Now(), status.opts.Clock.Now())

		status.opts.ClockSkew = time.Hour

		assert.Equal(t, 7*time.Second, m.validator.Options.ClockSkew)
	})

	t.Run("ShouldGiveStatusClientTheOptionsOfTheChainResolverWithoutOptions", func(t *testing.T) {
		m := testNewMarks(t)

		status := &testStatus{status: federation.StatusActive}

		m.validator.Status, m.validator.Options = status, nil

		_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))
		require.NoError(t, err)

		require.NotNil(t, status.opts)
		require.NotNil(t, status.opts.Clock)

		assert.Equal(t, m.f.Now(), status.opts.Clock.Now())
	})

	testCases := []struct {
		name   string
		issued time.Duration
		skew   time.Duration
		err    *federation.Error
	}{
		{name: "ShouldAcceptStatusResponseAtTheTimeOfTheValidator"},
		{name: "ShouldRefuseStatusResponseWhichIsIssuedAfterTheTimeOfTheValidator", issued: 30 * time.Second, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldAcceptStatusResponseWhichIsIssuedWithinTheClockSkewOfTheValidator", issued: 30 * time.Second, skew: time.Minute},
		{name: "ShouldRefuseStatusResponseWhichIsIssuedAfterTheClockSkewOfTheValidator", issued: 61 * time.Second, skew: time.Minute, err: federation.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			m.f.SetNow(m.f.Now().Add(-time.Hour))

			m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {federation.MetadataTrustMarkStatusEndpoint: testStatusEndpoint}})

			m.f.Handle(testStatusHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()

				response, err := federation.SignTrustMarkStatusResponse(r.Context(), m.tmi.Signer(), testMarkIssuerID, r.PostForm.Get("trust_mark"), federation.StatusActive, &federation.Options{Clock: testClockFunc(func() time.Time { return m.f.Now().Add(tc.issued) })})
				if err != nil {
					rw.WriteHeader(http.StatusInternalServerError)

					return
				}

				rw.Header().Set("Content-Type", federation.MediaTypeTrustMarkStatusResponse)

				_, _ = rw.Write([]byte(response))
			}))

			m.validator.Status = &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: m.f.HTTPClient()}}
			m.validator.Options.ClockSkew = tc.skew

			mark, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))

			assert.Equal(t, 1, m.f.Requests(testStatusHost))

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, testMarkListed, mark.Type)
		})
	}
}

func TestSignAtTheTimeOfTheOptions(t *testing.T) {
	m := testNewMarks(t)

	past := m.f.Now().Add(-30 * 24 * time.Hour)

	m.f.SetNow(past)

	opts, keys := m.f.Options(), m.tmi.TrustAnchor().Keys

	issued := func(t *testing.T, compact string) {
		t.Helper()

		assert.Equal(t, past.Unix(), testInteger(t, testSegment(t, compact, 1)["iat"]))
	}

	t.Run("ShouldSignJWKS", func(t *testing.T) {
		compact, err := federation.SignJWKS(t.Context(), m.tmi.Signer(), testMarkIssuerID, keys, time.Hour, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, expires, err := federation.VerifySignedJWKS(compact, testMarkIssuerID, keys, opts)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Hour).Unix(), expires.Unix())

		_, _, err = federation.VerifySignedJWKS(compact, testMarkIssuerID, keys, nil)
		testAssertError(t, err, federation.ErrInvalidMetadata)
	})

	t.Run("ShouldSignHistoricalKeys", func(t *testing.T) {
		historical := []federation.HistoricalKey{{Key: keys.Keys[0], ExpiresAt: past.Add(-time.Hour).Unix()}}

		compact, err := federation.SignHistoricalKeys(t.Context(), m.tmi.Signer(), testMarkIssuerID, historical, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyHistoricalKeys(compact, testMarkIssuerID, keys, opts)
		require.NoError(t, err)
	})

	t.Run("ShouldSignResolveResponse", func(t *testing.T) {
		chain, err := federation.ValidateTrustChain(m.rp.Chain(testAnchorID), []federation.TrustAnchor{m.ta.TrustAnchor()}, opts)
		require.NoError(t, err)

		response := &federation.ResolveResponse{Issuer: testMarkIssuerID, Subject: testLeafID, IssuedAt: past.Unix(), ExpiresAt: past.Add(time.Minute).Unix(), Metadata: chain.Metadata, TrustChain: chain.Raw()}

		compact, err := federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyResolveResponse(compact, testMarkIssuerID, testLeafID, "", keys, opts)
		require.NoError(t, err)

		_, err = federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, nil)
		testAssertError(t, err, federation.ErrServerError)

		response.IssuedAt++

		_, err = federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, &federation.Options{Clock: opts.Clock, ClockSkew: time.Hour})
		testAssertError(t, err, federation.ErrServerError)
	})

	t.Run("ShouldSignTrustMarkStatusResponse", func(t *testing.T) {
		mark := m.mark(t, m.tmi, testLeafID, testMarkListed)

		compact, err := federation.SignTrustMarkStatusResponse(t.Context(), m.tmi.Signer(), testMarkIssuerID, mark, federation.StatusActive, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyTrustMarkStatusResponse(compact, testMarkIssuerID, mark, keys, opts)
		require.NoError(t, err)
	})

	t.Run("ShouldSignTrustMarkWithItsDelegation", func(t *testing.T) {
		delegation, err := federation.SignTrustMarkDelegation(t.Context(), m.owner.Signer(), testMarkOwnerID, testMarkIssuerID, testMarkOwned, time.Hour, opts)
		require.NoError(t, err)

		issued(t, delegation)

		assert.Equal(t, past.Add(time.Hour).Unix(), testInteger(t, testSegment(t, delegation, 1)["exp"]))

		mark := &federation.TrustMark{Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkOwned, IssuedAt: past.Unix(), ExpiresAt: past.Add(time.Minute).Unix(), Delegation: delegation}

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, "", opts)
		require.NoError(t, err)

		validated, err := m.validate(t, compact)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Minute).Unix(), validated.ValidUntil.Unix())
	})

	t.Run("ShouldSignEndpointClientAssertion", func(t *testing.T) {
		assertion, err := federation.NewEndpointClientAssertion(t.Context(), m.rp.Signer(), testLeafID, testMarkIssuerID, time.Minute, opts)
		require.NoError(t, err)

		issued(t, assertion)

		_, _, expires, err := federation.VerifyEndpointClientAssertion(assertion, testMarkIssuerID, m.rp.TrustAnchor().Keys, opts)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Minute).Unix(), expires.Unix())
	})

	t.Run("ShouldSignWithAnyAlgorithmWhateverTheOptionsAccept", func(t *testing.T) {
		narrow := &federation.Options{Clock: opts.Clock, Algorithms: []jose.SignatureAlgorithm{jose.PS512}}

		compact, err := federation.SignJWKS(t.Context(), m.tmi.Signer(), testMarkIssuerID, keys, 0, narrow)
		require.NoError(t, err)

		issued(t, compact)
	})
}

func TestFederationEntityMetadataNames(t *testing.T) {
	names := []string{
		federation.MetadataFetchEndpoint, federation.MetadataListEndpoint, federation.MetadataResolveEndpoint, federation.MetadataTrustMarkStatusEndpoint,
		federation.MetadataTrustMarkListEndpoint, federation.MetadataTrustMarkEndpoint, federation.MetadataHistoricalKeysEndpoint,
		federation.MetadataEndpointAuthSigningAlgValuesSupported, federation.MetadataFetchEndpoint + federation.MetadataAuthMethodsSuffix,
		federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT,
	}

	assert.Equal(t, []string{
		"federation_fetch_endpoint", "federation_list_endpoint", "federation_resolve_endpoint", "federation_trust_mark_status_endpoint",
		"federation_trust_mark_list_endpoint", "federation_trust_mark_endpoint", "federation_historical_keys_endpoint",
		"endpoint_auth_signing_alg_values_supported", "federation_fetch_endpoint_auth_methods",
		"none", "private_key_jwt",
	}, names)

	s := testNewSimple(t)

	chain, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), []federation.TrustAnchor{s.ta.TrustAnchor()}, s.f.Options())
	require.NoError(t, err)

	last := chain.Statements[len(chain.Statements)-1]

	assert.Equal(t, testAnchorID+federationtest.FetchPath, last.Metadata[federation.EntityTypeFederationEntity][federation.MetadataFetchEndpoint])
}
