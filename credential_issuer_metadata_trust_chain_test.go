// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestNewCredentialIssuerMetadataTrustChainSigner(t *testing.T) {
	pki := newTestCredentialPKI(t)
	chains := &testIssuerTrustChain{chain: []string{"statement"}}

	testCases := []struct {
		name     string
		key      any
		alg      jose.SignatureAlgorithm
		kid      string
		chains   CredentialIssuerTrustChainProvider
		lifespan time.Duration
		debug    string
	}{
		{name: "ShouldBuild", key: pki.leafKey, alg: jose.ES256, kid: "issuer-1", chains: chains, lifespan: time.Hour},
		{name: "ShouldRefuseNilKey", alg: jose.ES256, kid: "issuer-1", chains: chains, debug: "The signed metadata signing key is nil."},
		{name: "ShouldRefuseHS256", key: []byte("0123456789abcdef0123456789abcdef"), alg: jose.HS256, kid: "issuer-1", chains: chains, debug: "The signed metadata algorithm 'HS256' is not a digital signature algorithm."},
		{name: "ShouldRefuseRSAAlgorithmWithECKey", key: pki.leafKey, alg: jose.RS256, kid: "issuer-1", chains: chains, debug: "The signed metadata key cannot sign with the algorithm 'RS256'."},
		{name: "ShouldRefuseMissingKeyID", key: pki.leafKey, alg: jose.ES256, chains: chains, debug: "The signed metadata key id is empty."},
		{name: "ShouldRefuseNilTrustChainProvider", key: pki.leafKey, alg: jose.ES256, kid: "issuer-1", debug: "The signed metadata trust chain provider is nil."},
		{name: "ShouldRefuseNegativeLifespan", key: pki.leafKey, alg: jose.ES256, kid: "issuer-1", chains: chains, lifespan: -time.Second, debug: "The signed metadata lifespan must not be negative."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := NewCredentialIssuerMetadataTrustChainSigner(tc.key, tc.alg, tc.kid, tc.chains, tc.lifespan)

			if tc.debug == "" {
				assert.NoError(t, err)
				assert.NotNil(t, signer)
			} else {
				assert.Nil(t, signer)
				assert.ErrorIs(t, err, ErrServerError)
				assert.Equal(t, tc.debug, ErrorToRFC6749Error(err).Debug())
			}
		})
	}
}

func TestSignedMetadataTrustChain(t *testing.T) {
	pki := newTestCredentialPKI(t)
	now := pki.leaf.NotAfter.Add(time.Hour)

	t.Run("ShouldSignWithKeyIDAndTrustChain", func(t *testing.T) {
		chains := &testIssuerTrustChain{chain: []string{"first", "second"}, expiresAt: now.Add(time.Hour)}
		provider, metadata := testTrustChainMetadataProvider(t, pki, chains, 0, now)

		rw := httptest.NewRecorder()

		provider.WriteCredentialIssuerMetadata(t.Context(), rw, testJWTMetadataRequest(), metadata)

		jws, err := jose.ParseSignedCompact(rw.Body.String(), []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)

		payload, err := jws.Verify(pki.leaf.PublicKey)
		require.NoError(t, err)

		var claims, header map[string]any

		require.NoError(t, json.Unmarshal(payload, &claims))

		rawHeader, err := base64.RawURLEncoding.DecodeString(strings.SplitN(rw.Body.String(), ".", 2)[0])
		require.NoError(t, err)

		require.NoError(t, json.Unmarshal(rawHeader, &header))

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, "application/jwt", rw.Header().Get(consts.HeaderContentType))
		assert.Equal(t, "openidvci-issuer-metadata+jwt", header["typ"])
		assert.Equal(t, "issuer-1", header["kid"])
		assert.Equal(t, []any{"first", "second"}, header["trust_chain"])
		assert.NotContains(t, header, "x5c")
		assert.Equal(t, testCredentialIssuer, claims["sub"])
		assert.Equal(t, testCredentialIssuer, claims["iss"])
		assert.Equal(t, float64(now.Unix()), claims["iat"])
		assert.Equal(t, float64(now.Add(time.Hour).Unix()), claims["exp"])
		assert.Equal(t, []string{testCredentialIssuer}, chains.issuers)
		assert.Equal(t, []string{"issuer-1"}, chains.kids)
	})

	testCases := []struct {
		name     string
		lifespan time.Duration
		expires  time.Time
		expected time.Time
	}{
		{name: "ShouldCapLifespanAtTrustChainExpiry", lifespan: 2 * time.Hour, expires: now.Add(time.Hour), expected: now.Add(time.Hour)},
		{name: "ShouldKeepLifespanBeforeTrustChainExpiry", lifespan: time.Minute, expires: now.Add(time.Hour), expected: now.Add(time.Minute)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, metadata := testTrustChainMetadataProvider(t, pki, &testIssuerTrustChain{chain: []string{"first"}, expiresAt: tc.expires}, tc.lifespan, now)

			rw := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), rw, testJWTMetadataRequest(), metadata)

			jws, err := jose.ParseSignedCompact(rw.Body.String(), []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)

			payload, err := jws.Verify(pki.leaf.PublicKey)
			require.NoError(t, err)

			var claims map[string]any

			require.NoError(t, json.Unmarshal(payload, &claims))

			assert.Equal(t, float64(tc.expected.Unix()), claims["exp"])
		})
	}

	chainTestCases := []struct {
		name   string
		chains *testIssuerTrustChain
	}{
		{name: "ShouldWriteServerErrorOnProviderError", chains: &testIssuerTrustChain{err: errors.New("unresolvable"), expiresAt: now.Add(time.Hour)}},
		{name: "ShouldWriteServerErrorOnEmptyTrustChain", chains: &testIssuerTrustChain{expiresAt: now.Add(time.Hour)}},
		{name: "ShouldWriteServerErrorOnExpiredTrustChain", chains: &testIssuerTrustChain{chain: []string{"first"}, expiresAt: now.Add(-time.Second)}},
		{name: "ShouldWriteServerErrorOnTrustChainExpiringNow", chains: &testIssuerTrustChain{chain: []string{"first"}, expiresAt: now}},
		{name: "ShouldWriteServerErrorOnTrustChainExpiringWithinTheSecond", chains: &testIssuerTrustChain{chain: []string{"first"}, expiresAt: now.Add(500 * time.Millisecond)}},
		{name: "ShouldWriteServerErrorOnTrustChainWithoutExpiry", chains: &testIssuerTrustChain{chain: []string{"first"}}},
	}

	for _, tc := range chainTestCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, metadata := testTrustChainMetadataProvider(t, pki, tc.chains, time.Hour, now)

			rw := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), rw, testJWTMetadataRequest(), metadata)

			assert.Equal(t, http.StatusInternalServerError, rw.Code)
			assert.Empty(t, rw.Body.Bytes())
		})
	}
}

func TestCredentialIssuerMetadata_Parameters(t *testing.T) {
	pki := newTestCredentialPKI(t)
	provider, metadata := testSignedMetadataProvider(t, pki, 0, false, pki.leaf.NotBefore.Add(time.Minute))

	parameters, err := metadata.Parameters()
	require.NoError(t, err)

	rw := httptest.NewRecorder()

	provider.WriteCredentialIssuerMetadata(t.Context(), rw, httptest.NewRequest(http.MethodGet, "/", nil), metadata)

	var document map[string]any

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &document))

	encoded, err := json.Marshal(parameters)
	require.NoError(t, err)

	var roundTrip map[string]any

	require.NoError(t, json.Unmarshal(encoded, &roundTrip))

	assert.Equal(t, document, roundTrip)
	assert.Equal(t, testCredentialIssuer, parameters["credential_issuer"])
}

type testIssuerTrustChain struct {
	chain     []string
	expiresAt time.Time
	err       error
	issuers   []string
	kids      []string
}

func (p *testIssuerTrustChain) GetCredentialIssuerTrustChain(_ context.Context, credentialIssuer, kid string) ([]string, time.Time, error) {
	p.issuers = append(p.issuers, credentialIssuer)
	p.kids = append(p.kids, kid)

	return p.chain, p.expiresAt, p.err
}

func testTrustChainMetadataProvider(t *testing.T, pki *testCredentialPKI, chains CredentialIssuerTrustChainProvider, lifespan time.Duration, now time.Time) (*Fosite, *CredentialIssuerMetadata) {
	t.Helper()

	signer, err := NewCredentialIssuerMetadataTrustChainSigner(pki.leafKey, jose.ES256, "issuer-1", chains, lifespan)
	require.NoError(t, err)

	config := testCredentialIssuerConfig()
	config.SignedMetadata = signer

	provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config, Clock: &testCredentialOfferClock{now: now}}}

	metadata, err := provider.NewCredentialIssuerMetadata(t.Context())
	require.NoError(t, err)

	return provider, metadata
}

func testJWTMetadataRequest() *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set(consts.HeaderAccept, "application/jwt")

	return r
}
