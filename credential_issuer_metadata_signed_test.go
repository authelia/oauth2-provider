// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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
	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestNewCredentialIssuerMetadataSigner(t *testing.T) {
	pki := newTestCredentialPKI(t)
	other := newTestCredentialPKI(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	intermediateKey, intermediate := newTestCredentialCertificate(t, "Intermediate", pki.root, pki.rootKey)
	intermediateLeafKey, intermediateLeaf := newTestCredentialCertificate(t, "Leaf", intermediate, intermediateKey)

	valid := &testCredentialOfferClock{now: pki.leaf.NotBefore.Add(30 * time.Minute)}
	expired := &testCredentialOfferClock{now: pki.leaf.NotAfter.Add(time.Second)}

	testCases := []struct {
		name     string
		clock    clock.Clock
		key      any
		alg      jose.SignatureAlgorithm
		chain    []*x509.Certificate
		anchors  x5c.TrustAnchorProvider
		lifespan time.Duration
		debug    string
		cause    error
	}{
		{name: "ShouldBuild", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, lifespan: time.Hour},
		{name: "ShouldBuildWithoutAnchors", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}},
		{name: "ShouldBuildWithJSONWebKey", key: jose.JSONWebKey{Key: pki.leafKey}, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki},
		{name: "ShouldBuildWithJSONWebKeyPointer", key: &jose.JSONWebKey{Key: pki.leafKey}, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki},
		{name: "ShouldRefuseEmptyChain", key: pki.leafKey, alg: jose.ES256, anchors: pki, debug: "The signed metadata certificate chain is empty."},
		{name: "ShouldRefuseNilCertificate", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, nil}, anchors: pki, debug: "The signed metadata certificate chain has a nil certificate."},
		{name: "ShouldRefuseNilKey", alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata signing key is nil."},
		{name: "ShouldRefuseMismatchedKey", key: other.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata signing key does not match the leaf certificate."},
		{name: "ShouldRefuseSelfSignedLeaf", key: pki.rootKey, alg: jose.ES256, chain: []*x509.Certificate{pki.root}, anchors: pki, debug: "The signed metadata leaf certificate is self-signed."},
		{name: "ShouldRefuseAnchorInChain", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, pki.root}, anchors: pki, debug: "The signed metadata certificate chain has a self-signed certificate."},
		{name: "ShouldRefuseIntermediateAnchorInChain", key: intermediateLeafKey, alg: jose.ES256, chain: []*x509.Certificate{intermediateLeaf, intermediate}, anchors: &testMetadataAnchors{anchors: []*x509.Certificate{intermediate}}, debug: "The signed metadata certificate chain does not validate against the trust anchors.", cause: x5c.ErrAnchorInChain},
		{name: "ShouldRefuseHS256", key: []byte("0123456789abcdef0123456789abcdef"), alg: jose.HS256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata algorithm 'HS256' is not a digital signature algorithm."},
		{name: "ShouldRefuseNone", key: pki.leafKey, alg: "none", chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata algorithm 'none' is not a digital signature algorithm."},
		{name: "ShouldRefuseRSAAlgorithmWithECKey", key: pki.leafKey, alg: jose.RS256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata key cannot sign with the algorithm 'RS256'."},
		{name: "ShouldRefuseCurveMismatch", key: p384Key, alg: jose.ES256, chain: []*x509.Certificate{newTestCredentialLeafFor(t, pki, p384Key)}, anchors: pki, debug: "The signed metadata key cannot sign with the algorithm 'ES256'."},
		{name: "ShouldRefuseECAlgorithmWithRSAKey", key: rsaKey, alg: jose.ES256, chain: []*x509.Certificate{newTestCredentialLeafFor(t, pki, rsaKey)}, anchors: pki, debug: "The signed metadata key cannot sign with the algorithm 'ES256'."},
		{name: "ShouldRefuseNegativeLifespan", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, lifespan: -time.Second, debug: "The signed metadata lifespan must not be negative."},
		{name: "ShouldRefuseSubSecondLifespan", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, lifespan: time.Second - time.Nanosecond, debug: "The signed metadata lifespan must be zero or at least one second."},
		{name: "ShouldBuildWithOneSecondLifespan", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, lifespan: time.Second},
		{name: "ShouldRefuseUntrustedChain", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: other, debug: "The signed metadata certificate chain does not validate against the trust anchors."},
		{name: "ShouldRefuseFailingAnchors", key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: &testMetadataAnchors{err: errors.New("unavailable")}, debug: "The signed metadata certificate chain does not validate against the trust anchors."},
		{name: "ShouldRefuseChainExpiredUnderTheClock", clock: expired, key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf}, anchors: pki, debug: "The signed metadata certificate chain does not validate against the trust anchors."},
	}

	for _, tc := range testCases {
		if tc.clock == nil {
			tc.clock = valid
		}

		t.Run(tc.name, func(t *testing.T) {
			signer, err := NewCredentialIssuerMetadataSigner(t.Context(), tc.clock, tc.key, tc.alg, tc.chain, tc.anchors, tc.lifespan)

			if tc.debug == "" {
				assert.NoError(t, err)
				assert.NotNil(t, signer)
			} else {
				assert.Nil(t, signer)
				assert.ErrorIs(t, err, ErrServerError)
				assert.Equal(t, tc.debug, ErrorToRFC6749Error(err).Debug())

				if tc.cause != nil {
					assert.ErrorIs(t, err, tc.cause)
				}
			}
		})
	}
}

func TestNewCredentialIssuerMetadataSignerNilClock(t *testing.T) {
	pki := newTestCredentialPKI(t)

	signer, err := NewCredentialIssuerMetadataSigner(t.Context(), nil, pki.leafKey, jose.ES256, []*x509.Certificate{pki.leaf}, pki, 0)

	assert.Nil(t, signer)
	assert.ErrorIs(t, err, ErrServerError)
	assert.Equal(t, "The signed metadata clock is nil.", ErrorToRFC6749Error(err).Debug())
}

func TestSignedMetadataNegotiation(t *testing.T) {
	pki := newTestCredentialPKI(t)
	now := pki.leaf.NotBefore.Add(30 * time.Minute)

	testCases := []struct {
		name     string
		accept   []string
		unsigned bool
		jwt      bool
	}{
		{name: "ShouldWriteJSONWithoutAccept"},
		{name: "ShouldWriteJWT", accept: []string{"application/jwt"}, jwt: true},
		{name: "ShouldWriteJSONWhenPreferred", accept: []string{"application/json;q=1, application/jwt;q=0.5"}},
		{name: "ShouldWriteJWTWhenPreferred", accept: []string{"application/jwt, application/json;q=0.9"}, jwt: true},
		{name: "ShouldWriteJSONForAnyMediaType", accept: []string{"*/*"}},
		{name: "ShouldWriteJSONForAnyApplicationMediaType", accept: []string{"application/*"}},
		{name: "ShouldWriteJSONForEqualQuality", accept: []string{"application/jwt, application/json"}},
		{name: "ShouldWriteJSONForEqualQualityWildcard", accept: []string{"application/jwt;q=0.8, */*;q=0.8"}},
		{name: "ShouldWriteJWTOverLowerWildcard", accept: []string{"application/jwt, */*;q=0.8"}, jwt: true},
		{name: "ShouldWriteJWTWhenJSONRefused", accept: []string{"application/jwt;q=0.1, application/json;q=0"}, jwt: true},
		{name: "ShouldWriteJSONWhenJWTRefused", accept: []string{"application/jwt;q=0"}},
		{name: "ShouldWriteJWTCaseInsensitive", accept: []string{"Application/JWT; Q=1"}, jwt: true},
		{name: "ShouldWriteJWTAcrossHeaders", accept: []string{"application/json;q=0.5", "application/jwt"}, jwt: true},
		{name: "ShouldWriteJWTWhenSpecificJSONIsLower", accept: []string{"application/jwt;q=0.6, application/*;q=0.9, application/json;q=0.5"}, jwt: true},
		{name: "ShouldWriteJSONForMalformedQuality", accept: []string{"application/jwt;q=abc"}},
		{name: "ShouldWriteJSONForOutOfRangeQuality", accept: []string{"application/jwt;q=1.5"}},
		{name: "ShouldWriteJSONForQuotedComma", accept: []string{`application/jwt;ext="a,b"`}},
		{name: "ShouldWriteJSONForMalformedRange", accept: []string{"application, application/jwt"}},
		{name: "ShouldWriteJSONWhenNotConfigured", accept: []string{"application/jwt"}, unsigned: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, metadata := testSignedMetadataProvider(t, pki, 0, !tc.unsigned, now)

			r := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil)

			for _, value := range tc.accept {
				r.Header.Add(consts.HeaderAccept, value)
			}

			rw := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), rw, r, metadata)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, consts.HeaderAccept, rw.Header().Get("Vary"))
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))

			if tc.jwt {
				assert.Equal(t, "application/jwt", rw.Header().Get(consts.HeaderContentType))
			} else {
				assert.Equal(t, "application/json;charset=UTF-8", rw.Header().Get(consts.HeaderContentType))
				assert.True(t, json.Valid(rw.Body.Bytes()))
			}
		})
	}
}

func TestSignedMetadataDocument(t *testing.T) {
	pki := newTestCredentialPKI(t)
	now := pki.leaf.NotBefore.Add(30 * time.Minute)

	testCases := []struct {
		name     string
		lifespan time.Duration
	}{
		{name: "ShouldSignWithoutExpiry"},
		{name: "ShouldSignWithExpiry", lifespan: time.Hour},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, metadata := testSignedMetadataProvider(t, pki, tc.lifespan, true, now)

			jsonRW := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), jsonRW, httptest.NewRequest(http.MethodGet, "/", nil), metadata)

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set(consts.HeaderAccept, "application/jwt")

			rw := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), rw, r, metadata)

			jws, err := jose.ParseSignedCompact(rw.Body.String(), []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)

			payload, err := jws.Verify(pki.leaf.PublicKey)
			require.NoError(t, err)

			var claims map[string]any

			require.NoError(t, json.Unmarshal(payload, &claims))

			var document map[string]any

			require.NoError(t, json.Unmarshal(jsonRW.Body.Bytes(), &document))

			chain, err := x5c.ChainFromCompactJWS(rw.Body.String())
			require.NoError(t, err)

			_, verifyErr := x5c.Verify(t.Context(), chain, &x5c.Policy{Anchors: pki, Purpose: x5c.PurposeCredentialIssuer})

			rawHeader, err := base64.RawURLEncoding.DecodeString(strings.SplitN(rw.Body.String(), ".", 2)[0])
			require.NoError(t, err)

			var header map[string]any

			require.NoError(t, json.Unmarshal(rawHeader, &header))

			members := map[string]any{}

			for name, value := range claims {
				switch name {
				case "iss", "sub", "iat", "exp":
				default:
					members[name] = value
				}
			}

			expectedX5C := []any{base64.StdEncoding.EncodeToString(pki.leaf.Raw)}

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, "application/jwt", rw.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.HeaderAccept, rw.Header().Get("Vary"))
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "openidvci-issuer-metadata+jwt", header["typ"])
			assert.Equal(t, expectedX5C, header["x5c"])
			assert.NoError(t, verifyErr)
			assert.Equal(t, testCredentialIssuer, claims["sub"])
			assert.Equal(t, testCredentialIssuer, claims["iss"])
			assert.Equal(t, float64(now.Unix()), claims["iat"])
			assert.Equal(t, document, members)
			assert.Contains(t, members, "deferred_credential_endpoint")
			assert.Contains(t, members, "credential_request_encryption")
			assert.Contains(t, members, "credential_response_encryption")

			if tc.lifespan > 0 {
				assert.Equal(t, float64(now.Add(tc.lifespan).Unix()), claims["exp"])
			} else {
				assert.NotContains(t, claims, "exp")
			}
		})
	}
}

func TestSignedMetadataFailures(t *testing.T) {
	pki := newTestCredentialPKI(t)
	now := pki.leaf.NotBefore.Add(30 * time.Minute)

	t.Run("ShouldWriteServerErrorForNilMetadata", func(t *testing.T) {
		provider, _ := testSignedMetadataProvider(t, pki, 0, true, now)

		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set(consts.HeaderAccept, "application/jwt")

		rw := httptest.NewRecorder()

		provider.WriteCredentialIssuerMetadata(t.Context(), rw, r, nil)

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.Empty(t, rw.Header().Get("Vary"))
		assert.Empty(t, rw.Body.Bytes())
	})

	testCases := []struct {
		name string
		now  time.Time
	}{
		{name: "ShouldWriteServerErrorBeforeNotBefore", now: pki.leaf.NotBefore.Add(-time.Second)},
		{name: "ShouldWriteServerErrorAfterNotAfter", now: pki.leaf.NotAfter.Add(time.Second)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, metadata := testSignedMetadataProvider(t, pki, 0, true, tc.now)

			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set(consts.HeaderAccept, "application/jwt")

			rw := httptest.NewRecorder()

			provider.WriteCredentialIssuerMetadata(t.Context(), rw, r, metadata)

			assert.Equal(t, http.StatusInternalServerError, rw.Code)
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Empty(t, rw.Header().Get("Vary"))
			assert.Empty(t, rw.Body.Bytes())
		})
	}

	t.Run("ShouldWriteJSONForNilRequest", func(t *testing.T) {
		provider, metadata := testSignedMetadataProvider(t, pki, 0, true, now)

		rw := httptest.NewRecorder()

		provider.WriteCredentialIssuerMetadata(t.Context(), rw, nil, metadata)

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, "application/json;charset=UTF-8", rw.Header().Get(consts.HeaderContentType))
	})

	t.Run("ShouldRefuseAnUnbuiltSigner", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.SignedMetadata = &CredentialIssuerMetadataSigner{}

		err := ValidateCredentialIssuerConfig(testCredentialIssuer, config)

		assert.ErrorIs(t, err, ErrServerError)
		assert.Equal(t, "The signed metadata signer must be built with NewCredentialIssuerMetadataSigner or NewCredentialIssuerMetadataTrustChainSigner.", ErrorToRFC6749Error(err).Debug())
	})
}

func TestSignedMetadataClaimCollision(t *testing.T) {
	testCases := []string{"iss", "sub", "iat", "exp", "nbf", "jti", "aud"}

	for _, name := range testCases {
		t.Run(name, func(t *testing.T) {
			err := CredentialIssuerMetadataClaimsCollisionForTest(map[string]any{name: "x"})

			assert.ErrorIs(t, err, ErrServerError)
			assert.Equal(t, "The Credential Issuer metadata member '"+name+"' collides with a JWT claim.", ErrorToRFC6749Error(err).Debug())
		})
	}
}

type testMetadataAnchors struct {
	anchors []*x509.Certificate
	err     error
}

func (p *testMetadataAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return p.anchors, p.err
}

func testSignedMetadataProvider(t *testing.T, pki *testCredentialPKI, lifespan time.Duration, signed bool, now time.Time) (*Fosite, *CredentialIssuerMetadata) {
	t.Helper()

	config := testCredentialIssuerConfig()
	config.DeferredCredentialEndpoint = testCredentialIssuer + "/deferred"
	config.Encryption = &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{testEncryptionKey(t, "enc-1", jose.ECDH_ES)}}

	if signed {
		signer, err := NewCredentialIssuerMetadataSigner(t.Context(), &testCredentialOfferClock{now: pki.leaf.NotBefore.Add(30 * time.Minute)}, pki.leafKey, jose.ES256, []*x509.Certificate{pki.leaf}, pki, lifespan)
		require.NoError(t, err)

		config.SignedMetadata = signer
	}

	provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config, Clock: &testCredentialOfferClock{now: now}}}

	metadata, err := provider.NewCredentialIssuerMetadata(t.Context())
	require.NoError(t, err)

	return provider, metadata
}

func newTestCredentialLeafFor(t *testing.T, pki *testCredentialPKI, key crypto.Signer) *x509.Certificate {
	t.Helper()

	return signTestCredentialCertificate(t, key, "Leaf", pki.root, pki.rootKey)
}
