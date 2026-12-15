// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testHistoricalPath = "/historical"
	testSignedPath     = "/jwks.jose"
	testJWKSetType     = "application/jwk-set+jwt"
)

func TestNewKeys(t *testing.T) {
	source := func(context.Context) (*jose.JSONWebKeySet, error) { return &jose.JSONWebKeySet{}, nil }

	testCases := []struct {
		name     string
		mutate   func(config *entity.Config)
		expected string
	}{
		{
			"ShouldRefuseTheEndpointWithoutHistoricalKeys",
			func(config *entity.Config) { config.Endpoints.HistoricalKeys = testLeafID + testHistoricalPath },
			"entity: Endpoints.HistoricalKeys is configured without HistoricalKeys",
		},
		{
			"ShouldRefuseHistoricalKeysWithoutTheEndpoint",
			func(config *entity.Config) { config.HistoricalKeys = &testHistory{} },
			"entity: HistoricalKeys are configured without Endpoints.HistoricalKeys",
		},
		{
			"ShouldRefuseASignedJWKSWhichIsNil",
			func(config *entity.Config) {
				config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){federation.EntityTypeOpenIDRelyingParty: nil}
			},
			"entity: the SignedJWKS of the Entity Type 'openid_relying_party' is nil",
		},
		{
			"ShouldRefuseASignedJWKSOfAnEmptyEntityType",
			func(config *entity.Config) {
				config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){"": source}
			},
			"entity: the SignedJWKS have an empty Entity Type Identifier",
		},
		{
			"ShouldRefuseASignedJWKSOfTheFederationEntity",
			func(config *entity.Config) {
				config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){federation.EntityTypeFederationEntity: source}
			},
			"entity: the SignedJWKS have the Entity Type 'federation_entity', in which the parameters for JWK Sets are not used",
		},
		{
			"ShouldAcceptBoth",
			func(config *entity.Config) {
				config.Endpoints.HistoricalKeys = testLeafID + testHistoricalPath
				config.HistoricalKeys = &testHistory{}
				config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){federation.EntityTypeOpenIDRelyingParty: source}
			},
			"",
		},
		{
			"ShouldAcceptASignedJWKSOfAnEntityTypeWithoutMetadata",
			func(config *entity.Config) {
				config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){federation.EntityTypeOpenIDProvider: source}
			},
			"",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := federationtest.New(t)

			config := testLeafConfig(f)

			tc.mutate(&config)

			e, err := entity.New(config)

			if tc.expected == "" {
				require.NoError(t, err)
				assert.NotNil(t, e)

				return
			}

			assert.Nil(t, e)
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func TestEntityConfigurationRotation(t *testing.T) {
	f := federationtest.New(t)

	signer := testNewHookSigner(t)

	next := testKey(t)

	protocol := next.Public()
	protocol.KeyID = "protocol"

	errs := &testErrors{}

	config := testLeafConfig(f)
	config.Lifespan = time.Hour
	config.Signer = signer
	config.OnError = errs.OnError
	config.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{protocol}}}})

	e, err := entity.New(config)
	require.NoError(t, err)

	first, err := e.EntityConfiguration(t.Context())
	require.NoError(t, err)

	signer.OnSign(func(context.Context) error {
		signer.Rotate(next)

		return nil
	})

	f.SetNow(f.Now().Add(7 * time.Minute))

	compact, err := e.EntityConfiguration(t.Context())

	assert.NoError(t, err)
	assert.Equal(t, first, compact)
	assert.NotEqual(t, next.KeyID, testSegment(t, first, 0)["kid"])

	reported := errs.Wait(t, 1)

	require.Len(t, reported, 1)

	assert.Contains(t, reported[0].Error(), "the key which signs is not a key of the Claim 'jwks' of the Entity Statement")
}

func TestServeHistoricalKeys(t *testing.T) {
	t.Run("ShouldServeTheHistoricalKeys", func(t *testing.T) {
		f := federationtest.New(t)

		now := f.Now().Unix()

		stored := []federation.HistoricalKey{
			{Key: testPublicKey(t), IssuedAt: now - 5000, ExpiresAt: now - 1000},
			{Key: testPublicKey(t), IssuedAt: now - 9000, ExpiresAt: now - 4000, NotBefore: now - 8000, Revoked: &federation.KeyRevocation{RevokedAt: now - 5000, Reason: federation.ReasonCompromised}},
			{Key: testPublicKey(t), ExpiresAt: now - 10, Revoked: &federation.KeyRevocation{RevokedAt: now - 20}},
		}

		history := &testHistory{keys: testCloneHistory(stored)}

		e, signer, errs := testHistorical(t, f, history)

		for _, target := range []string{testHistoricalPath, testHistoricalPath + "?sub=" + testOtherID + "&unknown=1"} {
			before := signer.Signed()

			recorder := testRequest(t, e.ServeHistoricalKeys, http.MethodGet, target)

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			assert.Equal(t, []string{testJWKSetType}, recorder.Header().Values("Content-Type"))
			assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
			assert.Equal(t, []string{strconv.Itoa(recorder.Body.Len())}, recorder.Header().Values("Content-Length"))
			assert.Equal(t, before+1, signer.Signed())

			compact := recorder.Body.String()

			header, claims := testSegment(t, compact, 0), testSegment(t, compact, 1)

			keys := testConfigurationKeys(t, f, e)

			assert.Equal(t, "jwk-set+jwt", header["typ"])
			assert.NotNil(t, keys.Key(fmt.Sprint(header["kid"])))
			assert.Len(t, claims, 3)
			assert.Equal(t, testAnchorID, claims["iss"])
			assert.InDelta(t, now, claims["iat"], 0)
			assert.Len(t, claims["keys"], 3)

			historical, err := federation.VerifyHistoricalKeys(compact, testAnchorID, keys, f.Options())
			require.NoError(t, err)

			assert.Equal(t, testHistoryValues(t, stored), testHistoryValues(t, historical))
			assert.NotContains(t, claims, "sub")

			_, _, err = federation.VerifySignedJWKS(compact, testAnchorID, keys, f.Options())

			assert.ErrorIs(t, err, federation.ErrInvalidMetadata)
		}

		assert.Equal(t, stored, history.keys)
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldServeHeadWithoutTheBody", func(t *testing.T) {
		f := federationtest.New(t)

		e, _, errs := testHistorical(t, f, &testHistory{})

		testAssertHead(t, e.ServeHistoricalKeys)

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldServeAListWithoutAKey", func(t *testing.T) {
		testCases := []struct {
			name string
			keys []federation.HistoricalKey
		}{
			{"ShouldServeAnEmptyList", []federation.HistoricalKey{}},
			{"ShouldServeANilList", nil},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				f := federationtest.New(t)

				e, _, errs := testHistorical(t, f, &testHistory{keys: tc.keys})

				recorder := testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath)

				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

				assert.Equal(t, []any{}, testSegment(t, recorder.Body.String(), 1)["keys"])

				historical, err := federation.VerifyHistoricalKeys(recorder.Body.String(), testAnchorID, testConfigurationKeys(t, f, e), f.Options())

				assert.NoError(t, err)
				assert.Empty(t, historical)
				assert.Empty(t, errs.Errors())
			})
		}
	})

	t.Run("ShouldListAKeyWhichIsInUse", func(t *testing.T) {
		f := federationtest.New(t)

		history := &testHistory{}

		e, _, errs := testHistorical(t, f, history)

		keys := testConfigurationKeys(t, f, e)

		history.keys = []federation.HistoricalKey{{Key: keys.Keys[0], ExpiresAt: f.Now().Add(time.Hour).Unix()}}

		recorder := testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		historical, err := federation.VerifyHistoricalKeys(recorder.Body.String(), testAnchorID, keys, f.Options())
		require.NoError(t, err)
		require.Len(t, historical, 1)

		assert.Equal(t, keys.Keys[0].KeyID, historical[0].Key.KeyID)
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldAnswerNotFoundWithoutHistoricalKeys", func(t *testing.T) {
		f := federationtest.New(t)

		errs := &testErrors{}

		config := testLeafConfig(f)
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		testAssertError(t, testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath), http.StatusNotFound, "not_found")

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldRefuseAnotherMethod", func(t *testing.T) {
		f := federationtest.New(t)

		history := &testHistory{}

		e, signer, errs := testHistorical(t, f, history)

		before := signer.Signed()

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			recorder := testRequest(t, e.ServeHistoricalKeys, method, testHistoricalPath)

			testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")

			assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
		}

		assert.Zero(t, history.Calls())
		assert.Equal(t, before, signer.Signed())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldPublishTheEndpointOnlyWhenItIsConfigured", func(t *testing.T) {
		f := federationtest.New(t)

		e, _, _ := testHistorical(t, f, &testHistory{})

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		assert.Equal(t, testAnchorID+testHistoricalPath, statement.Metadata[federation.EntityTypeFederationEntity][federation.MetadataHistoricalKeysEndpoint])

		config := testAnchorConfig(f)

		statement, err = federation.ParseEntityStatement(testConfiguration(t, config), federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		assert.NotContains(t, statement.Metadata[federation.EntityTypeFederationEntity], federation.MetadataHistoricalKeysEndpoint)
	})

	t.Run("ShouldCapTheMaxAgeAtATenthOfTheLifespan", func(t *testing.T) {
		f := federationtest.New(t)

		config := testHistoricalConfig(f, &testHistory{})
		config.Lifespan = 5 * time.Minute

		e, err := entity.New(config)
		require.NoError(t, err)

		recorder := testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath)

		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Equal(t, []string{"max-age=30"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldAnswerAFaultAsAServerError", func(t *testing.T) {
		f := federationtest.New(t)

		now := f.Now().Unix()

		private, public := testKey(t), testPublicKey(t)

		testCases := []struct {
			name     string
			keys     []federation.HistoricalKey
			err      error
			expected string
		}{
			{"ShouldReportAnError", nil, errors.New(testCause), testCause},
			{"ShouldReportAnErrorWhichIsNotFound", nil, federation.ErrNotFound.WithCause(errors.New(testCause)), "the historical keys could not be obtained"},
			{"ShouldRefuseKeysWithAnError", []federation.HistoricalKey{{Key: public, ExpiresAt: now}}, errors.New(testCause), testCause},
			{"ShouldRefuseAPrivateKey", []federation.HistoricalKey{{Key: private, ExpiresAt: now}}, nil, "the key at index 0 is not a valid public key"},
			{"ShouldRefuseASymmetricKey", []federation.HistoricalKey{{Key: jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "k"}, ExpiresAt: now}}, nil, "the key at index 0 is not a valid public key"},
			{"ShouldRefuseAKeyWithoutMaterial", []federation.HistoricalKey{{Key: jose.JSONWebKey{KeyID: "k"}, ExpiresAt: now}}, nil, "the key at index 0 is not a valid public key"},
			{"ShouldRefuseAKeyWithoutAKeyID", []federation.HistoricalKey{{Key: jose.JSONWebKey{Key: public.Key}, ExpiresAt: now}}, nil, "the key at index 0 has no 'kid'"},
			{"ShouldRefuseAKeyWithoutAnExpiry", []federation.HistoricalKey{{Key: public}}, nil, "the key at index 0 has no time after the epoch at which it expires"},
			{"ShouldRefuseARevocationWithoutATime", []federation.HistoricalKey{{Key: public, ExpiresAt: now, Revoked: &federation.KeyRevocation{Reason: federation.ReasonSuperseded}}}, nil, "the key at index 0 has a revocation without a time"},
			{"ShouldRefuseAKeyIDWhichIsRepeated", []federation.HistoricalKey{{Key: public, ExpiresAt: now}, {Key: public, ExpiresAt: now - 1}}, nil, "not unique"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				history := &testHistory{keys: tc.keys, err: tc.err}

				e, signer, errs := testHistorical(t, f, history)

				before := signer.Signed()

				description := testAssertError(t, testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath), http.StatusInternalServerError, "server_error")

				assert.NotContains(t, description, testCause)
				assert.Equal(t, before, signer.Signed())

				reported := errs.Wait(t, 1)

				require.Len(t, reported, 1)

				assert.ErrorIs(t, reported[0], federation.ErrServerError)
				assert.Contains(t, reported[0].Error(), tc.expected)
			})
		}
	})

	t.Run("ShouldAnswerASignerWhichFailsAsAServerError", func(t *testing.T) {
		f := federationtest.New(t)

		e, signer, errs := testHistorical(t, f, &testHistory{})

		signer.FailSigning(errors.New(testCause))

		description := testAssertError(t, testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath), http.StatusInternalServerError, "server_error")

		assert.NotContains(t, description, testCause)

		reported := errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.ErrorIs(t, reported[0], federation.ErrServerError)
		assert.Contains(t, reported[0].Error(), testCause)
	})

	t.Run("ShouldNotSignOrReportARequestWhichEnded", func(t *testing.T) {
		f := federationtest.New(t)

		history := &testHistory{}

		e, signer, errs := testHistorical(t, f, history)

		for _, err := range []error{nil, context.Canceled, errors.New(testCause)} {
			ctx, cancel := context.WithCancel(t.Context())

			history.Set(func() ([]federation.HistoricalKey, error) {
				cancel()

				return nil, err
			})

			before := signer.Signed()

			recorder := httptest.NewRecorder()

			e.ServeHistoricalKeys(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, testHistoricalPath, nil))

			testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

			assert.Equal(t, before, signer.Signed())
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldNotReportARequestWhichEndedWhileItWasSigned", func(t *testing.T) {
		f := federationtest.New(t)

		signer := testNewHookSigner(t)

		errs := &testErrors{}

		config := testHistoricalConfig(f, &testHistory{})
		config.Signer = signer
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		testAssertEndedWhileSigning(t, signer, errs, e.ServeHistoricalKeys, testHistoricalPath)
	})

	t.Run("ShouldServeRequestsInParallel", func(t *testing.T) {
		f := federationtest.New(t)

		now := f.Now().Unix()

		history := &testHistory{keys: []federation.HistoricalKey{{Key: testPublicKey(t), ExpiresAt: now - 1, Revoked: &federation.KeyRevocation{RevokedAt: now - 2}}}}

		e, _, errs := testHistorical(t, f, history)

		keys := testConfigurationKeys(t, f, e)

		var wg sync.WaitGroup

		for range 16 {
			wg.Go(func() {
				recorder := testRequest(t, e.ServeHistoricalKeys, http.MethodGet, testHistoricalPath)

				historical, err := federation.VerifyHistoricalKeys(recorder.Body.String(), testAnchorID, keys, f.Options())

				assert.NoError(t, err)
				assert.Len(t, historical, 1)
			})
		}

		wg.Wait()

		assert.Equal(t, 16, history.Calls())
		assert.Empty(t, errs.Errors())
	})
}

func TestServeSignedJWKS(t *testing.T) {
	t.Run("ShouldServeTheSignedJWKSet", func(t *testing.T) {
		f := federationtest.New(t)

		signing, encryption := testProtocolKey(t, "sig"), testEncryptionKey(t, "enc")

		source := &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{signing, encryption}}}

		e, signer, errs := testSigned(t, f, source)

		handler := e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)

		for _, target := range []string{testSignedPath, testSignedPath + "?sub=" + testOtherID + "&unknown=1"} {
			before := signer.Signed()

			recorder := testRequest(t, handler, http.MethodGet, target)

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			assert.Equal(t, []string{testJWKSetType}, recorder.Header().Values("Content-Type"))
			assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
			assert.Equal(t, []string{strconv.Itoa(recorder.Body.Len())}, recorder.Header().Values("Content-Length"))
			assert.Equal(t, before+1, signer.Signed())

			compact := recorder.Body.String()

			header, claims := testSegment(t, compact, 0), testSegment(t, compact, 1)

			keys := testConfigurationKeys(t, f, e)

			assert.Equal(t, "jwk-set+jwt", header["typ"])
			assert.NotNil(t, keys.Key(fmt.Sprint(header["kid"])))
			assert.Len(t, claims, 5)
			assert.Equal(t, testLeafID, claims["iss"])
			assert.Equal(t, testLeafID, claims["sub"])
			assert.InDelta(t, f.Now().Unix(), claims["iat"], 0)
			assert.InDelta(t, f.Now().Add(time.Hour).Unix(), claims["exp"], 0)

			jwks, expires, err := federation.VerifySignedJWKS(compact, testLeafID, keys, f.Options())
			require.NoError(t, err)
			require.Len(t, jwks.Keys, 2)

			assert.Equal(t, f.Now().Add(time.Hour).Unix(), expires.Unix())
			assert.Equal(t, []string{signing.KeyID, encryption.KeyID}, []string{jwks.Keys[0].KeyID, jwks.Keys[1].KeyID})
			assert.Equal(t, []string{"sig", "enc"}, []string{jwks.Keys[0].Use, jwks.Keys[1].Use})
			assert.Equal(t, signing.Key, jwks.Keys[0].Key)
			assert.Equal(t, encryption.Key, jwks.Keys[1].Key)

			_, err = federation.VerifyHistoricalKeys(compact, testLeafID, keys, f.Options())

			assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		}

		assert.Equal(t, []jose.JSONWebKey{signing, encryption}, source.keys.Keys)
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldServeHeadWithoutTheBody", func(t *testing.T) {
		f := federationtest.New(t)

		e, _, errs := testSigned(t, f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "")}}})

		testAssertHead(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty))

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldSignTheSetOfEveryRequest", func(t *testing.T) {
		f := federationtest.New(t)

		first, second := testProtocolKey(t, ""), testProtocolKey(t, "")

		source := &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first}}}

		e, _, errs := testSigned(t, f, source)

		handler := e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)

		keys := testConfigurationKeys(t, f, e)

		for _, key := range []jose.JSONWebKey{first, second} {
			source.Set(func() (*jose.JSONWebKeySet, error) { return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, nil })

			jwks, _, err := federation.VerifySignedJWKS(testRequest(t, handler, http.MethodGet, testSignedPath).Body.String(), testLeafID, keys, f.Options())
			require.NoError(t, err)
			require.Len(t, jwks.Keys, 1)

			assert.Equal(t, key.KeyID, jwks.Keys[0].KeyID)
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldIssueTheSetAtTheTimeBeforeItIsRead", func(t *testing.T) {
		f := federationtest.New(t)

		key := testProtocolKey(t, "")

		source := &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}}

		e, _, errs := testSigned(t, f, source)

		start := f.Now()

		source.Set(func() (*jose.JSONWebKeySet, error) {
			f.SetNow(start.Add(5 * time.Second))

			return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, nil
		})

		recorder := testRequest(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), http.MethodGet, testSignedPath)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		claims := testSegment(t, recorder.Body.String(), 1)

		assert.InDelta(t, start.Unix(), claims["iat"], 0)
		assert.InDelta(t, start.Add(time.Hour).Unix(), claims["exp"], 0)
		assert.Equal(t, start.Add(5*time.Second), f.Now())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldServeTheSetOfEachEntityType", func(t *testing.T) {
		f := federationtest.New(t)

		client, provider := testProtocolKey(t, ""), testProtocolKey(t, "")

		config := testSignedConfig(f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{client}}})

		sources := config.SignedJWKS

		sources[federation.EntityTypeOpenIDProvider] = (&testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{provider}}}).Keys

		e, err := entity.New(config)
		require.NoError(t, err)

		delete(sources, federation.EntityTypeOpenIDRelyingParty)
		delete(sources, federation.EntityTypeOpenIDProvider)

		keys := testConfigurationKeys(t, f, e)

		for entityType, key := range map[string]jose.JSONWebKey{federation.EntityTypeOpenIDRelyingParty: client, federation.EntityTypeOpenIDProvider: provider} {
			jwks, _, err := federation.VerifySignedJWKS(testRequest(t, e.ServeSignedJWKS(entityType), http.MethodGet, testSignedPath).Body.String(), testLeafID, keys, f.Options())
			require.NoError(t, err)
			require.Len(t, jwks.Keys, 1)

			assert.Equal(t, key.KeyID, jwks.Keys[0].KeyID)
		}
	})

	t.Run("ShouldPanicForAnEntityTypeWhichIsNotConfiguredWhenItIsMounted", func(t *testing.T) {
		f := federationtest.New(t)

		e, _, _ := testSigned(t, f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "")}}})

		assert.NotPanics(t, func() { e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty) })

		for _, entityType := range []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeFederationEntity, "", "OpenID_Relying_Party"} {
			assert.PanicsWithValue(t, fmt.Sprintf("entity: ServeSignedJWKS is called for the Entity Type %q, which is not in the SignedJWKS of the Config", entityType), func() { e.ServeSignedJWKS(entityType) })
		}

		plain, err := entity.New(testLeafConfig(f))
		require.NoError(t, err)

		assert.Panics(t, func() { plain.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty) })
	})

	t.Run("ShouldRefuseAnotherMethod", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "")}}}

		e, signer, errs := testSigned(t, f, source)

		before := signer.Signed()

		recorder := testRequest(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), http.MethodPost, testSignedPath)

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")

		assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
		assert.Zero(t, source.Calls())
		assert.Equal(t, before, signer.Signed())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldAnswerAFaultAsAServerError", func(t *testing.T) {
		f := federationtest.New(t)

		federationKeys, err := testEntitySigner(f, testLeafID).PublicKeys(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, federationKeys.Keys)

		renamed := federationKeys.Keys[0]
		renamed.KeyID = "another"

		private := testKey(t)

		set := func(keys ...jose.JSONWebKey) *jose.JSONWebKeySet { return &jose.JSONWebKeySet{Keys: keys} }

		testCases := []struct {
			name     string
			keys     *jose.JSONWebKeySet
			err      error
			expected string
		}{
			{"ShouldReportAnError", nil, errors.New(testCause), testCause},
			{"ShouldReportAnErrorWhichIsNotFound", nil, federation.ErrNotFound.WithCause(errors.New(testCause)), "the JWK Set of the Entity Type \"openid_relying_party\" could not be obtained"},
			{"ShouldRefuseASetWithAnError", set(testProtocolKey(t, "")), errors.New(testCause), testCause},
			{"ShouldRefuseNoSetWithoutAnError", nil, nil, "returned nil and no error"},
			{"ShouldRefuseASetWithoutKeys", set(), nil, "the 'keys' member of the JWK Set is not an array"},
			{"ShouldRefuseASetWithoutAKey", &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}, nil, "no key which is usable"},
			{"ShouldRefuseASigningKeyWithoutAUseBesideAnEncryptionKey", set(testProtocolKey(t, ""), testEncryptionKey(t, "enc")), nil, "has an encryption key and a key without a 'use'"},
			{"ShouldRefuseAnEncryptionKeyWithoutAUseBesideASigningKey", set(testProtocolKey(t, "sig"), testEncryptionKey(t, "")), nil, "has an encryption key and a key without a 'use'"},
			{"ShouldRefuseAFederationEntityKey", set(testProtocolKey(t, ""), federationKeys.Keys[0]), nil, "has the Federation Entity Key at index 1"},
			{"ShouldRefuseAFederationEntityKeyWithAnotherKeyID", set(renamed), nil, "has the Federation Entity Key at index 0"},
			{"ShouldRefuseAPrivateKey", set(private), nil, "the key at index 0 is not a valid public key"},
			{"ShouldRefuseASymmetricKey", set(jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "k"}), nil, "the key at index 0 is not a valid public key"},
			{"ShouldRefuseAKeyWithoutMaterial", set(jose.JSONWebKey{KeyID: "k"}), nil, "the key at index 0 is not a valid public key"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, signer, errs := testSigned(t, f, &testProtocolKeys{keys: tc.keys, err: tc.err})

				before := signer.Signed()

				description := testAssertError(t, testRequest(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), http.MethodGet, testSignedPath), http.StatusInternalServerError, "server_error")

				assert.NotContains(t, description, testCause)
				assert.Equal(t, before, signer.Signed())

				reported := errs.Wait(t, 1)

				require.Len(t, reported, 1)

				assert.ErrorIs(t, reported[0], federation.ErrServerError)
				assert.Contains(t, reported[0].Error(), tc.expected)
			})
		}
	})

	t.Run("ShouldAnswerASignerWhichFailsAsAServerError", func(t *testing.T) {
		f := federationtest.New(t)

		e, signer, errs := testSigned(t, f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "")}}})

		signer.FailSigning(errors.New(testCause))

		description := testAssertError(t, testRequest(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), http.MethodGet, testSignedPath), http.StatusInternalServerError, "server_error")

		assert.NotContains(t, description, testCause)

		reported := errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.ErrorIs(t, reported[0], federation.ErrServerError)
		assert.Contains(t, reported[0].Error(), testCause)
	})

	t.Run("ShouldNotSignOrReportARequestWhichEnded", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testProtocolKeys{}

		e, signer, errs := testSigned(t, f, source)

		handler := e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)

		key := testProtocolKey(t, "")

		outcomes := []struct {
			keys *jose.JSONWebKeySet
			err  error
		}{
			{&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, nil},
			{nil, nil},
			{nil, context.Canceled},
			{nil, errors.New(testCause)},
		}

		for _, outcome := range outcomes {
			ctx, cancel := context.WithCancel(t.Context())

			source.Set(func() (*jose.JSONWebKeySet, error) {
				cancel()

				return outcome.keys, outcome.err
			})

			before := signer.Signed()

			recorder := httptest.NewRecorder()

			handler(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, testSignedPath, nil))

			testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

			assert.Equal(t, before, signer.Signed())
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldNotReportARequestWhichEndedWhileItWasSigned", func(t *testing.T) {
		f := federationtest.New(t)

		signer := testNewHookSigner(t)

		errs := &testErrors{}

		config := testSignedConfig(f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "")}}})
		config.Signer = signer
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		testAssertEndedWhileSigning(t, signer, errs, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), testSignedPath)
	})

	t.Run("ShouldDiscardASetWhichIsSignedWithAKeyOfIt", func(t *testing.T) {
		f := federationtest.New(t)

		signer := testNewHookSigner(t)

		next := testKey(t)

		protocol := next.Public()
		protocol.KeyID = "protocol"

		errs := &testErrors{}

		config := testSignedConfig(f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{protocol}}})
		config.Signer = signer
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		handler := e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)

		signings, publics := signer.Calls()

		require.Equal(t, http.StatusOK, testRequest(t, handler, http.MethodGet, testSignedPath).Code)

		after, afterPublics := signer.Calls()

		assert.Equal(t, 1, after-signings)
		assert.Equal(t, 2, afterPublics-publics)

		var rotate sync.Once

		signer.OnSign(func(context.Context) error {
			rotate.Do(func() { signer.Rotate(next) })

			return nil
		})

		testAssertError(t, testRequest(t, handler, http.MethodGet, testSignedPath), http.StatusInternalServerError, "server_error")

		reported := errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.ErrorIs(t, reported[0], federation.ErrServerError)
		assert.Contains(t, reported[0].Error(), "is signed with a Federation Entity Key which is the key at index 0 of it")

		signer.OnSign(nil)

		testAssertError(t, testRequest(t, handler, http.MethodGet, testSignedPath), http.StatusInternalServerError, "server_error")

		reported = errs.Errors()

		require.Len(t, reported, 2)

		assert.Contains(t, reported[1].Error(), "has the Federation Entity Key at index 0")
	})

	t.Run("ShouldDiscardASetWithAKeyWhichTheSignerPublishesWhileItIsSigned", func(t *testing.T) {
		f := federationtest.New(t)

		signer := testNewHookSigner(t)

		added := testKey(t)

		protocol := added.Public()
		protocol.KeyID = "protocol"

		errs := &testErrors{}

		config := testSignedConfig(f, &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, ""), protocol}}})
		config.Signer = signer
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		signer.OnSign(func(context.Context) error {
			signer.Publish(added.Public())

			return nil
		})

		testAssertError(t, testRequest(t, e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty), http.MethodGet, testSignedPath), http.StatusInternalServerError, "server_error")

		reported := errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.Contains(t, reported[0].Error(), "has the Federation Entity Key at index 1")
	})

	t.Run("ShouldServeRequestsInParallel", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testProtocolKeys{keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testProtocolKey(t, "sig"), testEncryptionKey(t, "enc")}}}

		e, _, errs := testSigned(t, f, source)

		handler := e.ServeSignedJWKS(federation.EntityTypeOpenIDRelyingParty)

		keys := testConfigurationKeys(t, f, e)

		var wg sync.WaitGroup

		for range 16 {
			wg.Go(func() {
				jwks, _, err := federation.VerifySignedJWKS(testRequest(t, handler, http.MethodGet, testSignedPath).Body.String(), testLeafID, keys, f.Options())

				if assert.NoError(t, err) {
					assert.Len(t, jwks.Keys, 2)
				}
			})
		}

		wg.Wait()

		assert.Equal(t, 16, source.Calls())
		assert.Empty(t, errs.Errors())
	})
}

type testHistory struct {
	mu    sync.Mutex
	keys  []federation.HistoricalKey
	err   error
	list  func() (keys []federation.HistoricalKey, err error)
	calls int
}

func (h *testHistory) ListHistoricalKeys(context.Context) (keys []federation.HistoricalKey, err error) {
	h.mu.Lock()

	h.calls++

	list := h.list

	keys, err = h.keys, h.err

	h.mu.Unlock()

	if list != nil {
		return list()
	}

	return keys, err
}

func (h *testHistory) Set(list func() (keys []federation.HistoricalKey, err error)) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.list = list
}

func (h *testHistory) Calls() (calls int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.calls
}

type testProtocolKeys struct {
	mu     sync.Mutex
	keys   *jose.JSONWebKeySet
	err    error
	source func() (keys *jose.JSONWebKeySet, err error)
	calls  int
}

func (p *testProtocolKeys) Keys(context.Context) (keys *jose.JSONWebKeySet, err error) {
	p.mu.Lock()

	p.calls++

	source := p.source

	keys, err = p.keys, p.err

	p.mu.Unlock()

	if source != nil {
		return source()
	}

	return keys, err
}

func (p *testProtocolKeys) Set(source func() (keys *jose.JSONWebKeySet, err error)) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.source = source
}

func (p *testProtocolKeys) Calls() (calls int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.calls
}

func testHistoricalConfig(f *federationtest.Federation, history entity.HistoricalKeyStorage) (config entity.Config) {
	config = testAnchorConfig(f)

	config.Lifespan = time.Hour
	config.Endpoints.HistoricalKeys = testAnchorID + testHistoricalPath
	config.HistoricalKeys = history

	return config
}

func testHistorical(t *testing.T, f *federationtest.Federation, history entity.HistoricalKeyStorage) (e *entity.Entity, signer *testCountingSigner, errs *testErrors) {
	t.Helper()

	errs = &testErrors{}

	config := testHistoricalConfig(f, history)

	signer = &testCountingSigner{Signer: config.Signer}

	config.Signer = signer
	config.OnError = errs.OnError

	e, err := entity.New(config)
	require.NoError(t, err)

	return e, signer, errs
}

func testSignedConfig(f *federationtest.Federation, source *testProtocolKeys) (config entity.Config) {
	config = testLeafConfig(f)

	config.Lifespan = time.Hour
	config.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"signed_jwks_uri": testLeafID + testSignedPath}})
	config.SignedJWKS = map[string]func(context.Context) (*jose.JSONWebKeySet, error){federation.EntityTypeOpenIDRelyingParty: source.Keys}

	return config
}

func testSigned(t *testing.T, f *federationtest.Federation, source *testProtocolKeys) (e *entity.Entity, signer *testCountingSigner, errs *testErrors) {
	t.Helper()

	errs = &testErrors{}

	config := testSignedConfig(f, source)

	signer = &testCountingSigner{Signer: config.Signer}

	config.Signer = signer
	config.OnError = errs.OnError

	e, err := entity.New(config)
	require.NoError(t, err)

	return e, signer, errs
}

func testConfigurationKeys(t *testing.T, f *federationtest.Federation, e *entity.Entity) (keys *jose.JSONWebKeySet) {
	t.Helper()

	compact, err := e.EntityConfiguration(t.Context())
	require.NoError(t, err)

	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
	require.NoError(t, err)
	require.NoError(t, statement.VerifySignature(statement.JWKS))

	return statement.JWKS
}

func testProtocolKey(t *testing.T, use string) (key jose.JSONWebKey) {
	t.Helper()

	key = testPublicKey(t)

	key.Use = use

	return key
}

func testEncryptionKey(t *testing.T, use string) (key jose.JSONWebKey) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return jose.JSONWebKey{Key: &private.PublicKey, KeyID: "enc-" + private.X.Text(62)[:16], Algorithm: "ECDH-ES", Use: use}
}

func testCloneHistory(keys []federation.HistoricalKey) (cloned []federation.HistoricalKey) {
	cloned = make([]federation.HistoricalKey, len(keys))

	for i, key := range keys {
		if cloned[i] = key; key.Revoked != nil {
			revoked := *key.Revoked

			cloned[i].Revoked = &revoked
		}
	}

	return cloned
}

func testHistoryValues(t *testing.T, keys []federation.HistoricalKey) (values []string) {
	t.Helper()

	for _, key := range keys {
		data, err := key.Key.MarshalJSON()
		require.NoError(t, err)

		value := fmt.Sprintf("%s iat=%d exp=%d nbf=%d", data, key.IssuedAt, key.ExpiresAt, key.NotBefore)

		if key.Revoked != nil {
			value += fmt.Sprintf(" revoked=%d reason=%s", key.Revoked.RevokedAt, key.Revoked.Reason)
		}

		values = append(values, value)
	}

	return values
}

type testHookSigner struct {
	mu       sync.Mutex
	signing  jose.JSONWebKey
	public   []jose.JSONWebKey
	onSign   func(ctx context.Context) (err error)
	signings int
	publics  int
}

func testNewHookSigner(t *testing.T) (signer *testHookSigner) {
	t.Helper()

	key := testKey(t)

	return &testHookSigner{signing: key, public: []jose.JSONWebKey{key.Public()}}
}

func (s *testHookSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.mu.Lock()

	s.signings++

	onSign := s.onSign

	s.mu.Unlock()

	if onSign != nil {
		if err = onSign(ctx); err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	signing := s.signing

	return &signing, nil
}

func (s *testHookSigner) PublicKeys(context.Context) (keys *jose.JSONWebKeySet, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.publics++

	return &jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey{}, s.public...)}, nil
}

func (s *testHookSigner) OnSign(onSign func(ctx context.Context) (err error)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.onSign = onSign
}

func (s *testHookSigner) Rotate(key jose.JSONWebKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signing, s.public = key, append(s.public, key.Public())
}

func (s *testHookSigner) Publish(key jose.JSONWebKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.public = append(s.public, key)
}

func (s *testHookSigner) Calls() (signings, publics int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.signings, s.publics
}

func testAssertEndedWhileSigning(t *testing.T, signer *testHookSigner, errs *testErrors, handler http.HandlerFunc, target string) {
	t.Helper()

	var entered atomic.Int64

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	signer.OnSign(func(ctx context.Context) error {
		entered.Add(1)

		cancel()

		return ctx.Err()
	})

	recorder := httptest.NewRecorder()

	handler(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil))

	testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

	assert.Equal(t, int64(1), entered.Load())
	assert.Empty(t, errs.Errors())

	expired := &testDeadlineContext{Context: t.Context(), done: make(chan struct{})}

	signer.OnSign(func(ctx context.Context) error {
		entered.Add(1)

		expired.expire()

		<-ctx.Done()

		return ctx.Err()
	})

	recorder = httptest.NewRecorder()

	handler(recorder, httptest.NewRequestWithContext(expired, http.MethodGet, target, nil))

	testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

	reported := errs.Wait(t, 1)

	require.Len(t, reported, 1)

	assert.Equal(t, int64(2), entered.Load())
	assert.Contains(t, reported[0].Error(), "the request reached its deadline")
}

type testDeadlineContext struct {
	context.Context

	done chan struct{}
	once sync.Once
}

func (c *testDeadlineContext) Done() (done <-chan struct{}) {
	return c.done
}

func (c *testDeadlineContext) Err() (err error) {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (c *testDeadlineContext) expire() {
	c.once.Do(func() { close(c.done) })
}

func testAssertHead(t *testing.T, handler http.HandlerFunc) {
	t.Helper()

	server := httptest.NewServer(handler)
	defer server.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	response, err := server.Client().Do(request)
	require.NoError(t, err)

	served, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.NotEmpty(t, served)

	request, err = http.NewRequestWithContext(t.Context(), http.MethodHead, server.URL, nil)
	require.NoError(t, err)

	response, err = server.Client().Do(request)
	require.NoError(t, err)

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, []string{testJWKSetType}, response.Header.Values("Content-Type"))
	assert.Equal(t, []string{strconv.Itoa(len(served))}, response.Header.Values("Content-Length"))
	assert.Empty(t, body)
}
