// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
)

const testProtocolKeyID = "protocol"

func TestRequestObject(t *testing.T) {
	t.Run("ShouldSignClaims", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		claims := map[string]any{
			"response_type": "code",
			"client_id":     testClientID,
			"max_age":       300,
			"nonce":         "<a&b>",
			"claims":        map[string]any{"id_token": map[string]any{"acr": nil, "sub": map[string]any{"value": "x"}}},
		}

		request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: claims})
		require.NoError(t, err)

		header, payload := testVerified(t, request, &e.key.PublicKey)
		now := float64(e.f.Now().Unix())

		raw, err := base64.RawURLEncoding.DecodeString(strings.Split(request, ".")[1])
		require.NoError(t, err)

		assert.Contains(t, string(raw), `"nonce":"<a&b>"`)
		assert.Equal(t, map[string]any{"typ": "oauth-authz-req+jwt", "alg": "ES256", "kid": testProtocolKeyID}, header)
		assert.Len(t, testIdentifier(t, payload), 32)

		delete(payload, "jti")

		assert.Equal(t, map[string]any{
			"iss":           testClientID,
			"client_id":     testClientID,
			"aud":           testProviderID,
			"iat":           now,
			"exp":           now + 300,
			"response_type": "code",
			"max_age":       float64(300),
			"nonce":         "<a&b>",
			"claims":        map[string]any{"id_token": map[string]any{"acr": nil, "sub": map[string]any{"value": "x"}}},
		}, payload)
		assert.Len(t, claims, 5)
	})

	t.Run("ShouldSignZeroOptions", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{})
		require.NoError(t, err)

		_, payload := testVerified(t, request, &e.key.PublicKey)

		assert.ElementsMatch(t, []string{"iss", "client_id", "aud", "jti", "iat", "exp"}, testNames(payload))
	})

	t.Run("ShouldHaveOtherIdentifierEachTime", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		ids := make([]string, 0, 2)

		for range 2 {
			request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{})
			require.NoError(t, err)

			_, payload := testVerified(t, request, &e.key.PublicKey)
			ids = append(ids, payload["jti"].(string))
		}

		assert.NotEqual(t, ids[0], ids[1])
	})

	t.Run("ShouldAcceptNotBefore", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: map[string]any{"nbf": 1}})
		require.NoError(t, err)

		_, payload := testVerified(t, request, &e.key.PublicKey)

		assert.Equal(t, float64(1), payload["nbf"])
	})

	duration, date := time.Minute, time.Unix(1, 0)
	pointer := &duration

	refused := []struct {
		name  string
		claim string
		value any
		text  string
	}{
		{"ShouldRefuseIssuer", "iss", testClientID, `"iss"`},
		{"ShouldRefuseSubject", "sub", testClientID, `"sub"`},
		{"ShouldRefuseAudience", "aud", testProviderID, `"aud"`},
		{"ShouldRefuseIdentifier", "jti", "x", `"jti"`},
		{"ShouldRefuseIssuedAt", "iat", 1, `"iat"`},
		{"ShouldRefuseExpiration", "exp", 1, `"exp"`},
		{"ShouldRefuseTrustChain", "trust_chain", []string{"x"}, `"trust_chain"`},
		{"ShouldRefuseRequest", "request", "x", `"request"`},
		{"ShouldRefuseRequestURI", "request_uri", "https://rp.example/request", `"request_uri"`},
		{"ShouldRefuseClientSecret", "client_secret", "x", `"client_secret"`},
		{"ShouldRefuseClientAssertion", "client_assertion", "x", `"client_assertion"`},
		{"ShouldRefuseClientAssertionType", "client_assertion_type", "x", `"client_assertion_type"`},
		{"ShouldRefuseOtherClientID", "client_id", testEvilID, "'client_id'"},
		{"ShouldRefuseSubjectInOtherCase", "Sub", testClientID, `"Sub"`},
		{"ShouldRefuseSubjectWithFoldedLetter", "\u017fub", testClientID, "\"\u017fub\""},
		{"ShouldRefuseClientIDInOtherCase", "Client_ID", testClientID, `"Client_ID"`},
		{"ShouldRefuseNil", "state", nil, `"state" has no value`},
		{"ShouldRefuseNilPointer", "state", (*string)(nil), `"state" has no value`},
		{"ShouldRefuseNilMap", "claims", map[string]any(nil), `"claims" has no value`},
		{"ShouldRefuseNilSlice", "authorization_details", []any(nil), `"authorization_details" has no value`},
		{"ShouldRefuseRawNull", "claims", json.RawMessage(" null "), `"claims" has no value`},
		{"ShouldRefuseNilDurationPointer", "max_age", (*time.Duration)(nil), `"max_age" has no value`},
		{"ShouldRefuseDuration", "max_age", duration, `"max_age" is a time.Duration`},
		{"ShouldRefuseDurationPointer", "max_age", pointer, `"max_age" is a time.Duration`},
		{"ShouldRefuseDurationPointerPointer", "max_age", &pointer, `"max_age" is a time.Duration`},
		{"ShouldRefuseTime", "nbf", date, `"nbf" is a time.Time`},
		{"ShouldRefuseTimePointer", "nbf", &date, `"nbf" is a time.Time`},
		{"ShouldRefuseValueWhichCanNotBeEncoded", "nonce", make(chan int), `"nonce"`},
		{"ShouldRefuseDuplicateMember", "claims", json.RawMessage(`{"a":1,"a":2}`), "duplicate member name 'a'"},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			client, provider := e.resolved(t)

			request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{Claims: map[string]any{tc.claim: tc.value}})

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, tc.text)
			assert.Empty(t, request)
		})
	}
}

func TestRequestObjectLifespan(t *testing.T) {
	testCases := []struct {
		name     string
		lifespan time.Duration
		provider time.Duration
		expected float64
	}{
		{"ShouldUseDefault", 0, time.Hour, 300},
		{"ShouldUseLifespan", 90*time.Second + 900*time.Millisecond, time.Hour, 90},
		{"ShouldAcceptLongest", federationclient.MaxRequestObjectLifespan, 2 * time.Hour, 3600},
		// 1.0 Section 12.3: the registration is not used past the expiration of the Trust Chain of the provider.
		{"ShouldExpireWithProvider", 5 * time.Minute, 2 * time.Minute, 120},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			e.lifespan = tc.lifespan
			e.f.Entity(testProviderID).SetLifetime(tc.provider)

			client, provider := e.resolved(t)

			request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{})
			require.NoError(t, err)

			_, payload := testVerified(t, request, &e.key.PublicKey)

			assert.Equal(t, tc.expected, payload["exp"].(float64)-payload["iat"].(float64))
		})
	}

	for name, lifespan := range map[string]time.Duration{
		"ShouldRefuseNegative":         -time.Second,
		"ShouldRefuseLessThanASecond":  time.Second - 1,
		"ShouldRefuseMoreThanLongest":  federationclient.MaxRequestObjectLifespan + 1,
		"ShouldRefuseLessThanNegative": -time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			e.lifespan = lifespan

			_, err := federationclient.New(e.config())

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "RequestObjectLifespan")
		})
	}
}

func TestRequestObjectTrustChain(t *testing.T) {
	testCases := []struct {
		name   string
		chain  func(e *testRequestEnvironment) []string
		peer   bool
		header []string
		err    error
		text   string
	}{
		{"ShouldAddTrustChain", func(e *testRequestEnvironment) []string { return e.f.Entity(testClientID).Chain(testAnchorID) }, false, []string{"trust_chain"}, nil, ""},
		{"ShouldAddPeerTrustChain", func(e *testRequestEnvironment) []string { return e.f.Entity(testClientID).Chain(testAnchorID) }, true, []string{"trust_chain", "peer_trust_chain"}, nil, ""},
		{"ShouldAddTrustChainToOtherTrustAnchor", func(e *testRequestEnvironment) []string { return e.f.Entity(testClientID).Chain(testOtherAnchorID) }, false, []string{"trust_chain"}, nil, ""},
		{"ShouldOmitEmptyTrustChain", func(_ *testRequestEnvironment) []string { return []string{} }, false, nil, nil, ""},
		// 1.0 Section 12.1.1.1.1: the Trust Anchors selected in both Trust Chains MUST be the same.
		{"ShouldRefusePeerTrustChainToOtherTrustAnchor", func(e *testRequestEnvironment) []string { return e.f.Entity(testClientID).Chain(testOtherAnchorID) }, true, nil, federation.ErrInvalidTrustAnchor, "same Trust Anchor"},
		{"ShouldRefusePeerTrustChainWithoutTrustChain", func(_ *testRequestEnvironment) []string { return nil }, true, nil, federation.ErrServerError, "requires a TrustChain"},
		{"ShouldRefuseTrustChainOfOtherEntity", func(e *testRequestEnvironment) []string { return e.f.Entity(testProviderID).Chain(testAnchorID) }, false, nil, federation.ErrInvalidTrustChain, "not the Trust Chain of the Relying Party"},
		{"ShouldRefuseTrustChainToUnknownTrustAnchor", func(e *testRequestEnvironment) []string {
			return []string{e.f.Entity(testClientID).Configuration(), e.f.Entity(testIntermediateID).SubordinateStatement(testClientID)}
		}, false, nil, federation.ErrInvalidTrustAnchor, ""},
		{"ShouldRefuseTrustChainWhichIsNotValid", func(_ *testRequestEnvironment) []string { return []string{"a.b.c"} }, false, nil, federation.ErrInvalidTrustChain, "The Trust Chain of the Relying Party is not valid"},
		{"ShouldRefuseExpiredTrustChainWithinClockSkew", func(e *testRequestEnvironment) []string {
			now := e.f.Now()

			e.f.Entity(testClientID).SetLifetime(time.Minute)
			e.f.SetNow(now.Add(-time.Minute))

			defer e.f.SetNow(now)

			return e.f.Entity(testClientID).Chain(testAnchorID)
		}, false, nil, federation.ErrInvalidTrustChain, "The Trust Chain of the Relying Party is expired"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			e.skew = time.Minute

			client, provider := e.resolved(t)
			chain := tc.chain(e)
			requests := e.f.Requests("")

			request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{TrustChain: chain, PeerTrustChain: tc.peer})

			assert.Equal(t, requests, e.f.Requests(""))

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.ErrorContains(t, err, tc.text)
				assert.Empty(t, request)

				return
			}

			require.NoError(t, err)

			header, payload := testVerified(t, request, &e.key.PublicKey)
			expected := map[string][]string{"trust_chain": chain, "peer_trust_chain": provider.TrustChain}

			assert.ElementsMatch(t, append([]string{"typ", "alg", "kid"}, tc.header...), testNames(header))

			for _, name := range tc.header {
				assert.Equal(t, testAny(expected[name]), header[name])
			}

			assert.NotContains(t, payload, "trust_chain")
			assert.NotContains(t, payload, "peer_trust_chain")
		})
	}
}

func TestRequestObjectTrustChainAfterKey(t *testing.T) {
	testCases := []struct {
		name  string
		after time.Duration
		err   error
	}{
		// The expiration of the Trust Chain of the Relying Party does not bound that of the Request Object.
		{"ShouldAcceptUntilExpired", 59 * time.Second, nil},
		{"ShouldRefuseTrustChainWhichExpiresWhileTheKeyIsObtained", time.Minute, federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			e.f.Entity(testClientID).SetLifetime(time.Minute)

			client, provider := e.resolved(t)
			chain := e.f.Entity(testClientID).Chain(testAnchorID)

			e.during = func() { e.f.SetNow(e.f.Now().Add(tc.after)) }

			request, err := client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{TrustChain: chain})

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.ErrorContains(t, err, "The Trust Chain of the Relying Party is expired")
				assert.Empty(t, request)

				return
			}

			require.NoError(t, err)

			_, payload := testVerified(t, request, &e.key.PublicKey)

			assert.Equal(t, float64(300), payload["exp"].(float64)-payload["iat"].(float64))
		})
	}
}

func TestRequestProvider(t *testing.T) {
	testCases := []struct {
		name   string
		change func(e *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider
		err    error
	}{
		{"ShouldAcceptProvider", func(_ *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			return provider
		}, nil},
		{"ShouldAcceptUntilExpired", func(e *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			e.f.SetNow(provider.ExpiresAt.Add(-time.Second))

			return provider
		}, nil},
		{"ShouldIgnoreChangedFields", func(_ *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			return &federationclient.Provider{EntityID: provider.EntityID, TrustChain: provider.TrustChain, TrustAnchor: testEvilID, Metadata: map[string]any{
				"request_object_signing_alg_values_supported":      "x",
				"token_endpoint_auth_signing_alg_values_supported": "x",
				"token_endpoint_auth_methods_supported":            "x",
			}}
		}, nil},
		{"ShouldRefuseNil", func(_ *testRequestEnvironment, _ *federationclient.Provider) *federationclient.Provider { return nil }, federation.ErrServerError},
		{"ShouldRefuseZero", func(_ *testRequestEnvironment, _ *federationclient.Provider) *federationclient.Provider {
			return &federationclient.Provider{}
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseExpiredWithinClockSkew", func(e *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			e.f.SetNow(provider.ExpiresAt)

			provider.ExpiresAt = provider.ExpiresAt.Add(time.Hour)

			return provider
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseChangedEntityID", func(_ *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			provider.EntityID = testEvilID

			return provider
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseChangedTrustChain", func(_ *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			provider.TrustChain[0] = provider.TrustChain[0][:len(provider.TrustChain[0])-8] + "AAAAAAAA"

			return provider
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseEntityWhichIsNotProvider", func(e *testRequestEnvironment, _ *federationclient.Provider) *federationclient.Provider {
			return &federationclient.Provider{EntityID: testClientID, TrustChain: e.f.Entity(testClientID).Chain(testAnchorID)}
		}, federation.ErrInvalidMetadata},
		{"ShouldRefuseTrustAnchorOfOtherClient", func(e *testRequestEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			e.f.AddEntity(testThirdAnchorID)

			provider.TrustChain = []string{e.f.Entity(testProviderID).Configuration(), e.f.Entity(testIntermediateID).SubordinateStatement(testProviderID), e.f.Entity(testThirdAnchorID).SubordinateStatement(testIntermediateID)}

			return provider
		}, federation.ErrInvalidTrustAnchor},
	}

	for _, tc := range testCases {
		for name, sign := range testSigned {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				e := newTestRequestEnvironment(t)
				e.skew = time.Minute

				client, provider := e.resolved(t)
				requests := e.f.Requests("")

				compact, err := sign(t.Context(), client, tc.change(e, provider))

				assert.Equal(t, requests, e.f.Requests(""))

				if tc.err == nil {
					require.NoError(t, err)
					testVerified(t, compact, &e.key.PublicKey)

					return
				}

				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, compact)
			})
		}
	}

	for name, sign := range testSigned {
		t.Run("ShouldRefuseProviderWhichExpiresWhileTheKeyIsObtained/"+name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			client, provider := e.resolved(t)

			e.protocol = func(_ context.Context, _ federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
				e.f.SetNow(provider.ExpiresAt)

				return &jose.JSONWebKey{Key: e.key, KeyID: testProtocolKeyID}, nil
			}

			compact, err := sign(t.Context(), client, provider)

			require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
			assert.Empty(t, compact)
		})

		t.Run("ShouldRefuseClientWhichNewDidNotReturn/"+name, func(t *testing.T) {
			for _, client := range []*federationclient.Client{nil, {}} {
				_, err := sign(t.Context(), client, &federationclient.Provider{})

				require.ErrorIs(t, err, federation.ErrServerError)
			}
		})
	}
}

func TestRequestKey(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	large, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	elliptical, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	supports := func(values any) map[string]any {
		return map[string]any{"request_object_signing_alg_values_supported": values, "token_endpoint_auth_signing_alg_values_supported": values}
	}

	testCases := []struct {
		name     string
		key      *jose.JSONWebKey
		metadata map[string]any
		alg      string
		err      error
		text     string
	}{
		{"ShouldSignWithRS256WithoutAlgorithm", &jose.JSONWebKey{Key: large, KeyID: "a"}, supports([]string{"none", "RS256"}), "RS256", nil, ""},
		{"ShouldSignWithAlgorithmOfKey", &jose.JSONWebKey{Key: large, KeyID: "a", Algorithm: "PS256", Use: "sig", KeyOps: []string{"sign"}}, supports([]string{"PS256"}), "PS256", nil, ""},
		{"ShouldSignWithES256", &jose.JSONWebKey{Key: elliptical, KeyID: "a"}, nil, "ES256", nil, ""},
		{"ShouldSignWithEdDSA", &jose.JSONWebKey{Key: edwards, KeyID: "a"}, nil, "EdDSA", nil, ""},
		{"ShouldRefuseAlgorithmWhichIsNotSupported", &jose.JSONWebKey{Key: large, KeyID: "a"}, supports([]string{"PS256", "ES256"}), "", federation.ErrServerError, `does not have "RS256"`},
		{"ShouldRefuseNoSupportedAlgorithm", &jose.JSONWebKey{Key: large, KeyID: "a"}, supports([]string{}), "", federation.ErrServerError, "lists no algorithm"},
		{"ShouldRefuseSupportedAlgorithmsWhichAreNotArray", &jose.JSONWebKey{Key: large, KeyID: "a"}, supports("RS256"), "", federation.ErrInvalidMetadata, "is not an array"},
		{"ShouldRefuseSupportedAlgorithmWhichIsNotString", &jose.JSONWebKey{Key: large, KeyID: "a"}, supports([]any{"RS256", 1}), "", federation.ErrInvalidMetadata, "is not an array of strings"},
		{"ShouldRefuseNil", nil, nil, "", federation.ErrServerError, "not a private key"},
		{"ShouldRefuseEmpty", &jose.JSONWebKey{KeyID: "a"}, nil, "", federation.ErrServerError, "not a private key"},
		{"ShouldRefusePublic", &jose.JSONWebKey{Key: &elliptical.PublicKey, KeyID: "a"}, nil, "", federation.ErrServerError, "not a private key"},
		{"ShouldRefuseSymmetric", &jose.JSONWebKey{Key: make([]byte, 64), KeyID: "a", Algorithm: "HS256"}, supports([]string{"HS256"}), "", federation.ErrServerError, "not a private key"},
		{"ShouldRefuseSymmetricAlgorithm", &jose.JSONWebKey{Key: large, KeyID: "a", Algorithm: "HS256"}, supports([]string{"HS256"}), "", federation.ErrServerError, "'alg'"},
		{"ShouldRefuseNone", &jose.JSONWebKey{Key: large, KeyID: "a", Algorithm: "none"}, supports([]string{"none"}), "", federation.ErrServerError, "'alg'"},
		{"ShouldRefuseNoKeyID", &jose.JSONWebKey{Key: elliptical}, nil, "", federation.ErrServerError, "'kid'"},
		{"ShouldRefuseSmallRSA", &jose.JSONWebKey{Key: small, KeyID: "a"}, nil, "", federation.ErrServerError, "1024 bit"},
		{"ShouldRefuseEncryptionUse", &jose.JSONWebKey{Key: elliptical, KeyID: "a", Use: "enc"}, nil, "", federation.ErrServerError, "'use'"},
		{"ShouldRefuseOperationsWithoutSign", &jose.JSONWebKey{Key: elliptical, KeyID: "a", KeyOps: []string{"deriveKey"}}, nil, "", federation.ErrServerError, "'key_ops'"},
	}

	for _, tc := range testCases {
		for name, sign := range testSigned {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				e := newTestRequestEnvironment(t)
				e.protocol = func(_ context.Context, _ federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
					return tc.key, nil
				}

				metadata := testMetadata("op")

				for parameter, value := range tc.metadata {
					metadata[parameter] = value
				}

				e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

				client, provider := e.resolved(t)
				compact, err := sign(t.Context(), client, provider)

				if tc.err != nil {
					require.ErrorIs(t, err, tc.err)
					assert.ErrorContains(t, err, tc.text)
					assert.Empty(t, compact)

					return
				}

				require.NoError(t, err)

				header, _ := testVerified(t, compact, tc.key.Public().Key)

				assert.Equal(t, tc.alg, header["alg"])
				assert.Equal(t, "a", header["kid"])
			})
		}
	}

	for name, sign := range testSigned {
		t.Run("ShouldRefuseFederationEntityKey/"+name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)

			e.protocol = func(ctx context.Context, _ federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
				key, err := e.f.Entity(testClientID).Signer().SigningKey(ctx)
				key.KeyID = "other"

				return key, err
			}

			client, provider := e.resolved(t)
			compact, err := sign(t.Context(), client, provider)

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "is a Federation Entity Key")
			assert.Empty(t, compact)
		})

		t.Run("ShouldReturnErrorOfProtocolKeys/"+name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			e.protocol = func(_ context.Context, _ federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
				return nil, errTest
			}

			client, provider := e.resolved(t)
			_, err := sign(t.Context(), client, provider)

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorIs(t, err, errTest)
		})

		t.Run("ShouldReturnErrorOfSigner/"+name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)
			_, provider := e.resolved(t)

			config := e.config()

			for _, failure := range []error{errTest, nil} {
				config.Signer = testFailingSigner{err: failure}

				client, err := federationclient.New(config)
				require.NoError(t, err)

				compact, err := sign(t.Context(), client, provider)

				require.ErrorIs(t, err, federation.ErrServerError)
				assert.Equal(t, failure != nil, errors.Is(err, errTest))
				assert.Empty(t, compact)
			}
		})
	}

	t.Run("ShouldReadParameterOfEachJWT", func(t *testing.T) {
		for name, parameter := range map[string]string{"RequestObject": "request_object_signing_alg_values_supported", "ClientAssertion": "token_endpoint_auth_signing_alg_values_supported"} {
			e := newTestRequestEnvironment(t)

			metadata := testMetadata("op")
			metadata[parameter] = []string{"PS256"}

			e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

			client, provider := e.resolved(t)

			for other, sign := range testSigned {
				_, err := sign(t.Context(), client, provider)

				assert.Equal(t, other != name, err == nil, "%s with %s", other, parameter)
			}
		}
	})
}

func TestProtocolKeyRequest(t *testing.T) {
	const otherID = "https://oq.example"

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	e := newTestRequestEnvironment(t)

	metadata := testMetadata("op")
	metadata["request_object_signing_alg_values_supported"] = []string{"none", "PS256"}
	metadata["token_endpoint_auth_signing_alg_values_supported"] = []string{"RS256"}

	e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})
	e.f.AddEntity(otherID, testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {
		"issuer": otherID,
		"request_object_signing_alg_values_supported": []string{"ES256"},
		"token_endpoint_auth_methods_supported":       []string{"private_key_jwt"},
	}})

	var requests []federationclient.ProtocolKeyRequest

	// A Relying Party which has a key for each algorithm serves both providers with one Client.
	e.protocol = func(_ context.Context, request federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
		algorithms := slices.Clone(request.Algorithms)

		requests = append(requests, federationclient.ProtocolKeyRequest{Provider: request.Provider, Purpose: request.Purpose, Algorithms: algorithms})

		// What the function does with its argument has no effect on what is checked.
		clear(request.Algorithms)

		for _, alg := range algorithms {
			switch alg {
			case "PS256", "RS256":
				return &jose.JSONWebKey{Key: private, KeyID: "rsa", Algorithm: alg}, nil
			}
		}

		return &jose.JSONWebKey{Key: e.key, KeyID: "ec"}, nil
	}

	client := e.client(t)

	signed := make([]any, 0, 4)

	for _, id := range []string{testProviderID, otherID} {
		provider, err := client.Provider(t.Context(), id)
		require.NoError(t, err)

		for _, name := range []string{"RequestObject", "ClientAssertion"} {
			compact, err := testSigned[name](t.Context(), client, provider)
			require.NoError(t, err)

			var public any = &private.PublicKey

			if id == otherID {
				public = &e.key.PublicKey
			}

			header, _ := testVerified(t, compact, public)
			signed = append(signed, header["alg"])
		}
	}

	assert.Equal(t, []any{"PS256", "RS256", "ES256", "ES256"}, signed)
	assert.Equal(t, []federationclient.ProtocolKeyRequest{
		{Provider: testProviderID, Purpose: federationclient.ProtocolKeyPurposeRequestObject, Algorithms: []string{"none", "PS256"}},
		{Provider: testProviderID, Purpose: federationclient.ProtocolKeyPurposeClientAssertion, Algorithms: []string{"RS256"}},
		{Provider: otherID, Purpose: federationclient.ProtocolKeyPurposeRequestObject, Algorithms: []string{"ES256"}},
		{Provider: otherID, Purpose: federationclient.ProtocolKeyPurposeClientAssertion},
	}, requests)
}

func TestClientAssertion(t *testing.T) {
	t.Run("ShouldSignClaims", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.lifespan = 10 * time.Minute

		client, provider := e.resolved(t)

		ids := make([]string, 0, 2)

		for range 2 {
			assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})
			require.NoError(t, err)

			header, payload := testVerified(t, assertion, &e.key.PublicKey)
			now := float64(e.f.Now().Unix())

			assert.Equal(t, map[string]any{"typ": "JWT", "alg": "ES256", "kid": testProtocolKeyID}, header)
			assert.Len(t, testIdentifier(t, payload), 32)

			ids = append(ids, payload["jti"].(string))

			delete(payload, "jti")

			assert.Equal(t, map[string]any{"iss": testClientID, "sub": testClientID, "aud": testProviderID, "iat": now, "exp": now + 60}, payload)
		}

		assert.NotEqual(t, ids[0], ids[1])
	})

	t.Run("ShouldExpireWithProvider", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		e.f.SetNow(provider.ExpiresAt.Add(-20 * time.Second))

		assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})
		require.NoError(t, err)

		_, payload := testVerified(t, assertion, &e.key.PublicKey)

		assert.Equal(t, float64(provider.ExpiresAt.Unix()), payload["exp"])
	})

	methods := []struct {
		name    string
		methods any
		err     error
	}{
		{"ShouldAcceptPrivateKeyJWT", []string{"client_secret_basic", "private_key_jwt"}, nil},
		// 1.0 Section 12.1.4: RPs MUST only use mutually supported methods.
		{"ShouldRefuseOtherMethods", []string{"client_secret_basic", "self_signed_tls_client_auth"}, federation.ErrServerError},
		{"ShouldRefuseNoMethods", []string{}, federation.ErrServerError},
		// RFC 8414 Section 2: the default of an omitted list is client_secret_basic.
		{"ShouldRefuseMethodsWhichAreAbsent", nil, federation.ErrServerError},
		{"ShouldRefuseMethodsWhichAreNotArray", "private_key_jwt", federation.ErrInvalidMetadata},
	}

	for _, tc := range methods {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)

			metadata := testMetadata("op")

			if metadata["token_endpoint_auth_methods_supported"] = tc.methods; tc.methods == nil {
				delete(metadata, "token_endpoint_auth_methods_supported")
			}

			e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})

			client, provider := e.resolved(t)

			assertion, err := client.ClientAssertion(t.Context(), provider, federationclient.ClientAssertionOptions{})

			if tc.err == nil {
				require.NoError(t, err)
				assert.NotEmpty(t, assertion)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.Empty(t, assertion)

			if tc.err == federation.ErrServerError {
				assert.ErrorContains(t, err, "token_endpoint_auth_methods_supported")
			}
		})
	}
}

func TestTrustChain(t *testing.T) {
	t.Run("ShouldReturnTrustChainToEachTrustAnchor", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		client, provider := e.resolved(t)

		for _, anchor := range []string{testAnchorID, testOtherAnchorID} {
			chain, err := client.TrustChain(t.Context(), anchor)

			require.NoError(t, err)
			assert.Equal(t, e.f.Entity(testClientID).Chain(anchor), chain)

			_, err = client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{TrustChain: chain, PeerTrustChain: anchor == provider.TrustAnchor})

			require.NoError(t, err)
		}

		assert.Equal(t, 1, client.KeptProviders())
	})

	t.Run("ShouldKeepTrustChainFor30Seconds", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.cache = federation.NewMemoryStatementCache()

		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		first[0] = "changed"
		requests := e.f.Requests("")

		e.f.Entity(testClientID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "new"}})
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

		second, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.NotEqual(t, "changed", second[0])
		assert.Equal(t, requests, e.f.Requests(""))

		e.f.SetNow(e.f.Now().Add(time.Second))

		third, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.Equal(t, e.f.Entity(testClientID).Configuration(), third[0])
		assert.NotEqual(t, second[0], third[0])
	})

	t.Run("ShouldResolveExpiredTrustChainAgain", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.f.Entity(testClientID).SetLifetime(10 * time.Second)

		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(10 * time.Second))

		second, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.NotEqual(t, first[0], second[0])
	})

	t.Run("ShouldRefuseExpiredTrustChainWithinClockSkew", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.skew = time.Minute

		e.f.Handle("rp.example", testHandler(e.f.Entity(testClientID).Configuration()))
		e.f.SetNow(e.f.Now().Add(federationtest.DefaultLifetime))

		_, err := e.client(t).TrustChain(t.Context(), testAnchorID)

		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "The Trust Chain of the Relying Party is expired")
	})

	t.Run("ShouldKeepFailureFor30Seconds", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.f.Fail("rp.example", http.StatusServiceUnavailable)

		client := e.client(t)

		_, err := client.TrustChain(t.Context(), testAnchorID)
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)

		requests := e.f.Requests("")

		_, err = client.TrustChain(t.Context(), testAnchorID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, requests, e.f.Requests(""))

		e.f.Fail("rp.example", 0)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
	})

	t.Run("ShouldShareResolution", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		gate := e.gate()
		gate.only = testClientID

		// The resolution of the Relying Party is not counted for the limits.
		e.concurrent = 1

		client := e.client(t)
		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error, 1)

		go func() {
			_, err := client.TrustChain(ctx, testAnchorID)
			first <- err
		}()

		testNext(t, gate.entered)

		cancel()

		require.ErrorIs(t, <-first, context.Canceled)

		_, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		var group sync.WaitGroup

		for range 8 {
			group.Go(func() {
				_, err := client.TrustChain(t.Context(), testAnchorID)
				assert.NoError(t, err)
			})
		}

		close(gate.open)
		group.Wait()

		assert.Empty(t, gate.entered)
	})

	t.Run("ShouldAcceptEntityConfigurationWhichIsNotReachable", func(t *testing.T) {
		e := newTestRequestEnvironment(t)
		e.f.Fail("rp.example", http.StatusServiceUnavailable)

		client, provider := e.resolved(t)

		chain, err := e.config().Chains.Resolve(t.Context(), testClientID, federation.WithEntityConfiguration(e.f.Entity(testClientID).Configuration()), federation.WithTrustAnchors(provider.TrustAnchor))
		require.NoError(t, err)

		_, err = client.RequestObject(t.Context(), provider, federationclient.RequestObjectOptions{TrustChain: chain.Raw(), PeerTrustChain: true})

		require.NoError(t, err)
	})

	for name, anchor := range map[string]string{"ShouldRefuseNoTrustAnchor": "", "ShouldRefuseUnknownTrustAnchor": testEvilID} {
		t.Run(name, func(t *testing.T) {
			e := newTestRequestEnvironment(t)

			_, err := e.client(t).TrustChain(t.Context(), anchor)

			require.ErrorIs(t, err, federation.ErrInvalidTrustAnchor)
			assert.Zero(t, e.f.Requests(""))
		})
	}

	t.Run("ShouldRefuseClientWhichNewDidNotReturn", func(t *testing.T) {
		_, err := (&federationclient.Client{}).TrustChain(t.Context(), testAnchorID)

		require.ErrorIs(t, err, federation.ErrServerError)
	})
}

func TestTrustChainKept(t *testing.T) {
	const host = "rp.example"

	setup := func(t *testing.T) (e *testRequestEnvironment, reported chan error) {
		t.Helper()

		e = newTestRequestEnvironment(t)
		reported = make(chan error, 8)
		e.onError = func(_ context.Context, err error) { reported <- err }

		return e, reported
	}

	t.Run("ShouldReturnLastTrustChainUntilExpired", func(t *testing.T) {
		e, reported := setup(t)
		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		expires := e.f.Now().Add(federationtest.DefaultLifetime)

		e.f.Fail("im.example", http.StatusServiceUnavailable)

		for i := range 2 {
			e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

			second, err := client.TrustChain(t.Context(), testAnchorID)
			require.NoError(t, err)
			assert.Equal(t, first, second)

			second[0] = "changed"
			requests := e.f.Requests("")

			require.ErrorIs(t, testReceived(t, reported), federation.ErrTemporarilyUnavailable, "attempt %d", i)

			third, err := client.TrustChain(t.Context(), testAnchorID)

			require.NoError(t, err)
			assert.Equal(t, first, third)
			assert.Equal(t, requests, e.f.Requests(""))
			assert.Empty(t, reported)
		}

		// Another Trust Anchor has no Trust Chain which was kept.
		e.f.Fail(host, http.StatusServiceUnavailable)

		_, err = client.TrustChain(t.Context(), testOtherAnchorID)
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)

		e.f.SetNow(expires)

		_, err = client.TrustChain(t.Context(), testAnchorID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Empty(t, reported)
	})

	t.Run("ShouldReplaceKeptTrustChain", func(t *testing.T) {
		e, _ := setup(t)
		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		second, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)
		require.NotEqual(t, first, second)

		e.f.Fail(host, http.StatusServiceUnavailable)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		third, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.Equal(t, second, third)
	})

	// The Trust Chain of the Relying Party has less than the RequestObjectLifespan left, and rests no longer for it.
	t.Run("ShouldReplaceKeptTrustChainWhichIsShort", func(t *testing.T) {
		e, _ := setup(t)

		e.f.Entity(testClientID).SetLifetime(4 * time.Minute)

		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		second, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.NotEqual(t, first, second)
	})

	t.Run("ShouldDropKeptTrustChainAfterFinalFailure", func(t *testing.T) {
		e, reported := setup(t)
		client := e.client(t)

		_, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.f.Entity(testIntermediateID).RemoveSubordinate(testClientID)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.TrustChain(t.Context(), testAnchorID)
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		e.f.Fail(host, http.StatusServiceUnavailable)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.TrustChain(t.Context(), testAnchorID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Empty(t, reported)
	})

	t.Run("ShouldReturnLastTrustChainWhenFetcherPanics", func(t *testing.T) {
		e, reported := setup(t)
		e.panics = &atomic.Bool{}

		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.panics.Store(true)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		second, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.ErrorContains(t, testReceived(t, reported), "panicked")
	})

	t.Run("ShouldReturnLastTrustChainInPlaceOfExpiredOneWithinClockSkew", func(t *testing.T) {
		e, reported := setup(t)
		e.skew = time.Minute

		client := e.client(t)

		e.f.Entity(testClientID).SetLifetime(testMemoryLifespan)

		stale := e.f.Entity(testClientID).Configuration()

		e.f.Entity(testClientID).SetLifetime(time.Hour)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		e.f.Handle(host, testHandler(stale))
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		second, err := client.TrustChain(t.Context(), testAnchorID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.ErrorContains(t, testReceived(t, reported), "The Trust Chain of the Relying Party is expired")
	})

	t.Run("ShouldNotWaitForHostWhichHangs", func(t *testing.T) {
		e, reported := setup(t)

		var hangs atomic.Bool

		entered, open := make(chan struct{}, 8), make(chan struct{})

		e.f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if hangs.Load() {
				entered <- struct{}{}

				<-open

				rw.WriteHeader(http.StatusServiceUnavailable)

				return
			}

			testHandler(e.f.Entity(testClientID).Configuration()).ServeHTTP(rw, r)
		}))

		client := e.client(t)

		first, err := client.TrustChain(t.Context(), testAnchorID)
		require.NoError(t, err)

		hangs.Store(true)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		release := sync.OnceFunc(func() { close(open) })
		defer release()

		second, err := client.TrustChain(ctx, testAnchorID)
		require.NoError(t, err)
		assert.Equal(t, first, second)

		// The resolution is shared, and the time which is waited is that from its start.
		started := time.Now()

		third, err := client.TrustChain(ctx, testAnchorID)

		require.NoError(t, err)
		assert.Equal(t, first, third)
		assert.Less(t, time.Since(started), time.Second)
		assert.Len(t, entered, 1)
		assert.Empty(t, reported)

		// A kept Trust Chain which is expired is not returned, and the resolution is waited for.
		e.f.SetNow(e.f.Now().Add(federationtest.DefaultLifetime))

		failed := make(chan error, 1)

		go func() {
			_, err := client.TrustChain(t.Context(), testAnchorID)
			failed <- err
		}()

		select {
		case err = <-failed:
			require.Fail(t, "the call did not wait", "%v", err)
		case <-time.After(100 * time.Millisecond):
		}

		release()

		require.ErrorIs(t, <-failed, federation.ErrTemporarilyUnavailable)
	})
}

var testSigned = map[string]func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error){
	"RequestObject": func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error) {
		return client.RequestObject(ctx, provider, federationclient.RequestObjectOptions{})
	},
	"ClientAssertion": func(ctx context.Context, client *federationclient.Client, provider *federationclient.Provider) (compact string, err error) {
		return client.ClientAssertion(ctx, provider, federationclient.ClientAssertionOptions{})
	},
}

type testRequestEnvironment struct {
	*testEnvironment

	key      *ecdsa.PrivateKey
	protocol func(ctx context.Context, request federationclient.ProtocolKeyRequest) (key *jose.JSONWebKey, err error)
	during   func()
	lifespan time.Duration
}

// The Relying Party has a Trust Chain to two Trust Anchors of the Client, and the provider to the first.
func newTestRequestEnvironment(t *testing.T) (e *testRequestEnvironment) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	e = &testRequestEnvironment{testEnvironment: newTestEnvironment(t), key: key}

	e.f.AddEntity(testClientID, testIntermediateID, testOtherAnchorID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "old"}})
	e.anchors = append(e.anchors, e.f.AddEntity(testOtherAnchorID).TrustAnchor())

	return e
}

func (e *testRequestEnvironment) config() (config federationclient.Config) {
	config = e.testEnvironment.config()

	config.Signer = e.f.Entity(testClientID).Signer()
	config.RequestObjectLifespan = e.lifespan

	config.ProtocolKeys = func(ctx context.Context, request federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
		if e.protocol != nil {
			return e.protocol(ctx, request)
		}

		if e.during != nil {
			e.during()
		}

		return &jose.JSONWebKey{Key: e.key, KeyID: testProtocolKeyID}, nil
	}

	return config
}

func (e *testRequestEnvironment) client(t *testing.T) (client *federationclient.Client) {
	t.Helper()

	client, err := federationclient.New(e.config())
	require.NoError(t, err)

	return client
}

func (e *testRequestEnvironment) resolved(t *testing.T) (client *federationclient.Client, provider *federationclient.Provider) {
	t.Helper()

	client = e.client(t)

	provider, err := client.Provider(t.Context(), testProviderID)
	require.NoError(t, err)

	return client, provider
}

type testFailingSigner struct {
	err error
}

func (s testFailingSigner) SigningKey(_ context.Context) (key *jose.JSONWebKey, err error) {
	return nil, s.err
}

func (s testFailingSigner) PublicKeys(_ context.Context) (keys *jose.JSONWebKeySet, err error) {
	return nil, s.err
}

func testHandler(configuration string) (handler http.Handler) {
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

		_, _ = rw.Write([]byte(configuration))
	})
}

// testVerified reads the JWT with the standard library alone, so that nothing which signed it verifies it.
func testVerified(t *testing.T, compact string, public any) (header, payload map[string]any) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	decoded := make([][]byte, len(segments))

	for i, segment := range segments {
		var err error

		decoded[i], err = base64.RawURLEncoding.Strict().DecodeString(segment)
		require.NoError(t, err)
	}

	require.NoError(t, json.Unmarshal(decoded[0], &header))
	require.NoError(t, json.Unmarshal(decoded[1], &payload))

	signed := []byte(segments[0] + "." + segments[1])
	digest := sha256.Sum256(signed)
	signature := decoded[2]

	switch key := public.(type) {
	case *ecdsa.PublicKey:
		require.Equal(t, "ES256", header["alg"])
		require.Len(t, signature, 64)
		require.True(t, ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])))
	case ed25519.PublicKey:
		require.Equal(t, "EdDSA", header["alg"])
		require.True(t, ed25519.Verify(key, signed, signature))
	case *rsa.PublicKey:
		if header["alg"] == "PS256" {
			require.NoError(t, rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, nil))

			break
		}

		require.Equal(t, "RS256", header["alg"])
		require.NoError(t, rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature))
	default:
		require.Fail(t, "the type of the key is not known")
	}

	return header, payload
}

func testReceived(t *testing.T, errs <-chan error) (err error) {
	t.Helper()

	select {
	case err = <-errs:
		return err
	case <-time.After(5 * time.Second):
		require.Fail(t, "no error was reported")

		return nil
	}
}

func testNext[T any](t *testing.T, values <-chan T) (value T) {
	t.Helper()

	select {
	case value = <-values:
		return value
	case <-time.After(5 * time.Second):
		require.Fail(t, "nothing was received")

		return value
	}
}

func testIdentifier(t *testing.T, payload map[string]any) (raw []byte) {
	t.Helper()

	require.IsType(t, "", payload["jti"])

	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload["jti"].(string))
	require.NoError(t, err)

	return raw
}

func testNames(members map[string]any) (names []string) {
	for name := range members {
		names = append(names, name)
	}

	return names
}

func testAny(values []string) (converted []any) {
	for _, value := range values {
		converted = append(converted, value)
	}

	return converted
}
