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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestClientAttestation_Draft12(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	client, method, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

	require.NoError(t, err)
	assert.Equal(t, attestationTestClientID, client.GetID())
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)

	attestation := f.attestation(func(claims map[string]any) { claims["iss"] = "https://attester.example" }, nil)
	pop := f.pop(func(claims map[string]any) { claims["iss"] = "https://another.example" }, nil, nil)

	_, method, err = f.authenticate(f.request(attestation, pop, f.form()))

	require.NoError(t, err)
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
}

func TestClientAttestation_Draft07(t *testing.T) {
	vci := func(claims map[string]any) {
		delete(claims, "iat")

		claims["iss"] = "https://attester.example"
		claims["nbf"] = attestationTestNow.Add(-time.Minute).Unix()
		claims["wallet_name"] = "Example Wallet"
		claims["wallet_link"] = "https://wallet.example/info"
	}

	popIssuer := func(claims map[string]any) { claims["iss"] = attestationTestClientID }

	t.Run("ShouldPassVCIShape", func(t *testing.T) {
		policy := &attestationTestPolicy{}

		f := newAttestationTestFixture(t, nil, ClientAttestationDraft07)
		f.config.attestation.Policy = policy

		_, method, err := f.authenticate(f.request(f.attestation(vci, nil), f.pop(popIssuer, nil, nil), f.form()))

		require.NoError(t, err)
		assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		require.Len(t, policy.seen, 1)
		assert.Equal(t, "Example Wallet", policy.seen[0].WalletName)
		assert.Equal(t, "https://wallet.example/info", policy.seen[0].WalletLink)
		assert.Equal(t, "https://attester.example", policy.seen[0].Issuer)
		assert.True(t, policy.seen[0].IssuedAt.IsZero())
		assert.Equal(t, attestationTestNow.Add(-time.Minute), policy.seen[0].NotBefore)
	})

	t.Run("ShouldFailVCIShapeUnderDefault", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		_, _, err := f.authenticate(f.request(f.attestation(vci, nil), f.pop(popIssuer, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "'iat'")
	})

	t.Run("ShouldFailMissingAttestationIssuer", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft07)

		_, _, err := f.authenticate(f.request(f.attestation(func(claims map[string]any) { delete(claims, "iss") }, nil), f.pop(popIssuer, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "'iss'")
	})

	t.Run("ShouldFailMissingPoPIssuer", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft07)

		_, _, err := f.authenticate(f.request(f.attestation(vci, nil), f.pop(func(claims map[string]any) { delete(claims, "iss") }, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "'iss'")
	})

	t.Run("ShouldFailPoPIssuerOtherThanSubject", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft07)

		_, _, err := f.authenticate(f.request(f.attestation(vci, nil), f.pop(func(claims map[string]any) { claims["iss"] = "https://another.example" }, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "'iss'")
	})
}

func TestClientAttestation_Rejects(t *testing.T) {
	skew := 10 * time.Second

	otherKey := newAttestationTestKey(t)

	type mutations struct {
		attestation       func(claims map[string]any)
		attestationHeader func(f *attestationTestFixture, header map[string]any)
		attestationKey    func(f *attestationTestFixture) any
		pop               func(claims map[string]any)
		popHeader         func(header map[string]any)
		popKey            any
		form              func(form url.Values)
		request           func(r *http.Request)
		anchors           func(f *attestationTestFixture) []*x509.Certificate
		contains          string
		onlyDraft12       bool
	}

	testCases := []struct {
		name string
		mutations
	}{
		{"ShouldFailAttestationTypeMissing", mutations{attestationHeader: func(_ *attestationTestFixture, header map[string]any) { delete(header, "typ") }, contains: "type"}},
		{"ShouldFailAttestationTypeJWT", mutations{attestationHeader: func(_ *attestationTestFixture, header map[string]any) { header["typ"] = "JWT" }, contains: "type"}},
		{"ShouldFailAttestationAlgorithmHS256", mutations{attestationHeader: func(_ *attestationTestFixture, header map[string]any) { header["alg"] = "HS256" }, contains: "algorithm"}},
		{"ShouldFailAttestationAlgorithmES384", mutations{attestationHeader: func(_ *attestationTestFixture, header map[string]any) { header["alg"] = "ES384" }, contains: "algorithm"}},
		{"ShouldFailAnchorInChain", mutations{attestationHeader: func(f *attestationTestFixture, header map[string]any) {
			header["x5c"] = attestationTestChain(f.leaf, f.intermediate, f.root)
		}, contains: "trust anchor"}},
		{"ShouldFailSelfSignedLeaf", mutations{attestationHeader: func(f *attestationTestFixture, header map[string]any) {
			header["x5c"] = attestationTestChain(f.selfSigned)
		}, attestationKey: func(f *attestationTestFixture) any { return f.selfSignedKey }, contains: "self-signed"}},
		{"ShouldFailUntrustedAttester", mutations{anchors: func(f *attestationTestFixture) []*x509.Certificate { return []*x509.Certificate{f.otherRoot} }, contains: "invalid"}},
		{"ShouldFailMissingChainWithoutResolver", mutations{attestationHeader: func(_ *attestationTestFixture, header map[string]any) { delete(header, "x5c") }, contains: "missing"}},
		{"ShouldFailSubjectOtherThanClientIDParameter", mutations{attestation: func(claims map[string]any) { claims["sub"] = "https://other.example" }, contains: "'sub'"}},
		{"ShouldFailSubjectOtherThanClientFound", mutations{form: func(form url.Values) { form.Set(consts.FormParameterClientID, attestationTestOtherClientID) }, contains: "'sub'"}},
		{"ShouldFailExpirationMissing", mutations{attestation: func(claims map[string]any) { delete(claims, "exp") }, contains: "'exp'"}},
		{"ShouldFailNotYetValid", mutations{attestation: func(claims map[string]any) { claims["nbf"] = attestationTestNow.Add(skew + time.Second).Unix() }, contains: "'nbf'"}},
		{"ShouldFailConfirmationMissing", mutations{attestation: func(claims map[string]any) { delete(claims, "cnf") }, contains: "'cnf'"}},
		{"ShouldFailConfirmationPrivateKey", mutations{attestation: func(claims map[string]any) {
			jwk := claims["cnf"].(map[string]any)["jwk"].(map[string]any)
			jwk["d"] = "AAAA"
		}, contains: "'cnf'"}},
		{"ShouldFailConfirmationMalformed", mutations{attestation: func(claims map[string]any) {
			claims["cnf"] = map[string]any{"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": "abc"}}
		}, contains: "'cnf'"}},
		{"ShouldFailAttestationRepeatedMember", mutations{attestation: func(claims map[string]any) { claims["extra"] = json.RawMessage(`{"a":1,"a":2}`) }, contains: "claims could not be decoded"}},
		{"ShouldFailPoPRepeatedMember", mutations{pop: func(claims map[string]any) { claims["extra"] = json.RawMessage(`{"a":1,"a":2}`) }, contains: "claims could not be decoded"}},
		{"ShouldFailPoPTypeWrong", mutations{popHeader: func(header map[string]any) { header["typ"] = "JWT" }, contains: "'typ'"}},
		{"ShouldFailPoPAlgorithmHS256", mutations{popHeader: func(header map[string]any) { header["alg"] = "HS256" }, contains: "proof of possession"}},
		{"ShouldFailPoPSignedByAnotherKey", mutations{popKey: otherKey, contains: "signature"}},
		{"ShouldFailPoPAudienceEndpoint", mutations{pop: func(claims map[string]any) { claims["aud"] = attestationTestIssuer + "/token" }, contains: "'aud'"}},
		{"ShouldFailPoPAudienceTwoValues", mutations{pop: func(claims map[string]any) { claims["aud"] = []any{attestationTestIssuer, "https://other.example"} }, contains: "'aud'", onlyDraft12: true}},
		{"ShouldFailPoPJTIMissing", mutations{pop: func(claims map[string]any) { delete(claims, "jti") }, contains: "'jti'"}},
		{"ShouldFailPoPIssuedAtMissing", mutations{pop: func(claims map[string]any) { delete(claims, "iat") }, contains: "'iat'"}},
		{"ShouldFailPoPIssuedAtStale", mutations{pop: func(claims map[string]any) {
			claims["iat"] = attestationTestNow.Add(-5*time.Minute - skew - time.Second).Unix()
		}, contains: "'iat'"}},
		{"ShouldFailPoPIssuedAtOutOfRange", mutations{pop: func(claims map[string]any) { claims["iat"] = -1e300 }, contains: "'iat'"}},
		{"ShouldFailPoPIssuedAtFuture", mutations{pop: func(claims map[string]any) { claims["iat"] = attestationTestNow.Add(skew + time.Second).Unix() }, contains: "'iat'"}},
		{"ShouldFailPoPHeaderMissing", mutations{request: func(r *http.Request) { r.Header.Del(consts.HeaderOAuthClientAttestationPoP) }, contains: consts.HeaderOAuthClientAttestationPoP}},
		{"ShouldFailAttestationHeaderMissing", mutations{request: func(r *http.Request) { r.Header.Del(consts.HeaderOAuthClientAttestation) }, contains: consts.HeaderOAuthClientAttestation}},
		{"ShouldFailPoPHeaderMissingWithDPoP", mutations{request: func(r *http.Request) {
			r.Header.Del(consts.HeaderOAuthClientAttestationPoP)
			r.Header.Set(consts.HeaderDPoP, "eyJ0eXAiOiJkcG9wK2p3dCJ9.e30.c2ln")
		}, contains: "DPoP"}},
	}

	for _, profile := range []ClientAttestationProfile{ClientAttestationDraft12, ClientAttestationDraft07} {
		t.Run(attestationTestProfileName(profile), func(t *testing.T) {
			for _, tc := range testCases {
				if tc.onlyDraft12 && profile != ClientAttestationDraft12 {
					continue
				}

				t.Run(tc.name, func(t *testing.T) {
					f := newAttestationTestFixture(t, nil, profile)

					if tc.anchors != nil {
						f.anchors.anchors = tc.anchors(f)
					}

					var key any = f.attesterKey

					if tc.attestationKey != nil {
						key = tc.attestationKey(f)
					}

					var header func(header map[string]any)

					if tc.attestationHeader != nil {
						header = func(h map[string]any) { tc.attestationHeader(f, h) }
					}

					attestation := f.attestationWithKey(key, tc.attestation, header)
					pop := f.pop(tc.pop, tc.popHeader, tc.popKey)

					form := f.form()

					if tc.form != nil {
						tc.form(form)
					}

					r := f.request(attestation, pop, form)

					if tc.request != nil {
						tc.request(r)
					}

					_, _, err := f.authenticate(r)

					assertAttestationError(t, err, "invalid_client", tc.contains)
				})
			}
		})
	}
}

func TestClientAttestation_AudienceArray(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	_, method, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["aud"] = []any{attestationTestIssuer} }, nil, nil), f.form()))

	require.NoError(t, err)
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)

	f = newAttestationTestFixture(t, nil, ClientAttestationDraft07)

	attestation := f.attestation(func(claims map[string]any) { claims["iss"] = "https://attester.example" }, nil)

	pop := f.pop(func(claims map[string]any) {
		claims["iss"] = attestationTestClientID
		claims["aud"] = []any{"https://other.example", attestationTestIssuer}
	}, nil, nil)

	_, method, err = f.authenticate(f.request(attestation, pop, f.form()))

	require.NoError(t, err)
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)

	pop = f.pop(func(claims map[string]any) {
		claims["iss"] = attestationTestClientID
		claims["aud"] = []any{"https://other.example", attestationTestIssuer + "/token"}
	}, nil, nil)

	_, _, err = f.authenticate(f.request(attestation, pop, f.form()))

	assertAttestationError(t, err, "invalid_client", "'aud'")

	pop = f.pop(func(claims map[string]any) {
		claims["iss"] = attestationTestClientID
		claims["aud"] = []any{attestationTestIssuer, 1}
	}, nil, nil)

	_, _, err = f.authenticate(f.request(attestation, pop, f.form()))

	assertAttestationError(t, err, "invalid_client", "'aud'")
}

func TestClientAttestation_Expired(t *testing.T) {
	expired := func(claims map[string]any) {
		claims["iss"] = "https://attester.example"
		claims["exp"] = attestationTestNow.Add(-10*time.Second - time.Second).Unix()
	}

	for _, profile := range []ClientAttestationProfile{ClientAttestationDraft12, ClientAttestationDraft07} {
		t.Run(attestationTestProfileName(profile), func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, profile)

			_, _, err := f.authenticate(f.request(f.attestation(expired, nil), f.pop(func(claims map[string]any) { claims["iss"] = attestationTestClientID }, nil, nil), f.form()))

			assertAttestationError(t, err, "use_fresh_attestation", "'exp'")
			assert.Equal(t, http.StatusBadRequest, ErrorToRFC6749Error(err).CodeField)
		})
	}
}

func TestClientAttestation_FractionalNumericDate(t *testing.T) {
	skew := 10 * time.Second

	testCases := []struct {
		name     string
		claims   func(claims map[string]any)
		err      string
		contains string
	}{
		{"ShouldPassExpirationFractionAfterNow", func(claims map[string]any) {
			claims["exp"] = float64(attestationTestNow.Add(-skew).Unix()) + 0.75
		}, "", ""},
		{"ShouldFailNotBeforeFractionAfterNow", func(claims map[string]any) {
			claims["nbf"] = float64(attestationTestNow.Add(skew).Unix()) + 0.75
		}, "invalid_client", "'nbf'"},
		{"ShouldFailExpirationOutOfRange", func(claims map[string]any) { claims["exp"] = 1e300 }, "invalid_client", "'exp'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

			_, _, err := f.authenticate(f.request(f.attestation(tc.claims, nil), f.pop(nil, nil, nil), f.form()))

			if tc.err == "" {
				require.NoError(t, err)
			} else {
				assertAttestationError(t, err, tc.err, tc.contains)
			}
		})
	}
}

func TestClientAttestation_AnchorProviderFailure(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
	f.anchors.err = errors.New("anchor provider unavailable")

	_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

	assertAttestationError(t, err, "server_error", "anchor provider unavailable")
}

func TestClientAttestation_Subject(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	client, method, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), url.Values{"grant_type": {"client_credentials"}}))

	require.NoError(t, err)
	assert.Equal(t, attestationTestClientID, client.GetID())
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)

	_, _, err = f.authenticate(f.request(f.attestation(func(claims map[string]any) { claims["sub"] = "https://unknown.example" }, nil), f.pop(nil, nil, nil), url.Values{"grant_type": {"client_credentials"}}))

	assertAttestationError(t, err, "invalid_client", "")
}

func TestClientAttestation_SubjectExactName(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	attestation := f.attestation(func(claims map[string]any) { claims["\u017fub"] = "https://unknown.example" }, nil)

	client, _, err := f.authenticate(f.request(attestation, f.pop(nil, nil, nil), url.Values{"grant_type": {"client_credentials"}}))

	require.NoError(t, err)
	assert.Equal(t, attestationTestClientID, client.GetID())
}

func TestClientAttestation_MaxAge(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
	f.config.attestation.MaxAge = time.Hour

	_, _, err := f.authenticate(f.request(f.attestation(func(claims map[string]any) { claims["iat"] = attestationTestNow.Add(-2 * time.Hour).Unix() }, nil), f.pop(nil, nil, nil), f.form()))

	assertAttestationError(t, err, "use_fresh_attestation", "")
	assert.Equal(t, http.StatusBadRequest, ErrorToRFC6749Error(err).CodeField)

	f = newAttestationTestFixture(t, nil, ClientAttestationDraft07)
	f.config.attestation.MaxAge = time.Hour

	attestation := f.attestation(func(claims map[string]any) {
		delete(claims, "iat")

		claims["iss"] = "https://attester.example"
	}, nil)

	_, _, err = f.authenticate(f.request(attestation, f.pop(func(claims map[string]any) { claims["iss"] = attestationTestClientID }, nil, nil), f.form()))

	require.NoError(t, err)
}

func TestClientAttestation_HAIPCryptography(t *testing.T) {
	testCases := []struct {
		name  string
		haip  bool
		fapi2 bool
		err   bool
	}{
		{name: "ShouldPermitConfiguredAlgorithmsForAHAIPClient", haip: true},
		{name: "ShouldFilterAFAPI2Client", fapi2: true, err: true},
		{name: "ShouldFilterAHAIPClientHeldToFAPI2", haip: true, fapi2: true, err: true},
		{name: "ShouldPermitConfiguredAlgorithmsForAPlainClient"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
			f.config.attestation.PoPSigningAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384}
			f.memory.Clients[attestationTestClientID] = &testHAIPAttestationClient{DefaultJARClient: f.client.DefaultJARClient, haip: tc.haip, fapi2: tc.fapi2}

			instance, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			require.NoError(t, err)

			attestation := f.attestation(func(claims map[string]any) {
				claims["cnf"] = map[string]any{"jwk": attestationTestPublicJWK(t, instance)}
			}, nil)

			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: instance}, (&jose.SignerOptions{}).WithType(consts.JSONWebTokenTypeClientAttestationPoP))
			require.NoError(t, err)

			payload, err := json.Marshal(map[string]any{"aud": attestationTestIssuer, "jti": attestationTestJTI(t), "iat": attestationTestNow.Unix()})
			require.NoError(t, err)

			jws, err := signer.Sign(payload)
			require.NoError(t, err)

			pop, err := jws.CompactSerialize()
			require.NoError(t, err)

			_, method, err := f.authenticate(f.request(attestation, pop, f.form()))

			if tc.err {
				assertAttestationError(t, err, "invalid_client", "algorithm")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		})
	}
}

func TestClientAttestation_Replay(t *testing.T) {
	for _, store := range newAttestationTestStores() {
		t.Run(store.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

			attestation := f.attestation(nil, nil)
			pop := f.pop(func(claims map[string]any) { claims["jti"] = "replayed" }, nil, nil)

			_, _, err := f.authenticate(f.request(attestation, pop, f.form()))
			require.NoError(t, err)

			_, _, err = f.authenticate(f.request(attestation, pop, f.form()))
			assertAttestationError(t, err, "invalid_client", "'jti'")

			sum := sha256.Sum256([]byte(f.thumbprint + ".replayed"))
			marker := storage.JTIMarker{Issuer: attestationTestClientID, JTI: base64.RawURLEncoding.EncodeToString(sum[:])}

			assert.Equal(t, attestationTestNow.Add(10*time.Minute+10*time.Second), store.memory.ClientAssertionJTIs[marker])

			other := newAttestationTestKey(t)

			otherAttestation := f.attestation(func(claims map[string]any) { claims["cnf"] = map[string]any{"jwk": attestationTestPublicJWK(t, other)} }, nil)

			_, _, err = f.authenticate(f.request(otherAttestation, f.pop(func(claims map[string]any) { claims["jti"] = "replayed" }, nil, other), f.form()))
			require.NoError(t, err)
		})
	}

	t.Run("ShouldFailStoreFailure", func(t *testing.T) {
		memory := storage.NewMemoryStore()

		store := attestationTestStore{name: "Failing", store: &attestationTestFailingStore{MemoryStore: memory}, memory: memory}

		f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		assertAttestationError(t, err, "server_error", "")
	})
}

func TestClientAttestation_ReplayBoundary(t *testing.T) {
	window := 5*time.Minute + 10*time.Second

	for _, store := range newAttestationTestStores() {
		t.Run(store.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

			attestation := f.attestation(func(claims map[string]any) { claims["exp"] = attestationTestNow.Add(24 * time.Hour).Unix() }, nil)
			pop := f.pop(nil, nil, nil)

			_, _, err := f.authenticate(f.request(attestation, pop, f.form()))
			require.NoError(t, err)

			f.at(attestationTestNow.Add(window - time.Second))

			_, _, err = f.authenticate(f.request(attestation, pop, f.form()))
			assertAttestationError(t, err, "invalid_client", "'jti'")

			f.at(attestationTestNow.Add(window))

			_, _, err = f.authenticate(f.request(attestation, pop, f.form()))
			assertAttestationError(t, err, "invalid_client", "'iat'")

			f.at(attestationTestNow.Add(window + time.Second))

			_, _, err = f.authenticate(f.request(attestation, pop, f.form()))
			assertAttestationError(t, err, "invalid_client", "'iat'")
		})
	}
}

func TestClientAttestation_ReplayDeadline(t *testing.T) {
	window := 5*time.Minute + 10*time.Second

	for _, store := range newAttestationTestStores() {
		t.Run(store.name, func(t *testing.T) {
			t.Run("ShouldFailWhenDeadlinePassesDuringVerification", func(t *testing.T) {
				f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

				attestation := f.attestation(func(claims map[string]any) { claims["exp"] = attestationTestNow.Add(24 * time.Hour).Unix() }, nil)
				pop := f.pop(nil, nil, nil)

				f.at(attestationTestNow.Add(window - time.Second))
				f.anchors.hook = func() { f.at(attestationTestNow.Add(window)) }

				_, _, err := f.authenticate(f.request(attestation, pop, f.form()))
				assertAttestationError(t, err, "invalid_client", "'iat'")
				assert.Empty(t, store.memory.ClientAssertionJTIs)
			})

			t.Run("ShouldFailReplayVerifiedBeforeDeadlineAndReservedAfter", func(t *testing.T) {
				f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

				attestation := f.attestation(func(claims map[string]any) { claims["exp"] = attestationTestNow.Add(24 * time.Hour).Unix() }, nil)
				pop := f.pop(nil, nil, nil)

				_, _, err := f.authenticate(f.request(attestation, pop, f.form()))
				require.NoError(t, err)

				f.at(attestationTestNow.Add(window - time.Second))
				f.anchors.hook = func() { f.memory.Clock = func() time.Time { return attestationTestNow.Add(window + time.Second) } }

				_, _, err = f.authenticate(f.request(attestation, pop, f.form()))
				assertAttestationError(t, err, "invalid_client", "'jti'")
			})
		})
	}
}

func TestClientAttestation_ReplayReservedAfterDeadline(t *testing.T) {
	window := 5*time.Minute + 10*time.Second

	testCases := []struct {
		name     string
		reserved time.Time
		err      string
	}{
		{"ShouldPassReservedBeforeDeadline", attestationTestNow.Add(window - time.Second), ""},
		{"ShouldFailReservedAtDeadline", attestationTestNow.Add(window), "'iat'"},
		{"ShouldFailReservedAfterMarkerExpiry", attestationTestNow.Add(2*window + time.Second), "'iat'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

			store := &attestationTestSlowStore{MemoryStore: f.memory, hook: func() { f.at(tc.reserved) }}
			f.provider.Store = store

			attestation := f.attestation(func(claims map[string]any) { claims["exp"] = attestationTestNow.Add(24 * time.Hour).Unix() }, nil)
			pop := f.pop(nil, nil, nil)

			f.at(attestationTestNow.Add(window - 2*time.Second))

			_, _, err := f.authenticate(f.request(attestation, pop, f.form()))

			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assertAttestationError(t, err, "invalid_client", tc.err)
			}
		})
	}
}

func TestClientAttestation_ReplayConcurrent(t *testing.T) {
	for _, store := range newAttestationTestStores() {
		t.Run(store.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, &store, ClientAttestationDraft12)

			attestation := f.attestation(nil, nil)
			pop := f.pop(nil, nil, nil)

			var (
				wg        sync.WaitGroup
				successes atomic.Int32
				rejected  atomic.Int32
			)

			for range 16 {
				wg.Add(1)

				go func() {
					defer wg.Done()

					if _, _, err := f.authenticate(f.request(attestation, pop, f.form())); err == nil {
						successes.Add(1)
					} else if ErrorToRFC6749Error(err).ErrorField == "invalid_client" {
						rejected.Add(1)
					}
				}()
			}

			wg.Wait()

			assert.Equal(t, int32(1), successes.Load())
			assert.Equal(t, int32(15), rejected.Load())
		})
	}
}

func TestClientAttestation_HeaderShapes(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	attestation := f.attestation(nil, nil)

	testCases := []struct {
		name     string
		apply    func(r *http.Request)
		contains string
	}{
		{"ShouldFailTwoFields", func(r *http.Request) { r.Header.Add(consts.HeaderOAuthClientAttestation, attestation) }, "more than one 'OAuth-Client-Attestation' header"},
		{"ShouldFailTwoValuesInOneField", func(r *http.Request) { r.Header.Set(consts.HeaderOAuthClientAttestation, attestation+", "+attestation) }, "'OAuth-Client-Attestation' header is not a single compact JWS"},
		{"ShouldFailLeadingSpace", func(r *http.Request) { r.Header.Set(consts.HeaderOAuthClientAttestation, " "+attestation) }, "'OAuth-Client-Attestation' header is not a single compact JWS"},
		{"ShouldFailParameter", func(r *http.Request) { r.Header.Set(consts.HeaderOAuthClientAttestation, attestation+";v=1") }, "'OAuth-Client-Attestation' header is not a single compact JWS"},
		{"ShouldFailNotBase64URL", func(r *http.Request) {
			r.Header.Set(consts.HeaderOAuthClientAttestation, attestation[:len(attestation)-2]+"+A")
		}, "'OAuth-Client-Attestation' header is not a single compact JWS"},
		{"ShouldFailTooLong", func(r *http.Request) {
			r.Header.Set(consts.HeaderOAuthClientAttestation, attestation+strings.Repeat("A", 16385-len(attestation)))
		}, "of at most 16384 bytes"},
		{"ShouldFailTwoPoPFields", func(r *http.Request) { r.Header.Add(consts.HeaderOAuthClientAttestationPoP, f.pop(nil, nil, nil)) }, "more than one 'OAuth-Client-Attestation-PoP' header"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := f.request(attestation, f.pop(nil, nil, nil), f.form())

			tc.apply(r)

			_, _, err := f.authenticate(r)

			assertAttestationError(t, err, "invalid_client", tc.contains)
		})
	}
}

func TestClientAttestation_OtherMethod(t *testing.T) {
	t.Run("ShouldIgnoreHeadersForPrivateKeyJWT", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		assertionKey := newAttestationTestKey(t)

		f.memory.Clients[attestationTestOtherClientID] = &DefaultJARClient{
			TokenEndpointAuthMethod:     consts.ClientAuthMethodPrivateKeyJWT,
			TokenEndpointAuthSigningAlg: "ES256",
			JSONWebKeys:                 &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &assertionKey.PublicKey, KeyID: "assertion", Algorithm: "ES256", Use: "sig"}}},
			DefaultClient:               &DefaultClient{ID: attestationTestOtherClientID, GrantTypes: []string{consts.GrantTypeClientCredentials}},
		}

		assertion := signAttestationTestJWT(t, assertionKey, map[string]any{"alg": "ES256", "kid": "assertion"}, map[string]any{
			"iss": attestationTestOtherClientID,
			"sub": attestationTestOtherClientID,
			"aud": attestationTestIssuer,
			"jti": "assertion-1",
			"iat": attestationTestNow.Unix(),
			"exp": attestationTestNow.Add(time.Minute).Unix(),
		})

		form := url.Values{
			consts.FormParameterClientID:            {attestationTestOtherClientID},
			consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			consts.FormParameterClientAssertion:     {assertion},
		}

		client, method, err := f.authenticate(f.request(f.attestation(func(claims map[string]any) { claims["sub"] = attestationTestOtherClientID }, nil), f.pop(nil, nil, nil), form))

		require.NoError(t, err)
		assert.Equal(t, attestationTestOtherClientID, client.GetID())
		assert.Equal(t, consts.ClientAuthMethodPrivateKeyJWT, method)
	})

	t.Run("ShouldFailClientSecretPostIdentifiedByAttestation", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		f.memory.Clients[attestationTestSecretClientID] = &DefaultJARClient{
			TokenEndpointAuthMethod: consts.ClientAuthMethodClientSecretPost,
			DefaultClient:           &DefaultClient{ID: attestationTestSecretClientID, ClientSecret: NewPlainTextClientSecret("secret"), GrantTypes: []string{consts.GrantTypeClientCredentials}},
		}

		form := url.Values{consts.FormParameterGrantType: {consts.GrantTypeClientCredentials}, consts.FormParameterClientSecret: {"secret"}}

		_, _, err := f.authenticate(f.request(f.attestation(func(claims map[string]any) { claims["sub"] = attestationTestSecretClientID }, nil), f.pop(nil, nil, nil), form))

		assertAttestationError(t, err, "invalid_client", "identified only by the client attestation")
	})

	t.Run("ShouldFailMutualTLSIdentifiedByAttestation", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.MTLSEnabled = true

		f.memory.Clients[attestationTestMTLSClientID] = &DefaultMTLSClient{
			DefaultJARClient: &DefaultJARClient{
				TokenEndpointAuthMethod: consts.ClientAuthMethodSelfSignedTLSClientAuth,
				JSONWebKeys:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: f.selfSigned.PublicKey, Certificates: []*x509.Certificate{f.selfSigned}, KeyID: "mtls"}}},
				DefaultClient:           &DefaultClient{ID: attestationTestMTLSClientID, GrantTypes: []string{consts.GrantTypeClientCredentials}},
			},
		}

		r := f.request(f.attestation(func(claims map[string]any) { claims["sub"] = attestationTestMTLSClientID }, nil), f.pop(nil, nil, nil), url.Values{consts.FormParameterGrantType: {consts.GrantTypeClientCredentials}})
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{f.selfSigned}}

		_, _, err := f.authenticate(r)

		assertAttestationError(t, err, "invalid_client", "identified only by the client attestation")

		form := url.Values{consts.FormParameterGrantType: {consts.GrantTypeClientCredentials}, consts.FormParameterClientID: {attestationTestMTLSClientID}}

		r = f.request("", "", form)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{f.selfSigned}}

		_, method, err := f.authenticate(r)

		require.NoError(t, err)
		assert.Equal(t, consts.ClientAuthMethodSelfSignedTLSClientAuth, method)
	})

	t.Run("ShouldFailWithoutHeaders", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		r := f.request("", "", f.form())

		_, _, err := f.authenticate(r)

		assertAttestationError(t, err, "invalid_client", "")
	})

	t.Run("ShouldFailWithClientSecretBasic", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		r := f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form())
		r.SetBasicAuth(url.QueryEscape(attestationTestClientID), "secret")

		_, _, err := f.authenticate(r)

		assertAttestationError(t, err, "invalid_request", "more than one")
	})

	t.Run("ShouldPassWithClientSecretBasicWhenAllowed", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		f.client.AllowMultipleAuthenticationMethods = true

		r := f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form())
		r.SetBasicAuth(url.QueryEscape(attestationTestClientID), "secret")

		_, method, err := f.authenticate(r)

		require.NoError(t, err)
		assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
	})
}

func TestClientAttestation_Hooks(t *testing.T) {
	t.Run("ShouldFailRevocation", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		revocation := &attestationTestRevocation{err: errors.New("revoked by test")}

		f.config.attestation.Revocation = revocation

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "revoked by test")
		require.Len(t, revocation.chains, 1)
		assert.Equal(t, f.root, revocation.chains[0][len(revocation.chains[0])-1])
	})

	t.Run("ShouldFailPolicy", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		f.config.attestation.Policy = &attestationTestPolicy{err: errors.New("refused by test")}

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "refused by test")
	})

	t.Run("ShouldPassPolicyTheAttestation", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		policy := &attestationTestPolicy{}

		f.config.attestation.Policy = policy

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		require.NoError(t, err)
		require.Len(t, policy.seen, 1)
		assert.Equal(t, []*x509.Certificate{f.leaf, f.intermediate, f.root}, policy.seen[0].Chain)
		assert.Equal(t, f.thumbprint, policy.seen[0].Thumbprint)
		assert.Equal(t, attestationTestClientID, policy.seen[0].Subject)
		assert.Equal(t, attestationTestNow, policy.seen[0].IssuedAt)
		assert.Equal(t, attestationTestNow.Add(time.Hour), policy.seen[0].ExpiresAt)
		assert.True(t, policy.seen[0].Key.IsPublic())
		assert.Equal(t, attestationTestClientID, policy.seen[0].Claims["sub"])
	})

	t.Run("ShouldUseResolverOnlyWithoutChain", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		resolver := &attestationTestResolver{key: &f.attesterKey.PublicKey}

		f.config.attestation.Resolver = resolver

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		require.NoError(t, err)
		assert.Zero(t, resolver.calls)

		policy := &attestationTestPolicy{}

		f.config.attestation.Policy = policy

		_, _, err = f.authenticate(f.request(f.attestation(nil, func(header map[string]any) { delete(header, "x5c") }), f.pop(nil, nil, nil), f.form()))

		require.NoError(t, err)
		assert.Equal(t, 1, resolver.calls)
		assert.Equal(t, attestationTestClientID, resolver.claims["sub"])
		require.Len(t, policy.seen, 1)
		assert.Nil(t, policy.seen[0].Chain)
	})
}

func TestClientAttestation_Status(t *testing.T) {
	reference := map[string]any{"status_list": map[string]any{"idx": 5, "uri": attestationTestStatusURI}}

	testCases := []struct {
		name            string
		checker         *attestationTestStatusChecker
		status          map[string]any
		allowUnchecked  bool
		allowUnresolved bool
		forged          bool
		calls           int
		contains        string
	}{
		{name: "ShouldPassValid", checker: &attestationTestStatusChecker{}, status: reference, calls: 1},
		{name: "ShouldFailInvalid", checker: &attestationTestStatusChecker{status: 0x01}, status: reference, calls: 1, contains: "status is not accepted"},
		{name: "ShouldFailSuspended", checker: &attestationTestStatusChecker{status: 0x02}, status: reference, calls: 1, contains: "status is not accepted"},
		{name: "ShouldFailUnchecked", status: reference, contains: "status list reference is not checked"},
		{name: "ShouldPassUncheckedWithOptIn", status: reference, allowUnchecked: true},
		{name: "ShouldFailUnresolved", checker: &attestationTestStatusChecker{err: errors.New("status provider unavailable")}, status: reference, calls: 1, contains: "status provider unavailable"},
		{name: "ShouldPassUnresolvedWithOptIn", checker: &attestationTestStatusChecker{err: errors.New("status provider unavailable")}, status: reference, allowUnresolved: true, calls: 1},
		{name: "ShouldFailOutOfBoundsWithOptIn", checker: &attestationTestStatusChecker{err: statuslist.ErrIndexOutOfBounds}, status: reference, allowUnchecked: true, allowUnresolved: true, calls: 1, contains: "out of bounds"},
		{name: "ShouldFailInvalidReferenceWithOptIn", checker: &attestationTestStatusChecker{}, status: map[string]any{"status_list": map[string]any{"idx": -1, "uri": attestationTestStatusURI}}, allowUnchecked: true, allowUnresolved: true, contains: "reference is invalid"},
		{name: "ShouldIgnoreStatusWithoutStatusList", checker: &attestationTestStatusChecker{status: 0x01}, status: map[string]any{"other": map[string]any{"idx": 5}}},
		{name: "ShouldNotCheckForged", checker: &attestationTestStatusChecker{}, status: reference, forged: true, contains: "signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

			if tc.checker != nil {
				f.config.attestation.Status = tc.checker
			}

			f.config.attestation.AllowUncheckedStatus = tc.allowUnchecked
			f.config.attestation.AllowUnresolvedStatus = tc.allowUnresolved

			key := f.attesterKey
			if tc.forged {
				key = newAttestationTestKey(t)
			}

			attestation := f.attestationWithKey(key, func(claims map[string]any) { claims["status"] = tc.status }, nil)

			_, method, err := f.authenticate(f.request(attestation, f.pop(nil, nil, nil), f.form()))

			if tc.checker != nil {
				require.Len(t, tc.checker.references, tc.calls)

				if tc.calls != 0 {
					assert.Equal(t, &statuslist.Reference{URI: attestationTestStatusURI, Index: 5}, tc.checker.references[0])
				}
			}

			if tc.contains != "" {
				assertAttestationError(t, err, "invalid_client", tc.contains)
				assert.NotContains(t, ErrorToRFC6749Error(err).GetDescription(), attestationTestStatusURI)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		})
	}
}

func TestClientAttestation_StatusNotAnObject(t *testing.T) {
	for _, status := range []any{"https://status.example/list", []any{map[string]any{"status_list": map[string]any{"idx": 5, "uri": attestationTestStatusURI}}}, 1, nil} {
		t.Run(fmt.Sprintf("%T", status), func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

			checker := &attestationTestStatusChecker{}

			f.config.attestation.Status = checker

			attestation := f.attestation(func(claims map[string]any) { claims["status"] = status }, nil)

			_, _, err := f.authenticate(f.request(attestation, f.pop(nil, nil, nil), f.form()))

			assertAttestationError(t, err, "invalid_client", "'status'")
			assert.Empty(t, checker.references)
		})
	}
}

func TestClientAttestation_StatusFetchFailure(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	f.config.attestation.Status = &attestationTestStatusChecker{err: fmt.Errorf("%w: connection refused", statuslist.ErrFetch)}

	attestation := f.attestation(func(claims map[string]any) {
		claims["status"] = map[string]any{"status_list": map[string]any{"idx": 5, "uri": attestationTestStatusURI}}
	}, nil)

	_, _, err := f.authenticate(f.request(attestation, f.pop(nil, nil, nil), f.form()))

	assertAttestationError(t, err, "server_error", "connection refused")
	assert.NotContains(t, ErrorToRFC6749Error(err).GetDescription(), attestationTestStatusURI)

	f.config.attestation.AllowUnresolvedStatus = true

	_, method, err := f.authenticate(f.request(attestation, f.pop(nil, nil, nil), f.form()))

	require.NoError(t, err)
	assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
}

func TestClientAttestation_Endpoints(t *testing.T) {
	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

	strategies := []struct {
		name     string
		strategy func(ctx context.Context) EndpointClientAuthStrategy
	}{
		{"Token", f.config.GetTokenEndpointClientAuthStrategy},
		{"PushedAuthorization", func(ctx context.Context) EndpointClientAuthStrategy {
			return &AudienceEndpointClientAuthStrategy{EndpointClientAuthStrategy: f.config.GetTokenEndpointClientAuthStrategy(ctx), AudienceEndpoint: EndpointPushedAuthorizationRequest}
		}},
		{"Revocation", f.config.GetRevocationEndpointClientAuthStrategy},
		{"Introspection", f.config.GetIntrospectionEndpointClientAuthStrategy},
	}

	for _, tc := range strategies {
		t.Run(tc.name, func(t *testing.T) {
			r := f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form())

			client, method, err := f.provider.AuthenticateClientWithAuthHandler(t.Context(), r, r.PostForm, tc.strategy(t.Context()))

			require.NoError(t, err)
			assert.Equal(t, attestationTestClientID, client.GetID())
			assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		})
	}

	t.Run("ShouldFailMethodNotPermittedAtTokenEndpoint", func(t *testing.T) {
		restricted := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		restricted.config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodPrivateKeyJWT}

		_, _, err := restricted.authenticate(restricted.request(restricted.attestation(nil, nil), restricted.pop(nil, nil, nil), restricted.form()))

		assertAttestationError(t, err, "invalid_client", "does not permit the client authentication method 'attest_jwt_client_auth'")
	})
}

func TestClientAttestation_Disabled(t *testing.T) {
	t.Run("ShouldFailWithoutProvider", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		provider := &Fosite{Store: f.store, Config: f.config.Config}

		r := f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form())

		_, _, err := provider.AuthenticateClient(t.Context(), r, r.PostForm)

		assertAttestationError(t, err, "invalid_client", "")

		strategy := &DefaultClientAuthenticationStrategy{Store: f.store, Config: f.config.Config}

		assert.NotContains(t, strategy.AuthMethodsSupported(t.Context()), consts.ClientAuthMethodAttestJWTClientAuth)
	})

	t.Run("ShouldFailWithNilConfig", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		f.config.attestation = nil

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		assertAttestationError(t, err, "invalid_client", "")

		strategy := &DefaultClientAuthenticationStrategy{Store: f.store, Config: f.config}

		assert.NotContains(t, strategy.AuthMethodsSupported(t.Context()), consts.ClientAuthMethodAttestJWTClientAuth)
	})

	t.Run("ShouldAuthenticateWithConfigField", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		config := f.config.Config
		config.ClientAttestation = f.config.attestation

		provider := &Fosite{Store: f.store, Config: config}

		r := f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form())

		_, method, err := provider.AuthenticateClient(t.Context(), r, r.PostForm)

		require.NoError(t, err)
		assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		assert.Equal(t, f.config.attestation, config.GetClientAttestationConfig(t.Context()))
		assert.NotSame(t, f.config.attestation, config.GetClientAttestationConfig(t.Context()))
		assert.Contains(t, (&DefaultClientAuthenticationStrategy{Store: f.store, Config: config}).AuthMethodsSupported(t.Context()), consts.ClientAuthMethodAttestJWTClientAuth)

		config.ClientAttestation = nil

		assert.Nil(t, config.GetClientAttestationConfig(t.Context()))
	})

	t.Run("ShouldListMethodWhenEnabled", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		strategy := &DefaultClientAuthenticationStrategy{Store: f.store, Config: f.config}

		assert.Contains(t, strategy.AuthMethodsSupported(t.Context()), consts.ClientAuthMethodAttestJWTClientAuth)
	})
}

type testHAIPAttestationClient struct {
	*DefaultJARClient

	haip  bool
	fapi2 bool
}

func (c *testHAIPAttestationClient) GetHAIPProfile() bool {
	return c.haip
}

func (c *testHAIPAttestationClient) GetFAPI2SecurityProfile() bool {
	return c.fapi2
}

type attestationTestClock struct {
	now time.Time
}

func (c attestationTestClock) Now() time.Time {
	return c.now
}

func (c attestationTestClock) NowUTC() time.Time {
	return c.now.UTC()
}

type attestationTestConfig struct {
	*Config

	attestation *ClientAttestationConfig
}

func (c *attestationTestConfig) GetClientAttestationConfig(_ context.Context) *ClientAttestationConfig {
	return c.attestation
}

type attestationTestAnchors struct {
	mu       sync.Mutex
	anchors  []*x509.Certificate
	err      error
	hook     func()
	requests []*x5c.AnchorRequest
}

func (p *attestationTestAnchors) GetTrustAnchors(_ context.Context, request *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.requests = append(p.requests, request)

	if p.hook != nil {
		p.hook()
	}

	return p.anchors, p.err
}

type attestationTestPolicy struct {
	err  error
	seen []*ClientAttestation
}

func (p *attestationTestPolicy) CheckClientAttestation(_ context.Context, _ Client, attestation *ClientAttestation) error {
	p.seen = append(p.seen, attestation)

	return p.err
}

type attestationTestStatusChecker struct {
	status     uint8
	err        error
	references []*statuslist.Reference
}

func (c *attestationTestStatusChecker) CheckStatus(_ context.Context, reference *statuslist.Reference) (uint8, error) {
	c.references = append(c.references, reference)

	return c.status, c.err
}

type attestationTestRevocation struct {
	err    error
	chains [][]*x509.Certificate
}

func (r *attestationTestRevocation) CheckRevocation(_ context.Context, chain []*x509.Certificate) error {
	r.chains = append(r.chains, chain)

	return r.err
}

type attestationTestResolver struct {
	key    any
	calls  int
	claims map[string]any
}

func (r *attestationTestResolver) ResolveClientAttestationKey(_ context.Context, _ Client, _, claims map[string]any) (any, error) {
	r.calls++
	r.claims = claims

	return r.key, nil
}

type attestationTestFailingStore struct {
	*storage.MemoryStore
}

func (s *attestationTestFailingStore) SetClientAssertionJWT(_ context.Context, _, _ string, _ time.Time) error {
	return errors.New("store failed")
}

type attestationTestSlowStore struct {
	*storage.MemoryStore

	hook func()
}

func (s *attestationTestSlowStore) SetClientAssertionJWT(ctx context.Context, clientID, jti string, exp time.Time) (err error) {
	if err = s.MemoryStore.SetClientAssertionJWT(ctx, clientID, jti, exp); err == nil {
		s.hook()
	}

	return err
}

type attestationTestStore struct {
	name   string
	store  Storage
	memory *storage.MemoryStore
}

func newAttestationTestStores() []attestationTestStore {
	hydrating := storage.NewHydratingMemoryStore()
	memory := storage.NewMemoryStore()

	return []attestationTestStore{
		{name: "MemoryStore", store: memory, memory: memory},
		{name: "HydratingMemoryStore", store: hydrating, memory: hydrating.MemoryStore},
	}
}

type attestationTestFixture struct {
	t *testing.T

	root, intermediate, leaf, selfSigned, otherRoot *x509.Certificate

	attesterKey, selfSignedKey, instanceKey *ecdsa.PrivateKey

	thumbprint string
	profile    ClientAttestationProfile

	anchors  *attestationTestAnchors
	config   *attestationTestConfig
	client   *TestClientAuthenticationPolicyClient
	store    Storage
	memory   *storage.MemoryStore
	provider *Fosite
}

func newAttestationTestFixture(t *testing.T, store *attestationTestStore, profile ClientAttestationProfile) *attestationTestFixture {
	t.Helper()

	if store == nil {
		store = &newAttestationTestStores()[0]
	}

	f := &attestationTestFixture{t: t, store: store.store, memory: store.memory, profile: profile}

	var rootKey, intermediateKey *ecdsa.PrivateKey

	rootKey, f.root = newAttestationTestCertificate(t, "Root", nil, nil, true)
	intermediateKey, f.intermediate = newAttestationTestCertificate(t, "Intermediate", f.root, rootKey, true)
	f.attesterKey, f.leaf = newAttestationTestCertificate(t, "Attester", f.intermediate, intermediateKey, false)
	f.selfSignedKey, f.selfSigned = newAttestationTestCertificate(t, "Self Signed", nil, nil, false)
	_, f.otherRoot = newAttestationTestCertificate(t, "Other Root", nil, nil, true)

	f.instanceKey = newAttestationTestKey(t)
	f.thumbprint = attestationTestThumbprint(t, f.instanceKey)

	f.anchors = &attestationTestAnchors{anchors: []*x509.Certificate{f.root}}

	f.config = &attestationTestConfig{
		Config: &Config{
			Issuer:       attestationTestIssuer,
			Clock:        attestationTestClock{now: attestationTestNow},
			GlobalSecret: []byte("a-global-secret-of-at-least-32-bytes"),
		},
		attestation: &ClientAttestationConfig{
			Anchors: f.anchors,
			Profile: profile,
		},
	}

	f.memory.Clock = func() time.Time { return attestationTestNow }

	f.client = &TestClientAuthenticationPolicyClient{
		DefaultJARClient: &DefaultJARClient{
			TokenEndpointAuthMethod: consts.ClientAuthMethodAttestJWTClientAuth,
			DefaultClient: &DefaultClient{
				ID:           attestationTestClientID,
				ClientSecret: NewPlainTextClientSecret("secret"),
				GrantTypes:   []string{consts.GrantTypeClientCredentials, consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
			},
		},
	}

	f.memory.Clients[attestationTestClientID] = f.client
	f.memory.Clients[attestationTestOtherClientID] = &DefaultJARClient{
		TokenEndpointAuthMethod: consts.ClientAuthMethodAttestJWTClientAuth,
		DefaultClient:           &DefaultClient{ID: attestationTestOtherClientID, GrantTypes: []string{consts.GrantTypeClientCredentials}},
	}

	f.provider = &Fosite{Store: f.store, Config: f.config}

	return f
}

func (f *attestationTestFixture) attestation(claims func(claims map[string]any), header func(header map[string]any)) string {
	return f.attestationWithKey(f.attesterKey, claims, header)
}

func (f *attestationTestFixture) attestationWithKey(key any, claims func(claims map[string]any), header func(header map[string]any)) string {
	f.t.Helper()

	h := map[string]any{"alg": "ES256", "typ": consts.JSONWebTokenTypeClientAttestation, "x5c": attestationTestChain(f.leaf, f.intermediate)}

	c := map[string]any{
		"sub": attestationTestClientID,
		"iat": attestationTestNow.Unix(),
		"exp": attestationTestNow.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": attestationTestPublicJWK(f.t, f.instanceKey)},
	}

	if f.profile == ClientAttestationDraft07 {
		c["iss"] = "https://attester.example"
	}

	if header != nil {
		header(h)
	}

	if claims != nil {
		claims(c)
	}

	return signAttestationTestJWT(f.t, key, h, c)
}

func (f *attestationTestFixture) pop(claims func(claims map[string]any), header func(header map[string]any), key any) string {
	f.t.Helper()

	h := map[string]any{"alg": "ES256", "typ": consts.JSONWebTokenTypeClientAttestationPoP}

	c := map[string]any{
		"aud": attestationTestIssuer,
		"jti": attestationTestJTI(f.t),
		"iat": attestationTestNow.Unix(),
	}

	if f.profile == ClientAttestationDraft07 {
		c["iss"] = attestationTestClientID
	}

	if header != nil {
		header(h)
	}

	if claims != nil {
		claims(c)
	}

	if key == nil {
		key = f.instanceKey
	}

	return signAttestationTestJWT(f.t, key, h, c)
}

func (f *attestationTestFixture) form() url.Values {
	return url.Values{
		consts.FormParameterGrantType: {consts.GrantTypeClientCredentials},
		consts.FormParameterClientID:  {attestationTestClientID},
	}
}

func (f *attestationTestFixture) request(attestation, pop string, form url.Values) *http.Request {
	f.t.Helper()

	r := httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/token", strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	if attestation != "" {
		r.Header.Set(consts.HeaderOAuthClientAttestation, attestation)
	}

	if pop != "" {
		r.Header.Set(consts.HeaderOAuthClientAttestationPoP, pop)
	}

	require.NoError(f.t, r.ParseForm())

	return r
}

func (f *attestationTestFixture) at(now time.Time) {
	f.config.Clock = attestationTestClock{now: now}
	f.memory.Clock = func() time.Time { return now }
}

func (f *attestationTestFixture) authenticate(r *http.Request) (Client, string, error) {
	return f.provider.AuthenticateClient(context.Background(), r, r.PostForm)
}

func assertAttestationError(t *testing.T, err error, field, contains string) {
	t.Helper()

	require.Error(t, err)

	rfc := ErrorToRFC6749Error(err)

	assert.Equal(t, field, rfc.ErrorField)

	if contains != "" {
		assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), contains)
	}
}

func attestationTestProfileName(profile ClientAttestationProfile) string {
	if profile == ClientAttestationDraft07 {
		return "Draft07"
	}

	return "Draft12"
}

func newAttestationTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newAttestationTestCertificate(t *testing.T, name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := newAttestationTestKey(t)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             attestationTestNow.Add(-24 * time.Hour),
		NotAfter:              attestationTestNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}

	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}

	var signer crypto.Signer = key

	if parent == nil {
		parent = template
	} else {
		signer = parentKey
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return key, certificate
}

func attestationTestChain(certificates ...*x509.Certificate) []any {
	values := make([]any, len(certificates))

	for i, certificate := range certificates {
		values[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return values
}

func attestationTestPublicJWK(t *testing.T, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()

	data, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	require.NoError(t, err)

	var jwk map[string]any

	require.NoError(t, json.Unmarshal(data, &jwk))

	return jwk
}

func attestationTestThumbprint(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()

	sum, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(sum)
}

func attestationTestJTI(t *testing.T) string {
	t.Helper()

	raw := make([]byte, 16)

	_, err := rand.Read(raw)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(raw)
}

func signAttestationTestJWT(t *testing.T, key any, header, claims map[string]any) string {
	t.Helper()

	encodedHeader, err := json.Marshal(header)
	require.NoError(t, err)

	encodedClaims, err := json.Marshal(claims)
	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(encodedHeader) + "." + base64.RawURLEncoding.EncodeToString(encodedClaims)

	signature := []byte("signature")

	if k, ok := key.(*ecdsa.PrivateKey); ok && header["alg"] == "ES256" {
		digest := sha256.Sum256([]byte(input))

		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		require.NoError(t, err)

		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}
