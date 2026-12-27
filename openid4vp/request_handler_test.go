// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/claimspath"
)

func TestHandleRequestObject_GET(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newRequestFixture(t, store, nil, func(params *openid4vp.TransactionParams) {
				params.Query.Credentials[0].Claims = []dcql.ClaimsQuery{{Path: claimspath.Pointer{claimspath.Key("age")}, Values: []any{json.Number("18"), "eighteen", true}}}
			})

			response := fixture.Fetch(t, http.MethodGet, "", "")
			require.Equal(t, http.StatusOK, response.Code)

			header, claims := fixture.Decode(t, response.Body.String())

			record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)
			require.NoError(t, err)

			expectedQuery, err := json.Marshal(record.Query)
			require.NoError(t, err)

			actualQuery, err := json.Marshal(claims["dcql_query"])
			require.NoError(t, err)

			assert.Equal(t, "application/oauth-authz-req+jwt", response.Header().Get("Content-Type"))
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
			assert.Equal(t, "oauth-authz-req+jwt", header["typ"])
			assert.Equal(t, "ES256", header["alg"])
			assert.Equal(t, []any{base64.StdEncoding.EncodeToString(fixture.PKI.Leaf.Raw), base64.StdEncoding.EncodeToString(fixture.PKI.Intermediate.Raw)}, header["x5c"])
			assert.NotEqual(t, record.State, header["kid"])
			assert.Equal(t, record.ClientID, claims["client_id"])
			assert.Equal(t, "vp_token", claims["response_type"])
			assert.Equal(t, "direct_post.jwt", claims["response_mode"])
			assert.Equal(t, "https://rp.example/response", claims["response_uri"])
			assert.Equal(t, record.Nonce, claims["nonce"])
			assert.Equal(t, record.State, claims["state"])
			assert.IsType(t, map[string]any{}, claims["dcql_query"])
			assert.JSONEq(t, string(expectedQuery), string(actualQuery))
			assert.Contains(t, string(actualQuery), `"values":[18,"eighteen",true]`)
			assert.Equal(t, "https://self-issued.me/v2", claims["aud"])
			assert.Equal(t, json.Number(strconv.FormatInt(testNow.Unix(), 10)), claims["iat"])
			assert.Equal(t, json.Number(strconv.FormatInt(record.ExpiresAt.Unix(), 10)), claims["exp"])
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
			assert.Equal(t, testNow, record.RequestedAt)
			assert.Empty(t, record.WalletNonce)
			assert.NotContains(t, claims, "iss")
			assert.NotContains(t, claims, "redirect_uri")
			assert.NotContains(t, claims, "wallet_nonce")
			assert.NotContains(t, claims, "scope")
			assert.NotContains(t, claims, "transaction_data")
		})
	}
}

func TestHandleRequestObject_ClientMetadata(t *testing.T) {
	testCases := []struct {
		name         string
		responseMode string
	}{
		{"ShouldPublishEncryption", openid4vp.ResponseModeDirectPostJWT},
		{"ShouldPublishFormatsOnly", openid4vp.ResponseModeDirectPost},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, func(config *openid4vp.Config) { config.AllowUnencryptedResponse = true }, func(params *openid4vp.TransactionParams) {
						params.ResponseMode = tc.responseMode
					})

					response := fixture.Fetch(t, http.MethodGet, "", "")
					require.Equal(t, http.StatusOK, response.Code)

					_, claims := fixture.Decode(t, response.Body.String())

					record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)
					require.NoError(t, err)

					actual, err := json.Marshal(claims["client_metadata"])
					require.NoError(t, err)

					link, err := url.Parse(fixture.AuthorizationURI)
					require.NoError(t, err)

					expected := `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]}}}`
					expectedLink := expected

					if tc.responseMode == openid4vp.ResponseModeDirectPostJWT {
						key, ok := record.DecryptionKey.Key.(*ecdsa.PrivateKey)
						require.True(t, ok)

						x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
						expected = `{"jwks":{"keys":[{"kty":"EC","crv":"P-256","kid":"` + record.State + `","alg":"ECDH-ES","use":"enc","x":"` + base64.RawURLEncoding.EncodeToString(x) + `","y":"` + base64.RawURLEncoding.EncodeToString(y) + `"}]},"encrypted_response_enc_values_supported":["A128GCM","A256GCM"],"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]}}}`
						expectedLink = `{"encrypted_response_enc_values_supported":["A128GCM","A256GCM"],"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]}}}`
					}

					assert.JSONEq(t, expected, string(actual))
					assert.JSONEq(t, expectedLink, link.Query().Get("client_metadata"))
				})
			}
		})
	}
}

func TestHandleRequestObject_POST(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newRequestFixture(t, store, nil, nil)

			response := fixture.Fetch(t, http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=qPmxiNFCR3QTm19POc8u&unknown=x")
			require.Equal(t, http.StatusOK, response.Code)

			_, claims := fixture.Decode(t, response.Body.String())

			record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)

			require.NoError(t, err)
			assert.Equal(t, "qPmxiNFCR3QTm19POc8u", claims["wallet_nonce"])
			assert.Equal(t, "qPmxiNFCR3QTm19POc8u", record.WalletNonce)
			assert.NotContains(t, claims, "unknown")
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
		})
	}
}

func TestHandleRequestObject_Audience(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newRequestFixture(t, store, func(config *openid4vp.Config) { config.WalletIssuer = "https://wallet.example" }, nil)

			response := fixture.Fetch(t, http.MethodGet, "", "")
			require.Equal(t, http.StatusOK, response.Code)

			_, claims := fixture.Decode(t, response.Body.String())

			assert.Equal(t, "https://wallet.example", claims["aud"])
		})
	}
}

func TestHandleRequestObject_SingleFetch(t *testing.T) {
	testCases := []struct {
		name     string
		refetch  bool
		expected int
		nonce    any
	}{
		{"ShouldRefuseSecondFetch", false, http.StatusNotFound, nil},
		{"ShouldAllowRefetch", true, http.StatusOK, "second"},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, func(config *openid4vp.Config) { config.AllowRequestObjectRefetch = tc.refetch }, nil)

					first := fixture.Fetch(t, http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=first")
					require.Equal(t, http.StatusOK, first.Code)

					second := fixture.Fetch(t, http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=second")

					var nonce any

					if second.Code == http.StatusOK {
						_, claims := fixture.Decode(t, second.Body.String())
						nonce = claims["wallet_nonce"]
					}

					assert.Equal(t, tc.expected, second.Code)
					assert.Equal(t, "no-store", second.Header().Get("Cache-Control"))
					assert.Equal(t, tc.nonce, nonce)
					assert.Equal(t, tc.refetch, second.Body.Len() != 0)
					assert.Equal(t, tc.refetch, fixture.LastErr == nil)
				})
			}
		})
	}
}

func TestHandleRequestObject_ConcurrentFetch(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newRequestFixture(t, store, nil, nil)
			codes := make([]int, 2)

			var wg sync.WaitGroup

			for i := range codes {
				wg.Go(func() {
					request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://rp.example/request/"+fixture.Handle, nil)
					recorder := httptest.NewRecorder()

					_ = fixture.Verifier.HandleRequestObject(recorder, request)

					codes[i] = recorder.Code
				})
			}

			wg.Wait()

			record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)

			require.NoError(t, err)
			assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound}, codes)
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
		})
	}
}

func TestHandleRequestObject_Errors(t *testing.T) {
	testCases := []struct {
		name        string
		expired     bool
		handle      string
		method      string
		contentType string
		body        string
		expected    int
	}{
		{"ShouldRejectUnknownHandle", false, "unknown", http.MethodGet, "", "", http.StatusNotFound},
		{"ShouldRejectEmptyHandle", false, "-", http.MethodGet, "", "", http.StatusNotFound},
		{"ShouldRejectExpired", true, "", http.MethodGet, "", "", http.StatusNotFound},
		{"ShouldRejectPut", false, "", http.MethodPut, "", "", http.StatusMethodNotAllowed},
		{"ShouldRejectJSONBody", false, "", http.MethodPost, "application/json", `{"wallet_nonce":"x"}`, http.StatusBadRequest},
		{"ShouldRejectMissingContentType", false, "", http.MethodPost, "", "wallet_nonce=x", http.StatusBadRequest},
		{"ShouldRejectArrayWalletMetadata", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata=%5B%5D", http.StatusBadRequest},
		{"ShouldRejectNullWalletMetadata", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata=null", http.StatusBadRequest},
		{"ShouldRejectInvalidWalletMetadata", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata=%7Bnope", http.StatusBadRequest},
		{"ShouldRejectMistypedWalletMetadata", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata=" + url.QueryEscape(`{"client_id_prefixes_supported":"x509_hash"}`), http.StatusBadRequest},
		{"ShouldRejectRepeatedWalletMetadataMember", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata=" + url.QueryEscape(`{"client_id_prefixes_supported":["redirect_uri"],"client_id_prefixes_supported":["x509_hash"]}`), http.StatusBadRequest},
		{"ShouldRejectDuplicateWalletNonce", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=a&wallet_nonce=b", http.StatusBadRequest},
		{"ShouldRejectOversizedWalletNonce", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=" + strings.Repeat("a", 257), http.StatusBadRequest},
		{"ShouldRejectOversizedBody", false, "", http.MethodPost, "application/x-www-form-urlencoded", "wallet_nonce=" + strings.Repeat("a", 65536), http.StatusRequestEntityTooLarge},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, nil, nil)

					if tc.expired {
						fixture.Verifier.Config.Clock = offsetClock{offset: 5 * time.Minute}
					}

					switch tc.handle {
					case "":
					case "-":
						fixture.Handle = ""
					default:
						fixture.Handle = tc.handle
					}

					response := fixture.Fetch(t, tc.method, tc.contentType, tc.body)

					record, err := store.GetVPTransactionByRequestHandle(t.Context(), fixture.OriginalHandle)

					assert.Equal(t, tc.expected, response.Code)
					assert.Empty(t, response.Body.String())
					assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
					assert.Error(t, fixture.LastErr)
					require.NoError(t, err)
					assert.Equal(t, openid4vp.StatusCreated, record.Status)

					if tc.expected == http.StatusMethodNotAllowed {
						assert.Equal(t, "GET, POST", response.Header().Get("Allow"))
					}
				})
			}
		})
	}
}

func TestHandleRequestObject_WalletMetadata(t *testing.T) {
	testCases := []struct {
		name     string
		metadata string
		expected int
	}{
		{"ShouldRejectMissingFormat", `{"vp_formats_supported":{"mso_mdoc":{}}}`, http.StatusBadRequest},
		{"ShouldRejectKeyBindingAlgorithm", `{"vp_formats_supported":{"dc+sd-jwt":{"kb-jwt_alg_values":["ES384"]}}}`, http.StatusBadRequest},
		{"ShouldRejectIssuerAlgorithm", `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES384"]}}}`, http.StatusBadRequest},
		{"ShouldRejectSigningAlgorithm", `{"request_object_signing_alg_values_supported":["RS256"]}`, http.StatusBadRequest},
		{"ShouldRejectClientIDPrefix", `{"client_id_prefixes_supported":["redirect_uri"]}`, http.StatusBadRequest},
		{"ShouldRejectEncryptionAlgorithm", `{"authorization_encryption_alg_values_supported":["RSA-OAEP-256"]}`, http.StatusBadRequest},
		{"ShouldRejectEncryptionEncoding", `{"authorization_encryption_enc_values_supported":["A256CBC-HS512"]}`, http.StatusBadRequest},
		{"ShouldIgnoreCaseVariant", `{"CLIENT_ID_PREFIXES_SUPPORTED":["redirect_uri"]}`, http.StatusOK},
		{"ShouldAcceptMatchingCapabilities", `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256","ES384"],"kb-jwt_alg_values":["ES256"]},"mso_mdoc":{}},"request_object_signing_alg_values_supported":["ES256"],"client_id_prefixes_supported":["x509_hash"],"authorization_encryption_alg_values_supported":["ECDH-ES"],"authorization_encryption_enc_values_supported":["A256GCM"],"jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"wallet"}]},"unknown":{"x":1}}`, http.StatusOK},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, nil, nil)

					response := fixture.Fetch(t, http.MethodPost, "application/x-www-form-urlencoded", "wallet_metadata="+url.QueryEscape(tc.metadata))

					record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)
					require.NoError(t, err)

					assert.Equal(t, tc.expected, response.Code)
					assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))

					if tc.expected == http.StatusOK {
						assert.Len(t, strings.Split(response.Body.String(), "."), 3)
						assert.NoError(t, fixture.LastErr)
						assert.Equal(t, openid4vp.StatusRequested, record.Status)

						return
					}

					assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrWalletCapabilities)
					assert.Empty(t, response.Body.String())
					assert.Equal(t, openid4vp.StatusCreated, record.Status)
				})
			}
		})
	}
}

func TestHandleRequestObject_WalletMetadataConfigurationChanged(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected int
	}{
		{name: "ShouldAcceptTheAlgorithmOfTheTransaction", have: `{"authorization_encryption_alg_values_supported":["ECDH-ES"]}`, expected: http.StatusOK},
		{name: "ShouldRejectTheAlgorithmOfTheNewConfiguration", have: `{"authorization_encryption_alg_values_supported":["HPKE-0-KE"]}`, expected: http.StatusBadRequest},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, nil, nil)
					fixture.Verifier.Config.ResponseEncryptionAlg = jose.HPKE_0_KE

					response := fixture.Fetch(t, http.MethodPost, "application/x-www-form-urlencoded", url.Values{"wallet_metadata": {tc.have}}.Encode())

					assert.Equal(t, tc.expected, response.Code, fixture.LastErr)
				})
			}
		})
	}
}

func TestHandleRequestObject_IdentityChanged(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(t *testing.T, pki *testPKI, identity *openid4vp.ClientIdentity)
	}{
		{"ShouldRejectNewCertificate", func(t *testing.T, pki *testPKI, identity *openid4vp.ClientIdentity) {
			key := newTestKey(t)
			identity.Key = newTestJWK(key)
			identity.Chain = []*x509.Certificate{pki.NewLeaf(t, key, testCertificate{Name: "Rotated", DNSNames: []string{"rp.example"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(24 * time.Hour)}), pki.Intermediate}
		}},
		{"ShouldRejectInvalidIdentity", func(t *testing.T, pki *testPKI, identity *openid4vp.ClientIdentity) {
			identity.Key = newTestJWK(newTestKey(t))
		}},
		{"ShouldRejectSigningAlgorithmNotAllowed", func(t *testing.T, pki *testPKI, identity *openid4vp.ClientIdentity) {
			identity.Key.Algorithm = string(jose.ES384)
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, nil, nil)

					tc.mutate(t, fixture.PKI, fixture.Identity)

					response := fixture.Fetch(t, http.MethodGet, "", "")

					record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)

					require.NoError(t, err)
					assert.Equal(t, http.StatusInternalServerError, response.Code)
					assert.Empty(t, response.Body.String())
					assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrClientIdentity)
					assert.Equal(t, openid4vp.StatusCreated, record.Status)
				})
			}
		})
	}
}

func TestHandleRequestObject_Refused(t *testing.T) {
	testCases := []struct {
		name     string
		refetch  bool
		store    failingStore
		expected int
	}{
		{"ShouldFailOnLookupError", false, failingStore{lookup: errors.New("lookup failed")}, http.StatusInternalServerError},
		{"ShouldFailOnSetError", false, failingStore{set: errors.New("set failed")}, http.StatusInternalServerError},
		{"ShouldRefuseOnSetNotFound", false, failingStore{set: openid4vp.ErrTransactionNotFound}, http.StatusNotFound},
		{"ShouldRefuseOnSetState", false, failingStore{set: openid4vp.ErrTransactionState}, http.StatusNotFound},
		{"ShouldServeRefetchAfterLostRace", true, failingStore{set: openid4vp.ErrTransactionState, getStatus: openid4vp.StatusRequested}, http.StatusOK},
		{"ShouldRefuseRefetchAfterLostRaceToResponded", true, failingStore{set: openid4vp.ErrTransactionState, getStatus: openid4vp.StatusResponded}, http.StatusNotFound},
		{"ShouldRefuseRefetchAfterLostRaceToCreated", true, failingStore{set: openid4vp.ErrTransactionState}, http.StatusNotFound},
		{"ShouldRefuseRefetchAfterLostRaceNotFound", true, failingStore{set: openid4vp.ErrTransactionState, get: openid4vp.ErrTransactionNotFound}, http.StatusNotFound},
		{"ShouldFailRefetchAfterLostRaceGetError", true, failingStore{set: openid4vp.ErrTransactionState, get: errors.New("get failed")}, http.StatusInternalServerError},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newRequestFixture(t, store, func(config *openid4vp.Config) { config.AllowRequestObjectRefetch = tc.refetch }, nil)
					failing := tc.store
					failing.Storage = store
					fixture.Verifier.Store = &failing

					response := fixture.Fetch(t, http.MethodGet, "", "")

					assert.Equal(t, tc.expected, response.Code)
					assert.Equal(t, tc.expected == http.StatusOK, response.Body.Len() != 0)
					assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
					assert.Equal(t, tc.expected == http.StatusOK, fixture.LastErr == nil)
				})
			}

			t.Run("ShouldRefuseUnsignedRecord", func(t *testing.T) {
				fixture := newRequestFixture(t, store, func(config *openid4vp.Config) { config.AllowRequestObjectRefetch = true }, nil)
				record := &openid4vp.Transaction{
					IDSignature:   openid4vp.Signature("unsigned-" + fixture.OriginalHandle),
					RequestHandle: "unsigned-" + fixture.OriginalHandle,
					State:         "state-" + fixture.OriginalHandle,
					Nonce:         "nonce",
					ClientID:      "redirect_uri:https://rp.example/response",
					Flow:          openid4vp.FlowSameDevice,
					ResponseMode:  openid4vp.ResponseModeDirectPost,
					Query:         newTestParams().Query,
					Status:        openid4vp.StatusRequested,
					CreatedAt:     testNow,
					RequestedAt:   testNow,
					ExpiresAt:     testNow.Add(time.Minute),
				}

				require.NoError(t, store.CreateVPTransaction(t.Context(), record))

				fixture.Handle = record.RequestHandle

				response := fixture.Fetch(t, http.MethodGet, "", "")

				assert.Equal(t, http.StatusNotFound, response.Code)
				assert.Empty(t, response.Body.String())
				assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrRequestObject)
			})

			t.Run("ShouldFailOnKeyIDCollision", func(t *testing.T) {
				fixture := newRequestFixture(t, store, nil, nil)

				record, err := store.GetVPTransaction(t.Context(), fixture.IDSignature)
				require.NoError(t, err)

				fixture.Identity.Key.KeyID = record.State

				response := fixture.Fetch(t, http.MethodGet, "", "")

				assert.Equal(t, http.StatusInternalServerError, response.Code)
				assert.Empty(t, response.Body.String())
				assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrClientIdentity)
			})
		})
	}
}
