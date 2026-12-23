// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
)

func TestConfig_Validate_Transports(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldServeDCAPIWithoutRedirectEndpoints", func(t *testing.T) {
				config := newTestDCAPIConfig(newTestPKI(t))
				config.RequestURI, config.ResponseURI = "", ""

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				verr := config.Validate()

				handle, derr := verifier.NewDCAPITransaction(t.Context(), newTestDCAPIParams())

				redirect, rerr := verifier.NewTransaction(t.Context(), newTestParams())

				recorder := httptest.NewRecorder()
				herr := verifier.HandleResponse(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://rp.example/response", strings.NewReader("")))

				assert.NoError(t, verr)
				assert.NoError(t, derr)
				assert.NotNil(t, handle)
				assert.Nil(t, redirect)
				assert.ErrorIs(t, rerr, openid4vp.ErrInvalidConfig)
				assert.ErrorIs(t, herr, openid4vp.ErrInvalidConfig)
				assert.Equal(t, http.StatusInternalServerError, recorder.Code)
			})

			t.Run("ShouldRejectDCAPIWithoutOrigins", func(t *testing.T) {
				config := newTestDCAPIConfig(newTestPKI(t))
				config.Origins = nil

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				handle, err := verifier.NewDCAPITransaction(t.Context(), newTestDCAPIParams())

				result, cerr := verifier.CompleteDCAPI(t.Context(), "id", []byte(`{"error":"access_denied"}`))

				assert.Nil(t, handle)
				assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
				assert.Nil(t, result)
				assert.ErrorIs(t, cerr, openid4vp.ErrInvalidConfig)
			})

			for _, origin := range []string{"http://rp.example", "https://rp.example/", "https://rp.example/path", "https://user@rp.example", "HTTPS://RP.example", "https://RP.example", "https://rp.example:443", "https://rp.example:", "https://rp.example?", "https://rp.example#", "rp.example", "", "https://bücher.example"} {
				t.Run("ShouldRejectOrigin"+origin, func(t *testing.T) {
					config := newTestDCAPIConfig(newTestPKI(t))
					config.Origins = []string{origin}

					verifier := &openid4vp.Verifier{Config: config, Store: store}

					params := newTestDCAPIParams()
					params.Origin = origin

					handle, err := verifier.NewDCAPITransaction(t.Context(), params)

					assert.Nil(t, handle)
					assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
				})
			}

			t.Run("ShouldAcceptOriginWithPort", func(t *testing.T) {
				config := newTestDCAPIConfig(newTestPKI(t))
				config.Origins = []string{"https://rp.example:8443"}

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				params := newTestDCAPIParams()
				params.Origin = "https://rp.example:8443"

				handle, err := verifier.NewDCAPITransaction(t.Context(), params)
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				assert.Equal(t, "https://rp.example:8443", record.Origin)
			})
		})
	}
}

func TestNewDCAPITransaction_Unsigned(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)

			var data map[string]json.RawMessage

			require.NoError(t, json.Unmarshal(fixture.Handle.Data, &data))

			var metadata map[string]json.RawMessage

			require.NoError(t, json.Unmarshal(data["client_metadata"], &metadata))

			var query map[string]any

			require.NoError(t, json.Unmarshal(data["dcql_query"], &query))

			record := fixture.Transaction
			key, ok := record.DecryptionKey.Key.(*ecdsa.PrivateKey)
			require.True(t, ok)

			assert.Equal(t, "openid4vp-v1-unsigned", fixture.Handle.Protocol)
			assert.Len(t, fixture.Handle.TransactionID, 43)
			assert.Equal(t, testNow.Add(5*time.Minute), fixture.Handle.ExpiresAt)
			assert.Equal(t, []string{"client_metadata", "dcql_query", "nonce", "response_mode", "response_type"}, slices.Sorted(maps.Keys(data)))
			assert.JSONEq(t, `"vp_token"`, string(data["response_type"]))
			assert.JSONEq(t, `"dc_api.jwt"`, string(data["response_mode"]))
			assert.JSONEq(t, `"`+record.Nonce+`"`, string(data["nonce"]))
			assert.Contains(t, query, "credentials")
			assert.Equal(t, []string{"encrypted_response_enc_values_supported", "jwks", "vp_formats_supported"}, slices.Sorted(maps.Keys(metadata)))
			assert.JSONEq(t, `["A128GCM","A256GCM"]`, string(metadata["encrypted_response_enc_values_supported"]))
			assert.Equal(t, record.State, fixture.PublicKey.KeyID)
			assert.True(t, fixture.PublicKey.IsPublic())
			assert.Equal(t, openid4vp.FlowDCAPI, record.Flow)
			assert.Equal(t, openid4vp.Flow("dc_api"), record.Flow)
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
			assert.Equal(t, "https://rp.example", record.Origin)
			assert.Equal(t, "openid4vp-v1-unsigned", record.Protocol)
			assert.Empty(t, record.RequestHandle)
			assert.Empty(t, record.RedirectURI)
			assert.Empty(t, record.ClientID)
			assert.Equal(t, "dc_api.jwt", record.ResponseMode)
			assert.Equal(t, elliptic.P256(), key.Curve)
			assert.Equal(t, record.State, record.DecryptionKey.KeyID)
			assert.Equal(t, testNow.Add(5*time.Minute), record.ExpiresAt)
			assert.Equal(t, testNow, record.RequestedAt)
		})
	}
}

func TestNewDCAPITransaction_Signed(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, func(params *openid4vp.DCAPIParams) { params.Signed = true })

			var data map[string]string

			require.NoError(t, json.Unmarshal(fixture.Handle.Data, &data))

			header, claims := fixture.DecodeRequest(t, data["request"])

			clientID, err := fixture.PKI.Identity(openid4vp.PrefixX509Hash).ClientID("")
			require.NoError(t, err)

			chain := make([]any, 0, len(fixture.PKI.Chain()))

			for _, certificate := range fixture.PKI.Chain() {
				chain = append(chain, base64.StdEncoding.EncodeToString(certificate.Raw))
			}

			assert.Equal(t, "openid4vp-v1-signed", fixture.Handle.Protocol)
			assert.Equal(t, []string{"request"}, slices.Collect(maps.Keys(data)))
			assert.Equal(t, "oauth-authz-req+jwt", header["typ"])
			assert.Equal(t, "ES256", header["alg"])
			assert.Equal(t, chain, header["x5c"])
			assert.Equal(t, []string{"aud", "client_id", "client_metadata", "dcql_query", "exp", "expected_origins", "iat", "nonce", "response_mode", "response_type"}, slices.Sorted(maps.Keys(claims)))
			assert.Equal(t, clientID, claims["client_id"])
			assert.Equal(t, []any{"https://rp.example"}, claims["expected_origins"])
			assert.Equal(t, "vp_token", claims["response_type"])
			assert.Equal(t, "dc_api.jwt", claims["response_mode"])
			assert.Equal(t, fixture.Transaction.Nonce, claims["nonce"])
			assert.Equal(t, openid4vp.AudienceSelfIssuedV2, claims["aud"])
			assert.Equal(t, json.Number("1797724800"), claims["iat"])
			assert.Equal(t, json.Number("1797725100"), claims["exp"])
			assert.Equal(t, clientID, fixture.Transaction.ClientID)
			assert.Equal(t, "openid4vp-v1-signed", fixture.Transaction.Protocol)
			assert.Equal(t, fixture.Transaction.State, fixture.PublicKey.KeyID)
		})
	}
}

func TestNewDCAPITransaction_Params(t *testing.T) {
	testCases := []struct {
		name     string
		config   func(config *openid4vp.Config, pki *testPKI)
		params   func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams
		expected error
	}{
		{name: "ShouldRejectNilParams", params: func(*openid4vp.DCAPIParams) *openid4vp.DCAPIParams { return nil }, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectNilQuery", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Query = nil

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectInvalidQuery", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Query = &dcql.Query{}

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectInvalidContext", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Context = json.RawMessage(`{`)

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectOtherOrigin", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Origin = "https://other.example"

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectEmptyOrigin", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Origin = ""

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectRedirectResponseMode", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.ResponseMode = openid4vp.ResponseModeDirectPostJWT

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectUnencryptedWithoutOptIn", params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.ResponseMode = openid4vp.ResponseModeDCAPI

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectSignedX509SANDNS", config: func(config *openid4vp.Config, pki *testPKI) {
			config.AllowX509SANDNS = true
			config.Identity = testIdentityProvider{identity: pki.Identity(openid4vp.PrefixX509SANDNS)}
		}, params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Signed = true

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectSignedRedirectURI", config: func(config *openid4vp.Config, pki *testPKI) {
			config.AllowUnsignedRequest = true
			config.Identity = testIdentityProvider{identity: pki.Identity(openid4vp.PrefixRedirectURI)}
		}, params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Signed = true

			return params
		}, expected: openid4vp.ErrInvalidParams},
		{name: "ShouldRejectSignedWithoutIdentity", config: func(config *openid4vp.Config, _ *testPKI) {
			config.Identity = testIdentityProvider{}
		}, params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams {
			params.Signed = true

			return params
		}, expected: openid4vp.ErrClientIdentity},
		{name: "ShouldAcceptUnsignedX509SANDNSIdentity", config: func(config *openid4vp.Config, pki *testPKI) {
			config.Identity = testIdentityProvider{identity: pki.Identity(openid4vp.PrefixX509SANDNS)}
		}, params: func(params *openid4vp.DCAPIParams) *openid4vp.DCAPIParams { return params }},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					pki := newTestPKI(t)
					config := newTestDCAPIConfig(pki)

					if tc.config != nil {
						tc.config(&config, pki)
					}

					verifier := &openid4vp.Verifier{Config: config, Store: store}

					handle, err := verifier.NewDCAPITransaction(t.Context(), tc.params(newTestDCAPIParams()))

					if tc.expected == nil {
						assert.NoError(t, err)
						assert.NotNil(t, handle)

						return
					}

					assert.ErrorIs(t, err, tc.expected)
					assert.Nil(t, handle)
				})
			}

			t.Run("ShouldBuildUnencrypted", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) { config.AllowUnencryptedResponse = true }, func(params *openid4vp.DCAPIParams) {
					params.ResponseMode = openid4vp.ResponseModeDCAPI
				})

				var data map[string]json.RawMessage

				require.NoError(t, json.Unmarshal(fixture.Handle.Data, &data))

				var metadata map[string]json.RawMessage

				require.NoError(t, json.Unmarshal(data["client_metadata"], &metadata))

				assert.Nil(t, fixture.Transaction.DecryptionKey)
				assert.JSONEq(t, `"dc_api"`, string(data["response_mode"]))
				assert.Equal(t, []string{"vp_formats_supported"}, slices.Collect(maps.Keys(metadata)))
			})
		})
	}
}

func TestCompleteDCAPI_Encrypted(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, enc := range []jose.ContentEncryption{jose.A128GCM, jose.A256GCM} {
				t.Run(string(enc), func(t *testing.T) {
					fixture := newDCAPIFixture(t, store, nil, nil)

					data := fixture.EncryptedData(t, map[string]any{"vp_token": json.RawMessage(fixture.VPToken(t, "origin:https://rp.example"))}, fixture.PublicKey, enc)

					result, err := fixture.Complete(t, data)
					require.NoError(t, err)
					require.Len(t, result.Presentations["pid"], 1)

					again, aerr := fixture.Complete(t, data)

					_, gerr := store.GetVPTransaction(t.Context(), fixture.Transaction.IDSignature)

					assert.Equal(t, fixture.Transaction.Query, result.Query)
					assert.Equal(t, "Erika", result.Presentations["pid"][0].Claims["given_name"])
					assert.True(t, result.Presentations["pid"][0].HolderBound)
					assert.Nil(t, result.Presentations["pid"][0].Credential)
					assert.Empty(t, result.Discarded)
					assert.JSONEq(t, `{"session":"abc"}`, string(result.Context))
					assert.Nil(t, again)
					assert.ErrorIs(t, aerr, openid4vp.ErrTransactionNotFound)
					assert.ErrorIs(t, gerr, openid4vp.ErrTransactionNotFound)
				})
			}
		})
	}
}

func TestCompleteDCAPI_Unencrypted(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldAcceptOnUnencryptedTransaction", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) { config.AllowUnencryptedResponse = true }, func(params *openid4vp.DCAPIParams) {
					params.ResponseMode = openid4vp.ResponseModeDCAPI
				})

				result, err := fixture.Complete(t, fixture.Data(t, map[string]any{"vp_token": json.RawMessage(fixture.VPToken(t, "origin:https://rp.example"))}))
				require.NoError(t, err)

				assert.Equal(t, "Erika", result.Presentations["pid"][0].Claims["given_name"])
			})

			t.Run("ShouldRejectOnEncryptedTransaction", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, nil, nil)

				result, err := fixture.Complete(t, fixture.Data(t, map[string]any{"vp_token": json.RawMessage(fixture.VPToken(t, "origin:https://rp.example"))}))

				rejected, ok := errors.AsType[*openid4vp.RejectedError](err)
				require.True(t, ok, err)

				assert.Nil(t, result)
				assert.Equal(t, "openid4vp response is invalid: the response does not use the response mode of the transaction", rejected.Reason)
				fixture.AssertConsumed(t)
			})

			t.Run("ShouldRejectResponseOnUnencryptedTransaction", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) { config.AllowUnencryptedResponse = true }, func(params *openid4vp.DCAPIParams) {
					params.ResponseMode = openid4vp.ResponseModeDCAPI
				})

				result, err := fixture.Complete(t, fixture.Data(t, map[string]any{"response": "a.b.c.d.e"}))

				_, ok := errors.AsType[*openid4vp.RejectedError](err)

				assert.True(t, ok, err)
				assert.Nil(t, result)
				fixture.AssertConsumed(t)
			})
		})
	}
}

func TestCompleteDCAPI_Audience(t *testing.T) {
	testCases := []struct {
		name     string
		audience func(clientID string) string
		accepted bool
	}{
		{"ShouldAcceptOrigin", func(string) string { return "origin:https://rp.example" }, true},
		{"ShouldAcceptOriginTrailingSlash", func(string) string { return "origin:https://rp.example/" }, true},
		{"ShouldRejectClientID", func(clientID string) string { return clientID }, false},
		{"ShouldRejectOriginWithoutPrefix", func(string) string { return "https://rp.example" }, false},
		{"ShouldRejectOriginDoubleSlash", func(string) string { return "origin:https://rp.example//" }, false},
		{"ShouldRejectOtherConfiguredOrigin", func(string) string { return "origin:https://other.example" }, false},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, signed := range []bool{false, true} {
				t.Run(map[bool]string{false: "Unsigned", true: "Signed"}[signed], func(t *testing.T) {
					for _, tc := range testCases {
						t.Run(tc.name, func(t *testing.T) {
							fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) {
								config.Origins = []string{"https://rp.example", "https://other.example"}
							}, func(params *openid4vp.DCAPIParams) { params.Signed = signed })

							clientID, err := fixture.PKI.Identity(openid4vp.PrefixX509Hash).ClientID("")
							require.NoError(t, err)

							data := fixture.EncryptedData(t, map[string]any{"vp_token": json.RawMessage(fixture.VPToken(t, tc.audience(clientID)))}, fixture.PublicKey, jose.A256GCM)

							result, err := fixture.Complete(t, data)

							if tc.accepted {
								require.NoError(t, err)
								assert.Len(t, result.Presentations["pid"], 1)

								return
							}

							rejected, ok := errors.AsType[*openid4vp.RejectedError](err)
							require.True(t, ok, err)
							require.Len(t, rejected.Discarded, 1)

							assert.Nil(t, result)
							assert.Contains(t, rejected.Discarded[0].Reason, "key binding")
						})
					}
				})
			}
		})
	}
}

func TestCompleteDCAPI_WalletError(t *testing.T) {
	testCases := []struct {
		name     string
		mode     string
		data     func(t *testing.T, fixture *dcAPIFixture) []byte
		expected string
	}{
		{"ShouldReturnEncryptedModeError", openid4vp.ResponseModeDCAPIJWT, func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"error":"access_denied"}`) }, "access_denied"},
		{"ShouldReturnUnencryptedModeError", openid4vp.ResponseModeDCAPI, func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"error":"access_denied"}`) }, "access_denied"},
		{"ShouldReturnEncryptedError", openid4vp.ResponseModeDCAPIJWT, func(t *testing.T, fixture *dcAPIFixture) []byte {
			return fixture.EncryptedData(t, map[string]any{"error": "access_denied"}, fixture.PublicKey, jose.A256GCM)
		}, "access_denied"},
		{"ShouldSanitizeCode", openid4vp.ResponseModeDCAPIJWT, func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"error":"bad\"code"}`) }, "unknown_error"},
		{"ShouldIgnoreADescription", openid4vp.ResponseModeDCAPI, func(*testing.T, *dcAPIFixture) []byte {
			return []byte(`{"error":"access_denied","error_description":"the user declined"}`)
		}, "access_denied"},
		{"ShouldIgnoreANonStringDescription", openid4vp.ResponseModeDCAPIJWT, func(*testing.T, *dcAPIFixture) []byte {
			return []byte(`{"error":"access_denied","error_description":1}`)
		}, "access_denied"},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) { config.AllowUnencryptedResponse = true }, func(params *openid4vp.DCAPIParams) {
						params.ResponseMode = tc.mode
					})

					result, err := fixture.Complete(t, tc.data(t, fixture))

					walletError, ok := errors.AsType[*openid4vp.WalletError](err)
					require.True(t, ok, err)

					assert.Nil(t, result)
					assert.Equal(t, tc.expected, walletError.Code)
					assert.Empty(t, walletError.Description)
					fixture.AssertConsumed(t)
				})
			}
		})
	}
}

func TestCompleteDCAPI_Rejected(t *testing.T) {
	testCases := []struct {
		name   string
		config func(config *openid4vp.Config)
		data   func(t *testing.T, fixture *dcAPIFixture) []byte
		cause  error
	}{
		{name: "ShouldRejectOtherTransactionKey", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			other := newDCAPIFixtureWith(t, fixture.Verifier, fixture.PKI, fixture.Wallet, newTestDCAPIParams())

			return fixture.EncryptedData(t, fixture.Payload(t), other.PublicKey, jose.A256GCM)
		}, cause: openid4vp.ErrResponseDecryptionForTest},
		{name: "ShouldRejectOtherKeyWithTransactionKeyID", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			public := newTestJWK(newTestKey(t)).Public()
			public.KeyID, public.Algorithm, public.Use = fixture.Transaction.State, "ECDH-ES", "enc"

			return fixture.EncryptedData(t, fixture.Payload(t), &public, jose.A256GCM)
		}, cause: openid4vp.ErrResponseDecryptionForTest},
		{name: "ShouldRejectCBC", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			return fixture.EncryptedData(t, fixture.Payload(t), fixture.PublicKey, jose.A128CBC_HS256)
		}, cause: openid4vp.ErrResponseDecryptionForTest},
		{name: "ShouldRejectOtherKeyID", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			key := *fixture.PublicKey
			key.KeyID = "other"

			return fixture.EncryptedData(t, fixture.Payload(t), &key, jose.A256GCM)
		}, cause: openid4vp.ErrResponseDecryptionForTest},
		{name: "ShouldRejectNonce", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			kb := fixture.KeyBinding("origin:https://rp.example")
			kb.Nonce = "other"

			token, err := json.Marshal(map[string][]string{"pid": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, fixture.Wallet.PID()), []string{"given_name", "address", "country"}, kb)}})
			require.NoError(t, err)

			return fixture.EncryptedData(t, map[string]any{"vp_token": json.RawMessage(token)}, fixture.PublicKey, jose.A256GCM)
		}, cause: openid4vp.ErrNonceMismatch},
		{name: "ShouldRejectUnsatisfied", data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			return fixture.EncryptedData(t, map[string]any{"vp_token": map[string][]string{"pid": {"not-a-presentation"}}}, fixture.PublicKey, jose.A256GCM)
		}, cause: dcql.ErrNotSatisfied},
		{name: "ShouldRejectRevoked", config: func(config *openid4vp.Config) { config.Status = &testStatusChecker{status: 0x01} }, data: func(t *testing.T, fixture *dcAPIFixture) []byte {
			credential := fixture.Wallet.PID()
			credential.Claims["status"] = map[string]any{"status_list": map[string]any{"idx": 3, "uri": testStatusURI}}

			token, err := json.Marshal(map[string][]string{"pid": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.KeyBinding("origin:https://rp.example"))}})
			require.NoError(t, err)

			return fixture.EncryptedData(t, map[string]any{"vp_token": json.RawMessage(token)}, fixture.PublicKey, jose.A256GCM)
		}, cause: dcql.ErrNotSatisfied},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newDCAPIFixture(t, store, tc.config, nil)

					result, err := fixture.Complete(t, tc.data(t, fixture))

					rejected, ok := errors.AsType[*openid4vp.RejectedError](err)
					require.True(t, ok, err)

					record, gerr := fixture.Store.GetVPTransaction(t.Context(), fixture.Transaction.IDSignature)

					assert.Nil(t, result)
					assert.NotEmpty(t, rejected.Reason)
					assert.ErrorIs(t, err, openid4vp.ErrResponse)
					assert.ErrorIs(t, err, tc.cause)
					assert.Nil(t, record)
					assert.ErrorIs(t, gerr, openid4vp.ErrTransactionNotFound)
					fixture.AssertConsumed(t)
				})
			}
		})
	}
}

func TestCompleteDCAPI_DataShapes(t *testing.T) {
	testCases := []struct {
		name string
		data func(t *testing.T, fixture *dcAPIFixture) []byte
	}{
		{"ShouldRejectNotJSON", func(*testing.T, *dcAPIFixture) []byte { return []byte(`response`) }},
		{"ShouldRejectArray", func(*testing.T, *dcAPIFixture) []byte { return []byte(`[]`) }},
		{"ShouldRejectResponseObject", func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"response":{}}`) }},
		{"ShouldRejectRepeatedResponse", func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"response":"a","response":"b"}`) }},
		{"ShouldRejectRepeatedValidResponse", func(t *testing.T, fixture *dcAPIFixture) []byte {
			var data map[string]string

			require.NoError(t, json.Unmarshal(fixture.ValidData(t), &data))

			return []byte(`{"response":"a","response":"` + data["response"] + `"}`)
		}},
		{"ShouldRejectRepeatedNestedMember", func(t *testing.T, fixture *dcAPIFixture) []byte {
			var data map[string]string

			require.NoError(t, json.Unmarshal(fixture.ValidData(t), &data))

			return []byte(`{"response":"` + data["response"] + `","other":{"a":1,"a":2}}`)
		}},
		{"ShouldRejectResponseAndError", func(t *testing.T, fixture *dcAPIFixture) []byte {
			var data map[string]string

			require.NoError(t, json.Unmarshal(fixture.ValidData(t), &data))

			return []byte(`{"response":"` + data["response"] + `","error":"x"}`)
		}},
		{"ShouldRejectEmpty", func(*testing.T, *dcAPIFixture) []byte { return []byte(`{}`) }},
		{"ShouldRejectNull", func(*testing.T, *dcAPIFixture) []byte { return []byte(`null`) }},
		{"ShouldRejectNothing", func(*testing.T, *dcAPIFixture) []byte { return nil }},
		{"ShouldRejectTrailingData", func(t *testing.T, fixture *dcAPIFixture) []byte { return append(fixture.ValidData(t), []byte(`{}`)...) }},
		{"ShouldRejectErrorNumber", func(*testing.T, *dcAPIFixture) []byte { return []byte(`{"error":1}`) }},
		{"ShouldRejectTooLarge", func(*testing.T, *dcAPIFixture) []byte {
			return []byte(`{"x":"` + strings.Repeat("a", 1048577-len(`{"x":""}`)) + `"}`)
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newDCAPIFixture(t, store, nil, nil)

					var (
						result *openid4vp.Result
						err    error
					)

					assert.NotPanics(t, func() { result, err = fixture.Complete(t, tc.data(t, fixture)) })

					_, ok := errors.AsType[*openid4vp.RejectedError](err)

					assert.True(t, ok, err)
					assert.ErrorIs(t, err, openid4vp.ErrResponseMalformedForTest)
					assert.Nil(t, result)
					fixture.AssertConsumed(t)
				})
			}

			t.Run("ShouldIgnoreUnknownMember", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, nil, nil)

				var data map[string]any

				require.NoError(t, json.Unmarshal(fixture.ValidData(t), &data))

				data["extra"] = map[string]any{"x": 1}

				result, err := fixture.Complete(t, fixture.Data(t, data))
				require.NoError(t, err)

				assert.Len(t, result.Presentations["pid"], 1)
			})

			t.Run("ShouldIgnoreState", func(t *testing.T) {
				fixture := newDCAPIFixture(t, store, nil, nil)

				payload := fixture.Payload(t)
				payload["state"] = "other"

				result, err := fixture.Complete(t, fixture.EncryptedData(t, payload, fixture.PublicKey, jose.A256GCM))
				require.NoError(t, err)

				assert.Len(t, result.Presentations["pid"], 1)
			})
		})
	}
}

func TestCompleteDCAPI_Concurrent(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)
			data := fixture.ValidData(t)

			var (
				wg      sync.WaitGroup
				results = make([]*openid4vp.Result, 16)
				errs    = make([]error, 16)
			)

			for i := range 16 {
				wg.Go(func() {
					results[i], errs[i] = fixture.Verifier.CompleteDCAPI(t.Context(), fixture.Handle.TransactionID, data)
				})
			}

			wg.Wait()

			succeeded := 0

			for i := range 16 {
				if errs[i] == nil {
					succeeded++

					assert.Len(t, results[i].Presentations["pid"], 1)

					continue
				}

				assert.Nil(t, results[i])
				assert.True(t, errors.Is(errs[i], openid4vp.ErrTransactionState) || errors.Is(errs[i], openid4vp.ErrTransactionNotFound), errs[i])
			}

			assert.Equal(t, 1, succeeded)
		})
	}
}

func TestCompleteDCAPI_ConsumeFailure(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			failing := &consumeFailingStore{Storage: store, err: errors.New("storage unavailable")}

			pki := newTestPKI(t)
			wallet := newTestWallet(t)

			config := newTestDCAPIConfig(pki)
			config.Anchors = wallet.Anchors()

			fixture := newDCAPIFixtureWith(t, &openid4vp.Verifier{Config: config, Store: failing}, pki, wallet, newTestDCAPIParams())

			result, err := fixture.Complete(t, fixture.ValidData(t))

			record := fixture.Record(t)

			retried, rerr := fixture.Complete(t, []byte(`{"error":"access_denied"}`))

			again, aerr := fixture.Complete(t, fixture.ValidData(t))

			assert.Nil(t, result)
			assert.EqualError(t, err, "storage unavailable")
			assert.Equal(t, openid4vp.StatusResponded, record.Status)
			require.NoError(t, rerr)
			require.Len(t, retried.Presentations["pid"], 1)
			assert.Equal(t, "Erika", retried.Presentations["pid"][0].Claims["given_name"])
			assert.Equal(t, fixture.Transaction.Query, retried.Query)
			assert.JSONEq(t, `{"session":"abc"}`, string(retried.Context))
			assert.Nil(t, again)
			assert.ErrorIs(t, aerr, openid4vp.ErrTransactionNotFound)
		})
	}
}

func TestCompleteDCAPI_NotFound(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)
			data := fixture.ValidData(t)

			_, unknown := fixture.Verifier.CompleteDCAPI(t.Context(), "unknown", data)
			_, empty := fixture.Verifier.CompleteDCAPI(t.Context(), "", data)

			expired := &openid4vp.Verifier{Config: fixture.Verifier.Config, Store: store}
			expired.Config.Clock = offsetClock{offset: 5 * time.Minute}

			_, atExpiry := expired.CompleteDCAPI(t.Context(), fixture.Handle.TransactionID, data)

			assert.ErrorIs(t, unknown, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, empty, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, atExpiry, openid4vp.ErrTransactionNotFound)
		})
	}
}

func TestCompleteDCAPI_WrongFlow(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, func(config *openid4vp.Config) { config.Origins = []string{"https://rp.example"} }, nil, true)

			data := []byte(`{"vp_token":` + fixture.VPToken(t) + `}`)

			result, err := fixture.Request.Verifier.CompleteDCAPI(t.Context(), fixture.Request.TransactionID, data)

			_, werr := fixture.Request.Verifier.CompleteDCAPI(t.Context(), fixture.Request.TransactionID, []byte(`{"error":"access_denied"}`))

			record := fixture.Record(t)

			code := fixture.Respond(t, fixture.Payload(t))

			completed, cerr := fixture.Complete(t, code)

			assert.Nil(t, result)
			assert.ErrorIs(t, err, openid4vp.ErrTransactionState)
			assert.ErrorIs(t, werr, openid4vp.ErrTransactionState)
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
			assert.Nil(t, record.Outcome)
			assert.NoError(t, cerr)
			assert.Len(t, completed.Presentations["pid"], 1)
		})
	}
}

func TestComplete_DCAPIResponded(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)

			require.NoError(t, store.SetVPTransactionOutcome(t.Context(), fixture.Transaction.IDSignature, &openid4vp.Outcome{Presentations: map[string][]*openid4vp.Presentation{}}, "", testNow))

			result, err := fixture.Verifier.Complete(t.Context(), fixture.Handle.TransactionID, "")

			record := fixture.Record(t)

			assert.Nil(t, result)
			assert.ErrorIs(t, err, openid4vp.ErrTransactionState)
			assert.Equal(t, openid4vp.StatusResponded, record.Status)
		})
	}
}

func TestComplete_DCAPIRequested(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)

			result, err := fixture.Verifier.Complete(t.Context(), fixture.Handle.TransactionID, "")

			record := fixture.Record(t)

			assert.Nil(t, result)
			assert.ErrorIs(t, err, openid4vp.ErrTransactionState)
			assert.NotErrorIs(t, err, openid4vp.ErrTransactionPending)
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
		})
	}
}

func TestCompleteDCAPI_PolicyContext(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			policy := &contextPolicy{}

			fixture := newDCAPIFixture(t, store, func(config *openid4vp.Config) { config.Policy = policy }, nil)

			ctx := context.WithValue(t.Context(), contextPolicyKey{}, "session-1")

			result, err := fixture.Verifier.CompleteDCAPI(ctx, fixture.Handle.TransactionID, fixture.ValidData(t))
			require.NoError(t, err)
			require.Len(t, policy.values, 1)
			require.Len(t, policy.transactions, 1)

			assert.Len(t, result.Presentations["pid"], 1)
			assert.Equal(t, "session-1", policy.values[0])
			assert.Nil(t, policy.transactions[0].DecryptionKey)
			assert.Equal(t, openid4vp.FlowDCAPI, policy.transactions[0].Flow)
			assert.Equal(t, "https://rp.example", policy.transactions[0].Origin)
			assert.NotNil(t, fixture.Transaction.DecryptionKey)
		})
	}
}

type consumeFailingStore struct {
	openid4vp.Storage

	err error
}

func (s *consumeFailingStore) ConsumeVPTransaction(ctx context.Context, idSignature, responseCodeSignature string) (*openid4vp.Transaction, error) {
	if err := s.err; err != nil {
		s.err = nil

		return nil, err
	}

	return s.Storage.ConsumeVPTransaction(ctx, idSignature, responseCodeSignature)
}

type contextPolicyKey struct{}

type contextPolicy struct {
	values       []any
	transactions []*openid4vp.Transaction
}

func (p *contextPolicy) CheckPresentation(ctx context.Context, transaction *openid4vp.Transaction, _ *openid4vp.Presentation) error {
	p.values = append(p.values, ctx.Value(contextPolicyKey{}))
	p.transactions = append(p.transactions, transaction)

	return nil
}

type dcAPIFixture struct {
	PKI         *testPKI
	Wallet      *testWallet
	Verifier    *openid4vp.Verifier
	Store       openid4vp.Storage
	Handle      *openid4vp.DCAPIHandle
	Transaction *openid4vp.Transaction
	PublicKey   *jose.JSONWebKey
}

func newTestDCAPIConfig(pki *testPKI) openid4vp.Config {
	config := newTestConfig(pki.Identity(openid4vp.PrefixX509Hash))
	config.Origins = []string{"https://rp.example"}

	return config
}

func newTestDCAPIParams() *openid4vp.DCAPIParams {
	return &openid4vp.DCAPIParams{
		Query:   newPIDQuery(),
		Origin:  "https://rp.example",
		Context: json.RawMessage(`{"session":"abc"}`),
	}
}

func newDCAPIFixture(t *testing.T, store openid4vp.Storage, mutateConfig func(config *openid4vp.Config), mutateParams func(params *openid4vp.DCAPIParams)) *dcAPIFixture {
	t.Helper()

	pki := newTestPKI(t)
	wallet := newTestWallet(t)

	config := newTestDCAPIConfig(pki)
	config.Anchors = wallet.Anchors()

	if mutateConfig != nil {
		mutateConfig(&config)
	}

	params := newTestDCAPIParams()

	if mutateParams != nil {
		mutateParams(params)
	}

	return newDCAPIFixtureWith(t, &openid4vp.Verifier{Config: config, Store: store}, pki, wallet, params)
}

func newDCAPIFixtureWith(t *testing.T, verifier *openid4vp.Verifier, pki *testPKI, wallet *testWallet, params *openid4vp.DCAPIParams) *dcAPIFixture {
	t.Helper()

	handle, err := verifier.NewDCAPITransaction(t.Context(), params)
	require.NoError(t, err)

	record, err := verifier.Store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
	require.NoError(t, err)

	fixture := &dcAPIFixture{PKI: pki, Wallet: wallet, Verifier: verifier, Store: verifier.Store, Handle: handle, Transaction: record}

	if record.ResponseMode == openid4vp.ResponseModeDCAPIJWT {
		fixture.PublicKey = fixture.ClientMetadataKey(t)
	}

	return fixture
}

func (f *dcAPIFixture) RequestParameters(t *testing.T) map[string]any {
	t.Helper()

	if f.Handle.Protocol == openid4vp.ProtocolSigned {
		var data map[string]string

		require.NoError(t, json.Unmarshal(f.Handle.Data, &data))

		_, claims := f.DecodeRequest(t, data["request"])

		return claims
	}

	var parameters map[string]any

	require.NoError(t, json.Unmarshal(f.Handle.Data, &parameters))

	return parameters
}

func (f *dcAPIFixture) ClientMetadataKey(t *testing.T) *jose.JSONWebKey {
	t.Helper()

	raw, err := json.Marshal(f.RequestParameters(t)["client_metadata"])
	require.NoError(t, err)

	var metadata struct {
		JWKS jose.JSONWebKeySet `json:"jwks"`
	}

	require.NoError(t, json.Unmarshal(raw, &metadata))
	require.Len(t, metadata.JWKS.Keys, 1)

	return &metadata.JWKS.Keys[0]
}

func (f *dcAPIFixture) DecodeRequest(t *testing.T, token string) (header, claims map[string]any) {
	t.Helper()

	signature, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)

	payload, err := signature.Verify(f.PKI.LeafKey.Public())
	require.NoError(t, err)

	rawHeader, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(rawHeader, &header))

	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()

	require.NoError(t, decoder.Decode(&claims))

	return header, claims
}

func (f *dcAPIFixture) KeyBinding(audience string) *sdjwt.KeyBindingOptions {
	kb := f.Wallet.KeyBinding(f.Transaction)
	kb.Audience = audience

	return kb
}

func (f *dcAPIFixture) VPToken(t *testing.T, audience string) string {
	t.Helper()

	raw, err := json.Marshal(map[string][]string{"pid": {f.Wallet.Present(t, f.Wallet.Issue(t, f.Wallet.PID()), []string{"given_name", "address", "country"}, f.KeyBinding(audience))}})
	require.NoError(t, err)

	return string(raw)
}

func (f *dcAPIFixture) Payload(t *testing.T) map[string]any {
	t.Helper()

	return map[string]any{"vp_token": json.RawMessage(f.VPToken(t, "origin:https://rp.example"))}
}

func (f *dcAPIFixture) Data(t *testing.T, members map[string]any) []byte {
	t.Helper()

	data, err := json.Marshal(members)
	require.NoError(t, err)

	return data
}

func (f *dcAPIFixture) EncryptedData(t *testing.T, payload any, key *jose.JSONWebKey, enc jose.ContentEncryption) []byte {
	t.Helper()

	plaintext, err := json.Marshal(payload)
	require.NoError(t, err)

	token, err := jwt.EncryptCompactJWK(plaintext, key, enc)
	require.NoError(t, err)

	return f.Data(t, map[string]any{"response": token})
}

func (f *dcAPIFixture) ValidData(t *testing.T) []byte {
	t.Helper()

	return f.EncryptedData(t, f.Payload(t), f.PublicKey, jose.A256GCM)
}

func (f *dcAPIFixture) Complete(t *testing.T, data []byte) (*openid4vp.Result, error) {
	t.Helper()

	return f.Verifier.CompleteDCAPI(t.Context(), f.Handle.TransactionID, data)
}

func (f *dcAPIFixture) PostResponse(t *testing.T, values url.Values) (*httptest.ResponseRecorder, error) {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://rp.example/response", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", contentTypeForm)

	recorder := httptest.NewRecorder()

	err := f.Verifier.HandleResponse(recorder, request)

	return recorder, err
}

func (f *dcAPIFixture) Record(t *testing.T) *openid4vp.Transaction {
	t.Helper()

	record, err := f.Store.GetVPTransaction(t.Context(), f.Transaction.IDSignature)
	require.NoError(t, err)

	return record
}

func (f *dcAPIFixture) AssertConsumed(t *testing.T) {
	t.Helper()

	_, err := f.Complete(t, []byte(`{"error":"access_denied"}`))

	_, gerr := f.Store.GetVPTransaction(t.Context(), f.Transaction.IDSignature)

	assert.ErrorIs(t, err, openid4vp.ErrTransactionNotFound)
	assert.ErrorIs(t, gerr, openid4vp.ErrTransactionNotFound)
}
