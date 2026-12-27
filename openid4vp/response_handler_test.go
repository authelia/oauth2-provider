// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"authelia.com/provider/oauth2/token/jwt"
)

func TestHandleResponse_Encrypted(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, enc := range []jose.ContentEncryption{jose.A128GCM, jose.A256GCM} {
				t.Run(string(enc), func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)

					recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, enc))

					var body map[string]string

					require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
					require.Len(t, body, 1)

					code := responseCode(t, body["redirect_uri"], "https://rp.example/cb?response_code=")
					record := fixture.Record(t)

					assert.NoError(t, fixture.LastErr)
					assert.Equal(t, http.StatusOK, recorder.Code)
					assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
					assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
					assert.Len(t, code, 43)
					assert.Equal(t, openid4vp.StatusResponded, record.Status)
					assert.Nil(t, record.DecryptionKey)
					assert.Equal(t, openid4vp.Signature(code), record.ResponseCodeSignature)
					assert.Len(t, record.Outcome.Presentations["pid"], 1)
					assert.Empty(t, record.Outcome.Rejected)
				})
			}
		})
	}
}

func TestHandleResponse_HPKE(t *testing.T) {
	for name, store := range testStores() {
		for _, alg := range slices.Concat(jwt.HPKEEncryptionKeyAlgorithms, jwt.HPKEPostQuantumEncryptionKeyAlgorithms) {
			t.Run(name+"/"+string(alg), func(t *testing.T) {
				fixture := newResponseFixture(t, store, func(config *openid4vp.Config) { config.ResponseEncryptionAlg = alg }, nil, true)

				assert.Equal(t, string(alg), fixture.PublicKey.Algorithm)

				recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A256GCM))

				assert.NoError(t, fixture.LastErr)
				assert.Equal(t, http.StatusOK, recorder.Code)
				assert.Equal(t, openid4vp.StatusResponded, fixture.Record(t).Status)
			})
		}
	}
}

func TestConfigValidate_ResponseEncryptionAlg(t *testing.T) {
	testCases := []struct {
		name string
		alg  jose.KeyAlgorithm
		err  string
	}{
		{"ShouldAcceptDefault", "", ""},
		{"ShouldAcceptKeyAgreement", jose.ECDH_ES, ""},
		{"ShouldAcceptHPKEKeyEncryption", jose.HPKE_0_KE, ""},
		{"ShouldAcceptPostQuantumKeyEncryption", jose.HPKE_13_KE, ""},
		{"ShouldRefuseIntegratedEncryption", jose.HPKE_0, "the response encryption algorithm is not ecdh-es or an hpke key encryption algorithm"},
		{"ShouldRefuseRSA", jose.RSA_OAEP_256, "the response encryption algorithm is not ecdh-es or an hpke key encryption algorithm"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newFederationVerifierFixture(t).Config(nil)
			config.ResponseEncryptionAlg = tc.alg

			err := config.Validate()

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}

func TestHandleResponse_SpecExample(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			var key jose.JSONWebKey

			require.NoError(t, json.Unmarshal([]byte(specExampleKey), &key))

			fixture := newResponseFixture(t, store, nil, nil, true)

			require.NoError(t, store.CreateVPTransaction(t.Context(), &openid4vp.Transaction{
				IDSignature:   openid4vp.Signature("spec-example"),
				State:         "ac",
				ClientID:      fixture.Transaction.ClientID,
				Flow:          openid4vp.FlowSameDevice,
				ResponseMode:  openid4vp.ResponseModeDirectPostJWT,
				RedirectURI:   "https://rp.example/cb",
				Query:         fixture.Transaction.Query,
				DecryptionKey: &key,
				Status:        openid4vp.StatusRequested,
				ExpiresAt:     testNow.Add(time.Minute),
			}))

			record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature("spec-example"))
			require.NoError(t, err)

			plaintext, err := openid4vp.DecryptResponseForTest(record, specExampleResponse)
			require.NoError(t, err)

			recorder := fixture.Post(t, url.Values{"response": {specExampleResponse}})

			rejected, err := store.GetVPTransaction(t.Context(), openid4vp.Signature("spec-example"))
			require.NoError(t, err)

			assert.JSONEq(t, specExamplePayload, string(plaintext))
			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, openid4vp.StatusResponded, rejected.Status)
			assert.Contains(t, rejected.Outcome.Rejected, "state")
			assert.NotContains(t, rejected.Outcome.Rejected, "decrypt")
		})
	}
}

func TestHandleResponse_RedirectURIQuery(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, func(params *openid4vp.TransactionParams) {
				params.RedirectURI = "https://rp.example/cb?flow=1"
			}, true)

			recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))

			var body map[string]string

			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))

			code := responseCode(t, body["redirect_uri"], "https://rp.example/cb?flow=1&response_code=")

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, openid4vp.Signature(code), fixture.Record(t).ResponseCodeSignature)
		})
	}
}

func TestHandleResponse_CrossDevice(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, func(config *openid4vp.Config) {
				config.AllowCrossDevice = true
			}, func(params *openid4vp.TransactionParams) {
				params.Flow = openid4vp.FlowCrossDevice
				params.RedirectURI = ""
			}, true)

			recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))
			record := fixture.Record(t)

			assert.NoError(t, fixture.LastErr)
			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.JSONEq(t, `{}`, recorder.Body.String())
			assert.Equal(t, openid4vp.StatusResponded, record.Status)
			assert.Empty(t, record.ResponseCodeSignature)
		})
	}
}

func TestHandleResponse_Unencrypted(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, func(config *openid4vp.Config) {
				config.AllowUnencryptedResponse = true
			}, func(params *openid4vp.TransactionParams) {
				params.ResponseMode = openid4vp.ResponseModeDirectPost
			}, true)

			recorder := fixture.Post(t, url.Values{
				"vp_token":     {fixture.VPToken(t)},
				"state":        {fixture.Transaction.State},
				"unrecognized": {"ignored"},
			})

			var body map[string]string

			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))

			code := responseCode(t, body["redirect_uri"], "https://rp.example/cb?response_code=")
			record := fixture.Record(t)

			assert.NoError(t, fixture.LastErr)
			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, openid4vp.Signature(code), record.ResponseCodeSignature)
			assert.Len(t, record.Outcome.Presentations["pid"], 1)
		})
	}
}

func TestHandleResponse_Refused(t *testing.T) {
	testCases := []struct {
		name     string
		fetch    bool
		consumed bool
		values   func(t *testing.T, fixture *responseFixture) url.Values
	}{
		{"UnknownKID", true, false, func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, f.Payload(t), f.Key(func(key *jose.JSONWebKey) { key.KeyID = "unknown" }), jose.A128GCM)
		}},
		{"UnknownState", true, false, func(_ *testing.T, _ *responseFixture) url.Values {
			return url.Values{"error": {"access_denied"}, "state": {"unknown"}}
		}},
		{"PlainVPTokenOnEncryptedTransaction", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return url.Values{"vp_token": {f.VPToken(t)}, "state": {f.Transaction.State}}
		}},
		{"KeyWrapAlgorithm", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, f.Payload(t), f.Key(func(key *jose.JSONWebKey) { key.Algorithm = string(jose.ECDH_ES_A128KW) }), jose.A128GCM)
		}},
		{"CBCEncryption", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, f.Payload(t), f.PublicKey, jose.A128CBC_HS256)
		}},
		{"NoKID", true, false, func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, f.Payload(t), f.Key(func(key *jose.JSONWebKey) { key.KeyID = "" }), jose.A128GCM)
		}},
		{"OtherTransactionKey", true, true, func(t *testing.T, f *responseFixture) url.Values {
			other := newResponseFixture(t, f.Store, nil, nil, true)

			key := *other.PublicKey
			key.KeyID = f.Transaction.State

			return f.Encrypted(t, f.Payload(t), &key, jose.A128GCM)
		}},
		{"NestedJWS", true, true, func(t *testing.T, f *responseFixture) url.Values {
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.Wallet.HolderKey}, nil)
			require.NoError(t, err)

			signed, err := signer.Sign([]byte(`{"state":"` + f.Transaction.State + `"}`))
			require.NoError(t, err)

			compact, err := signed.CompactSerialize()
			require.NoError(t, err)

			return url.Values{"response": {f.EncryptRaw(t, []byte(compact), f.PublicKey, jose.A128GCM)}}
		}},
		{"PayloadWithoutState", true, true, func(t *testing.T, f *responseFixture) url.Values {
			payload := f.Payload(t)
			delete(payload, "state")

			return f.Encrypted(t, payload, f.PublicKey, jose.A128GCM)
		}},
		{"PayloadWithOtherState", true, true, func(t *testing.T, f *responseFixture) url.Values {
			payload := f.Payload(t)
			payload["state"] = "other"

			return f.Encrypted(t, payload, f.PublicKey, jose.A128GCM)
		}},
		{"PayloadWithDuplicateState", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return url.Values{"response": {f.EncryptRaw(t, []byte(`{"state":"other","vp_token":`+f.VPToken(t)+`,"state":"`+f.Transaction.State+`"}`), f.PublicKey, jose.A128GCM)}}
		}},
		{"PayloadWithDuplicateVPToken", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return url.Values{"response": {f.EncryptRaw(t, []byte(`{"vp_token":{},"vp_token":`+f.VPToken(t)+`,"state":"`+f.Transaction.State+`"}`), f.PublicKey, jose.A128GCM)}}
		}},
		{"PayloadWithDuplicateError", true, true, func(t *testing.T, f *responseFixture) url.Values {
			return url.Values{"response": {f.EncryptRaw(t, []byte(`{"error":"invalid_request","error":"access_denied","state":"`+f.Transaction.State+`"}`), f.PublicKey, jose.A128GCM)}}
		}},
		{"ResponseAndVPToken", true, false, func(t *testing.T, f *responseFixture) url.Values {
			values := f.Encrypted(t, f.Payload(t), f.PublicKey, jose.A128GCM)
			values.Set("vp_token", f.VPToken(t))

			return values
		}},
		{"NeitherVPTokenNorError", true, true, func(_ *testing.T, f *responseFixture) url.Values {
			return url.Values{"state": {f.Transaction.State}}
		}},
		{"NotFetched", false, false, func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, f.Payload(t), f.PublicKey, jose.A128GCM)
		}},
		{"VPTokenRejected", true, true, func(t *testing.T, f *responseFixture) url.Values {
			payload := f.Payload(t)
			payload["vp_token"] = map[string][]string{"pid": {}}

			return f.Encrypted(t, payload, f.PublicKey, jose.A128GCM)
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, tc.fetch)

					recorder := fixture.Post(t, tc.values(t, fixture))
					record := fixture.Record(t)

					assert.Equal(t, http.StatusBadRequest, recorder.Code)
					assert.JSONEq(t, invalidRequestBody, recorder.Body.String())
					assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
					assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
					assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrResponse)
					assert.Empty(t, record.ResponseCodeSignature)

					if tc.consumed {
						assert.Equal(t, openid4vp.StatusResponded, record.Status)
						assert.NotEmpty(t, record.Outcome.Rejected)
						assert.Empty(t, record.Outcome.Presentations)
						assert.Nil(t, record.DecryptionKey)
					} else {
						assert.Equal(t, fixture.Transaction.Status, record.Status)
						assert.Nil(t, record.Outcome)
					}
				})
			}
		})
	}
}

func TestHandleResponse_RejectedConsumes(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			payload := fixture.Payload(t)
			payload["state"] = "other"

			refused := fixture.Post(t, fixture.Encrypted(t, payload, fixture.PublicKey, jose.A128GCM))
			second := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))

			result, err := fixture.Complete(t, "")

			rejected, ok := errors.AsType[*openid4vp.RejectedError](err)

			require.True(t, ok)

			assert.Equal(t, http.StatusBadRequest, refused.Code)
			assert.Equal(t, http.StatusBadRequest, second.Code)
			assert.Nil(t, result)
			assert.NotEmpty(t, rejected.Reason)
			assert.NotContains(t, rejected.Reason, "other")
			assert.ErrorIs(t, err, openid4vp.ErrResponse)
		})
	}
}

func TestHandleResponse_Replay(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			values := fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM)

			first := fixture.Post(t, values)
			second := fixture.Post(t, values)

			concurrent := newResponseFixture(t, store, nil, nil, true)
			body := concurrent.Encrypted(t, concurrent.Payload(t), concurrent.PublicKey, jose.A128GCM).Encode()

			var (
				wg    sync.WaitGroup
				mutex sync.Mutex
				codes = map[int]int{}
			)

			for range 16 {
				wg.Go(func() {
					recorder := httptest.NewRecorder()
					request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://rp.example/response", strings.NewReader(body))
					request.Header.Set("Content-Type", contentTypeForm)

					_ = concurrent.Request.Verifier.HandleResponse(recorder, request)

					mutex.Lock()
					codes[recorder.Code]++
					mutex.Unlock()
				})
			}

			wg.Wait()

			assert.Equal(t, http.StatusOK, first.Code)
			assert.Equal(t, http.StatusBadRequest, second.Code)
			assert.Equal(t, map[int]int{http.StatusOK: 1, http.StatusBadRequest: 15}, codes)
		})
	}
}

func TestHandleResponse_WalletError(t *testing.T) {
	testCases := []struct {
		name   string
		values func(t *testing.T, fixture *responseFixture) url.Values
	}{
		{"Unencrypted", func(_ *testing.T, f *responseFixture) url.Values {
			return url.Values{"error": {"access_denied"}, "error_description": {"user declined"}, "state": {f.Transaction.State}}
		}},
		{"Encrypted", func(t *testing.T, f *responseFixture) url.Values {
			return f.Encrypted(t, map[string]any{"error": "access_denied", "error_description": "user declined", "state": f.Transaction.State}, f.PublicKey, jose.A256GCM)
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)

					recorder := fixture.Post(t, tc.values(t, fixture))

					var body map[string]string

					require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))

					code := responseCode(t, body["redirect_uri"], "https://rp.example/cb?response_code=")

					result, err := fixture.Complete(t, code)

					walletError, ok := errors.AsType[*openid4vp.WalletError](err)

					require.True(t, ok)

					assert.Equal(t, http.StatusOK, recorder.Code)
					assert.Nil(t, result)
					assert.Equal(t, &openid4vp.WalletError{Code: openid4vp.WalletErrorAccessDenied, Description: "user declined"}, walletError)
				})
			}
		})
	}
}

func TestHandleResponse_WalletErrorSanitized(t *testing.T) {
	testCases := []struct {
		name        string
		code        string
		description string
		expected    *openid4vp.WalletError
	}{
		{"QuoteInCode", `bad"code`, "", &openid4vp.WalletError{Code: openid4vp.WalletErrorUnknown}},
		{"BackslashInCode", `bad\code`, "", &openid4vp.WalletError{Code: openid4vp.WalletErrorUnknown}},
		{"NewlineInCode", "bad\ncode", "", &openid4vp.WalletError{Code: openid4vp.WalletErrorUnknown}},
		{"LongCode", strings.Repeat("a", 65), "", &openid4vp.WalletError{Code: openid4vp.WalletErrorUnknown}},
		{"EmptyCode", "", "", &openid4vp.WalletError{Code: openid4vp.WalletErrorUnknown}},
		{"OtherCode", "temporarily_unavailable", "", &openid4vp.WalletError{Code: "temporarily_unavailable"}},
		{"ControlCharacters", openid4vp.WalletErrorAccessDenied, "user\n declined\x00", &openid4vp.WalletError{Code: openid4vp.WalletErrorAccessDenied, Description: "user declined"}},
		{"NonASCII", openid4vp.WalletErrorAccessDenied, "user déclined", &openid4vp.WalletError{Code: openid4vp.WalletErrorAccessDenied, Description: "user dclined"}},
		{"LongDescription", openid4vp.WalletErrorAccessDenied, strings.Repeat("a", 600), &openid4vp.WalletError{Code: openid4vp.WalletErrorAccessDenied, Description: strings.Repeat("a", 512)}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)

					recorder := fixture.Post(t, url.Values{"error": {tc.code}, "error_description": {tc.description}, "state": {fixture.Transaction.State}})

					assert.Equal(t, http.StatusOK, recorder.Code)
					assert.Equal(t, tc.expected, fixture.Record(t).Outcome.WalletError)
					assert.NotContains(t, recorder.Body.String(), "declined")
				})
			}
		})
	}
}

func TestHandleResponse_DecryptionErrorTruncated(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			valid := strings.Split(fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM).Get("response"), ".")
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + strings.Repeat("a", 4096) + `","enc":"A128GCM","kid":"` + fixture.Transaction.State + `"}`))
			valid[0] = header

			recorder := fixture.Post(t, url.Values{"response": {strings.Join(valid, ".")}})

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrResponse)
			assert.LessOrEqual(t, len(fixture.LastErr.Error()), 512)
		})
	}
}

func TestHandleResponse_KeyIDExactName(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: fixture.PublicKey.Key, KeyID: fixture.PublicKey.KeyID}, (&jose.EncrypterOptions{}).WithHeader("\u212aid", "other"))
			require.NoError(t, err)

			payload, err := json.Marshal(fixture.Payload(t))
			require.NoError(t, err)

			jwe, err := encrypter.Encrypt(payload)
			require.NoError(t, err)

			compact, err := jwe.CompactSerialize()
			require.NoError(t, err)

			recorder := fixture.Post(t, url.Values{"response": {compact}})

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.NoError(t, fixture.LastErr)
		})
	}
}

func TestHandleResponse_MalformedJWEHeader(t *testing.T) {
	testCases := []struct {
		name  string
		token string
	}{
		{"NotBase64URL", "!!!.a.b.c.d"},
		{"ArrayHeader", base64.RawURLEncoding.EncodeToString([]byte(`[1]`)) + ".a.b.c.d"},
		{"NumericKID", base64.RawURLEncoding.EncodeToString([]byte(`{"kid":1}`)) + ".a.b.c.d"},
		{"LongKID", base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"`+strings.Repeat("a", 129)+`"}`)) + ".a.b.c.d"},
		{"ThreeSegments", base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"a"}`)) + ".a.b"},
		{"Empty", ""},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)
					fixture.Request.Verifier.Store = &failingStore{Storage: store, byState: errors.New("looked up")}

					recorder := fixture.Post(t, url.Values{"response": {tc.token}})

					assert.Equal(t, http.StatusBadRequest, recorder.Code)
					assert.JSONEq(t, invalidRequestBody, recorder.Body.String())
					assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrResponse)
				})
			}
		})
	}
}

func TestHandleResponse_Limits(t *testing.T) {
	testCases := []struct {
		name        string
		method      string
		contentType string
		body        string
		status      int
		allow       string
	}{
		{"TooLarge", http.MethodPost, contentTypeForm, "response=" + strings.Repeat("a", 1048577-len("response=")), http.StatusRequestEntityTooLarge, ""},
		{"JSON", http.MethodPost, "application/json", `{}`, http.StatusUnsupportedMediaType, ""},
		{"NoContentType", http.MethodPost, "", "state=a", http.StatusUnsupportedMediaType, ""},
		{"GET", http.MethodGet, "", "", http.StatusMethodNotAllowed, "POST"},
		{"RepeatedState", http.MethodPost, contentTypeForm, "state=a&state=b", http.StatusBadRequest, ""},
		{"InvalidUTF8", http.MethodPost, contentTypeForm, "state=%ff", http.StatusBadRequest, ""},
		{"MalformedBody", http.MethodPost, contentTypeForm, "state=%zz", http.StatusBadRequest, ""},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)

					recorder := fixture.PostRaw(t, tc.method, tc.contentType, tc.body)

					assert.Equal(t, tc.status, recorder.Code)
					assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
					assert.Equal(t, tc.allow, recorder.Header().Get("Allow"))
					assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrResponse)
					assert.Equal(t, openid4vp.StatusRequested, fixture.Record(t).Status)
				})
			}
		})
	}
}

func TestHandleResponse_Expired(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)
			fixture.Request.Verifier.Config.Clock = offsetClock{offset: 5 * time.Minute}

			recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.JSONEq(t, invalidRequestBody, recorder.Body.String())
			assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrResponse)
			assert.ErrorIs(t, fixture.LastErr, openid4vp.ErrTransactionNotFound)
			assert.Equal(t, openid4vp.StatusRequested, fixture.Record(t).Status)
		})
	}
}

func TestHandleResponse_StoreErrors(t *testing.T) {
	failure := errors.New("storage failure")

	testCases := []struct {
		name  string
		store func(store openid4vp.Storage) openid4vp.Storage
	}{
		{"Lookup", func(store openid4vp.Storage) openid4vp.Storage {
			return &failingStore{Storage: store, byState: failure}
		}},
		{"Outcome", func(store openid4vp.Storage) openid4vp.Storage {
			return &failingStore{Storage: store, outcome: failure}
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newResponseFixture(t, store, nil, nil, true)
					fixture.Request.Verifier.Store = tc.store(store)

					recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))

					assert.Equal(t, http.StatusInternalServerError, recorder.Code)
					assert.Empty(t, recorder.Body.String())
					assert.ErrorIs(t, fixture.LastErr, failure)
				})
			}
		})
	}
}

func TestHandleResponse_DCAPITransaction(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newDCAPIFixture(t, store, nil, nil)

			var data map[string]string

			require.NoError(t, json.Unmarshal(fixture.ValidData(t), &data))

			encrypted, eerr := fixture.PostResponse(t, url.Values{"response": {data["response"]}})
			walletError, werr := fixture.PostResponse(t, url.Values{"state": {fixture.Transaction.State}, "error": {"access_denied"}})

			pending, perr := fixture.Verifier.Complete(t.Context(), fixture.Handle.TransactionID, "")

			record := fixture.Record(t)

			result, cerr := fixture.Complete(t, fixture.ValidData(t))

			assert.Equal(t, http.StatusBadRequest, encrypted.Code)
			assert.JSONEq(t, invalidRequestBody, encrypted.Body.String())
			assert.ErrorIs(t, eerr, openid4vp.ErrResponse)
			assert.ErrorIs(t, eerr, openid4vp.ErrTransactionNotFound)
			assert.Equal(t, http.StatusBadRequest, walletError.Code)
			assert.JSONEq(t, invalidRequestBody, walletError.Body.String())
			assert.ErrorIs(t, werr, openid4vp.ErrTransactionNotFound)
			assert.Nil(t, pending)
			assert.ErrorIs(t, perr, openid4vp.ErrTransactionState)
			assert.Equal(t, openid4vp.StatusRequested, record.Status)
			assert.Nil(t, record.Outcome)
			assert.NoError(t, cerr)
			assert.Len(t, result.Presentations["pid"], 1)
		})
	}
}

type responseFixture struct {
	Request     *requestFixture
	Wallet      *testWallet
	Store       openid4vp.Storage
	Transaction *openid4vp.Transaction
	PublicKey   *jose.JSONWebKey
	LastErr     error
}

func newResponseFixture(t *testing.T, store openid4vp.Storage, mutateConfig func(config *openid4vp.Config), mutateParams func(params *openid4vp.TransactionParams), fetch bool) *responseFixture {
	t.Helper()

	wallet := newTestWallet(t)

	request := newRequestFixture(t, store, func(config *openid4vp.Config) {
		config.Anchors = wallet.Anchors()

		if mutateConfig != nil {
			mutateConfig(config)
		}
	}, func(params *openid4vp.TransactionParams) {
		params.Query = newPIDQuery()

		if mutateParams != nil {
			mutateParams(params)
		}
	})

	var metadata string

	switch {
	case request.Handle == "":
		parsed, err := url.Parse(request.AuthorizationURI)
		require.NoError(t, err)

		metadata = parsed.Query().Get("client_metadata")
	case fetch:
		response := request.Fetch(t, http.MethodPost, contentTypeForm, "")
		require.Equal(t, http.StatusOK, response.Code)

		_, claims := request.Decode(t, response.Body.String())

		raw, err := json.Marshal(claims["client_metadata"])
		require.NoError(t, err)

		metadata = string(raw)
	}

	fixture := &responseFixture{Request: request, Wallet: wallet, Store: store}
	fixture.Transaction = fixture.Record(t)

	if fixture.Transaction.ResponseMode == openid4vp.ResponseModeDirectPostJWT {
		fixture.PublicKey = clientMetadataKey(t, fixture.Transaction, metadata)
	}

	return fixture
}

func (f *responseFixture) Record(t *testing.T) *openid4vp.Transaction {
	t.Helper()

	record, err := f.Store.GetVPTransaction(t.Context(), f.Request.IDSignature)
	require.NoError(t, err)

	return record
}

func (f *responseFixture) Complete(t *testing.T, code string) (*openid4vp.Result, error) {
	t.Helper()

	return f.Request.Verifier.Complete(t.Context(), f.Request.TransactionID, code)
}

func (f *responseFixture) VPToken(t *testing.T) string {
	t.Helper()

	raw, err := json.Marshal(map[string][]string{"pid": {f.Wallet.PresentPID(t, f.Transaction)}})
	require.NoError(t, err)

	return string(raw)
}

func (f *responseFixture) Payload(t *testing.T) map[string]any {
	t.Helper()

	return map[string]any{
		"vp_token": json.RawMessage(f.VPToken(t)),
		"state":    f.Transaction.State,
	}
}

func (f *responseFixture) Key(mutate func(key *jose.JSONWebKey)) *jose.JSONWebKey {
	key := *f.PublicKey

	mutate(&key)

	return &key
}

func (f *responseFixture) EncryptRaw(t *testing.T, plaintext []byte, key *jose.JSONWebKey, enc jose.ContentEncryption) string {
	t.Helper()

	token, err := jwt.EncryptCompactJWK(plaintext, key, enc)
	require.NoError(t, err)

	return token
}

func (f *responseFixture) Encrypted(t *testing.T, payload map[string]any, key *jose.JSONWebKey, enc jose.ContentEncryption) url.Values {
	t.Helper()

	plaintext, err := json.Marshal(payload)
	require.NoError(t, err)

	return url.Values{"response": {f.EncryptRaw(t, plaintext, key, enc)}}
}

func (f *responseFixture) Post(t *testing.T, values url.Values) *httptest.ResponseRecorder {
	t.Helper()

	return f.PostRaw(t, http.MethodPost, contentTypeForm, values.Encode())
}

func (f *responseFixture) PostRaw(t *testing.T, method, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), method, "https://rp.example/response", strings.NewReader(body))

	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}

	recorder := httptest.NewRecorder()

	f.LastErr = f.Request.Verifier.HandleResponse(recorder, request)

	return recorder
}

func clientMetadataKey(t *testing.T, record *openid4vp.Transaction, raw string) *jose.JSONWebKey {
	t.Helper()

	if raw == "" {
		public := record.DecryptionKey.Public()

		return &public
	}

	var metadata struct {
		JWKS jose.JSONWebKeySet `json:"jwks"`
	}

	require.NoError(t, json.Unmarshal([]byte(raw), &metadata))
	require.Len(t, metadata.JWKS.Keys, 1)

	return &metadata.JWKS.Keys[0]
}

func responseCode(t *testing.T, redirectURI, prefix string) string {
	t.Helper()

	require.True(t, strings.HasPrefix(redirectURI, prefix), redirectURI)

	parsed, err := url.Parse(redirectURI)
	require.NoError(t, err)

	code := parsed.Query().Get("response_code")
	require.Equal(t, prefix+code, redirectURI)

	return code
}
