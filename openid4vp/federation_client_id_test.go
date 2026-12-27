// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestClientIdentity_OpenIDFederation(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity)
		now    time.Time
		err    string
	}{
		{name: "ShouldValidate"},
		{name: "ShouldValidateWithoutTrustChain", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = nil
		}},
		{name: "ShouldRefuseMissingKey", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.Key = nil
		}, err: "the signing key is missing or not a private key"},
		{name: "ShouldRefusePublicKey", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.Key = &jose.JSONWebKey{Key: fixture.signing.Public(), KeyID: "sig-1", Algorithm: string(jose.ES256)}
		}, err: "the signing key is missing or not a private key"},
		{name: "ShouldRefuseSymmetricKey", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.Key = &jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "sig-1", Algorithm: string(jose.HS256)}
		}, err: "the signing key is missing or not a private key"},
		{name: "ShouldRefuseMissingKeyID", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.Key.KeyID = ""
		}, err: "the signing key has no key id"},
		{name: "ShouldRefuseInvalidEntityIdentifier", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.EntityID = "http://verifier.example.com"
		}, err: "the entity identifier is invalid"},
		{name: "ShouldRefuseTrustChainOfAnotherEntity", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = []string{fixture.federation.Entity(testFederationAnchor).Configuration()}
		}, err: "the trust chain does not begin with the entity configuration of the entity identifier"},
		{name: "ShouldRefuseTrustChainOutOfOrder", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			fixture.federation.AddEntity(testFederationIntermediate, testFederationAnchor)

			identity.TrustChain = []string{identity.TrustChain[0], fixture.federation.Entity(testFederationAnchor).SubordinateStatement(testFederationIntermediate)}
		}, err: "the trust chain is not in order"},
		{name: "ShouldRefuseTrustAnchorConfigurationBeforeSubordinateStatement", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = []string{identity.TrustChain[0], identity.TrustChain[2], identity.TrustChain[1]}
		}, err: "the trust chain has an entity configuration which is not first or last"},
		{name: "ShouldRefuseMalformedTrustChain", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = []string{"not a statement"}
		}, err: "the trust chain has an invalid entity statement"},
		{name: "ShouldRefuseExpiredTrustChain", now: testNow.Add(2 * time.Hour), err: "the trust chain has an invalid entity statement"},
		{name: "ShouldValidateWithoutTrustAnchorConfiguration", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = identity.TrustChain[:2]
		}},
		{name: "ShouldRefuseEntityConfigurationInTheMiddle", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = []string{identity.TrustChain[0], identity.TrustChain[0], identity.TrustChain[1], identity.TrustChain[2]}
		}, err: "the trust chain has an entity configuration which is not first or last"},
		{name: "ShouldRefuseEntityConfigurationSecondOfTwo", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			identity.TrustChain = []string{identity.TrustChain[0], identity.TrustChain[0]}
		}, err: "the trust chain has an entity configuration which is not first or last"},
		{name: "ShouldRefuseTooLongTrustChain", mutate: func(_ *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			chain := make([]string, 14)
			for i := range chain {
				chain[i] = identity.TrustChain[0]
			}

			identity.TrustChain = chain
		}, err: "the trust chain has more entity statements than are permitted"},
		{name: "ShouldValidateTenIntermediatesWithTrustAnchorConfiguration", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			fixture.deepTrustChain(identity, 10, true)
		}},
		{name: "ShouldValidateTenIntermediatesWithoutTrustAnchorConfiguration", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			fixture.deepTrustChain(identity, 10, false)
		}},
		{name: "ShouldRefuseElevenIntermediatesWithoutTrustAnchorConfiguration", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			fixture.deepTrustChain(identity, 11, false)
		}, err: "the trust chain has more intermediate entities than are permitted"},
		{name: "ShouldRefuseElevenIntermediatesWithTrustAnchorConfiguration", mutate: func(fixture *federationVerifierFixture, identity *openid4vp.ClientIdentity) {
			fixture.deepTrustChain(identity, 11, true)
		}, err: "the trust chain has more entity statements than are permitted"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFederationVerifierFixture(t)
			fixture.t = t
			identity := fixture.identity

			if tc.mutate != nil {
				tc.mutate(fixture, identity)
			}

			now := tc.now
			if now.IsZero() {
				now = testNow
			}

			err := identity.ValidateForTest(now)

			if tc.err == "" {
				require.NoError(t, err)

				clientID, cerr := identity.ClientID("https://rp.example/response")

				assert.NoError(t, cerr)
				assert.Equal(t, "openid_federation:"+identity.EntityID, clientID)
				assert.True(t, identity.Signed())
			} else {
				assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestNewTransaction_OpenIDFederation(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldRefuseWithoutOptIn", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				config := fixture.Config(nil)
				config.AllowOpenIDFederation = false

				handle, err := (&openid4vp.Verifier{Config: config, Store: store}).NewTransaction(t.Context(), newTestParams())

				assert.Nil(t, handle)
				assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
				assert.ErrorContains(t, err, "the openid_federation client identifier prefix is not allowed")
			})

			t.Run("ShouldCreateWithoutClientMetadata", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)

				handle, err := (&openid4vp.Verifier{Config: fixture.Config(nil), Store: store}).NewTransaction(t.Context(), newTestParams())
				require.NoError(t, err)

				parsed, err := url.Parse(handle.AuthorizationURI)
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				assert.Equal(t, "openid_federation:"+testFederationVerifier, parsed.Query().Get("client_id"))
				assert.False(t, parsed.Query().Has("client_metadata"))
				assert.Equal(t, "post", parsed.Query().Get("request_uri_method"))
				assert.Equal(t, "openid_federation:"+testFederationVerifier, record.ClientID)
				assert.Equal(t, openid4vp.ResponseModeDirectPostJWT, record.ResponseMode)
				assert.Nil(t, record.DecryptionKey)
			})

			t.Run("ShouldRefuseEncryptedWithoutDecryptionKeys", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				config := fixture.Config(nil)
				config.Identity = testIdentityProvider{identity: fixture.identity}

				handle, err := (&openid4vp.Verifier{Config: config, Store: store}).NewTransaction(t.Context(), newTestParams())

				assert.Nil(t, handle)
				assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
				assert.ErrorContains(t, err, "the identity provider supplies no response decryption keys")
			})

			t.Run("ShouldCreateUnencryptedWithoutDecryptionKeys", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				config := fixture.Config(nil)
				config.Identity = testIdentityProvider{identity: fixture.identity}
				config.AllowUnencryptedResponse = true

				params := newTestParams()
				params.ResponseMode = openid4vp.ResponseModeDirectPost

				handle, err := (&openid4vp.Verifier{Config: config, Store: store}).NewTransaction(t.Context(), params)

				assert.NoError(t, err)
				assert.NotNil(t, handle)
			})
		})
	}
}

func TestHandleRequestObject_OpenIDFederation(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldSignWithKeyIDAndTrustChain", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				request := fixture.Request(t, store, nil)

				recorder := request.Fetch(t, http.MethodPost, contentTypeForm, "")
				require.Equal(t, http.StatusOK, recorder.Code, request.LastErr)

				header, claims := fixture.Decode(t, recorder.Body.String())

				chain := make([]any, len(fixture.chain))
				for i, statement := range fixture.chain {
					chain[i] = statement
				}

				assert.Equal(t, "oauth-authz-req+jwt", header["typ"])
				assert.Equal(t, "ES256", header["alg"])
				assert.Equal(t, "sig-1", header["kid"])
				assert.Equal(t, chain, header["trust_chain"])
				assert.NotContains(t, header, "x5c")
				assert.Equal(t, "openid_federation:"+testFederationVerifier, claims["client_id"])
				assert.Equal(t, testFederationVerifier, claims["iss"])
				assert.Equal(t, openid4vp.AudienceSelfIssuedV2, claims["aud"])
				assert.NotEmpty(t, claims["jti"])
				assert.NotContains(t, claims, "client_metadata")
				assert.NotContains(t, claims, "trust_chain")
				assert.Equal(t, openid4vp.ResponseModeDirectPostJWT, claims["response_mode"])
			})

			t.Run("ShouldSignWithoutTrustChain", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				fixture.identity.TrustChain = nil

				request := fixture.Request(t, store, nil)

				recorder := request.Fetch(t, http.MethodGet, "", "")
				require.Equal(t, http.StatusOK, recorder.Code, request.LastErr)

				header, _ := fixture.Decode(t, recorder.Body.String())

				assert.Equal(t, "sig-1", header["kid"])
				assert.NotContains(t, header, "trust_chain")
			})

			t.Run("ShouldRefuseWalletWithoutPrefix", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				request := fixture.Request(t, store, nil)

				recorder := request.Fetch(t, http.MethodPost, contentTypeForm, url.Values{"wallet_metadata": {`{"client_id_prefixes_supported":["x509_hash"]}`}}.Encode())

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, request.LastErr, openid4vp.ErrWalletCapabilities)
			})

			t.Run("ShouldServeWalletWithPrefix", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				request := fixture.Request(t, store, nil)

				recorder := request.Fetch(t, http.MethodPost, contentTypeForm, url.Values{"wallet_metadata": {`{"client_id_prefixes_supported":["openid_federation"]}`}}.Encode())

				assert.Equal(t, http.StatusOK, recorder.Code)
				assert.NoError(t, request.LastErr)
			})
		})
	}
}

func TestHandleRequestObject_OpenIDFederationWalletEncryptionAlgorithm(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected int
	}{
		{name: "ShouldAcceptECDH", have: "ECDH-ES", expected: http.StatusOK},
		{name: "ShouldAcceptHPKE", have: "HPKE-9-KE", expected: http.StatusOK},
		{name: "ShouldRejectIntegratedEncryption", have: "HPKE-0", expected: http.StatusBadRequest},
		{name: "ShouldRejectRSA", have: "RSA-OAEP-256", expected: http.StatusBadRequest},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					request := newFederationVerifierFixture(t).Request(t, store, nil)

					recorder := request.Fetch(t, http.MethodPost, contentTypeForm, url.Values{"wallet_metadata": {`{"authorization_encryption_alg_values_supported":["` + tc.have + `"]}`}}.Encode())

					assert.Equal(t, tc.expected, recorder.Code, request.LastErr)
				})
			}
		})
	}
}

func TestHandleResponse_OpenIDFederation(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldDecryptWithStaticKey", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

				var body map[string]string

				require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))

				code := responseCode(t, body["redirect_uri"], "https://rp.example/cb?response_code=")
				record := response.Record(t)

				result, err := response.Complete(t, code)

				assert.NoError(t, response.LastErr)
				assert.Equal(t, http.StatusOK, recorder.Code)
				assert.Equal(t, openid4vp.StatusResponded, record.Status)
				assert.Nil(t, record.DecryptionKey)
				assert.Empty(t, record.Outcome.Rejected)
				assert.Len(t, record.Outcome.Presentations["pid"], 1)
				assert.NoError(t, err)
				assert.Len(t, result.Presentations["pid"], 1)
			})

			t.Run("ShouldRefuseUnknownKeyID", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				key := response.Key(func(key *jose.JSONWebKey) { key.KeyID = "enc-2" })

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), key, jose.A256GCM))

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldRefuseStateOfUnknownTransaction", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				payload := response.Payload(t)
				payload["state"] = "unknown"

				recorder := response.Post(t, response.Encrypted(t, payload, response.PublicKey, jose.A256GCM))

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldRejectStaticKeyForEphemeralTransaction", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				pki := newTestPKI(t)
				config := response.Request.Verifier.Config
				config.Identity = &federationIdentityProvider{identity: pki.Identity(openid4vp.PrefixX509Hash), keys: fixture.provider.keys}

				other := &openid4vp.Verifier{Config: config, Store: store}

				handle, err := other.NewTransaction(t.Context(), newTestParams())
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				require.NoError(t, store.SetVPTransactionRequested(t.Context(), record.IDSignature, "", testNow))

				payload := response.Payload(t)
				payload["state"] = record.State

				recorder := response.Post(t, response.Encrypted(t, payload, response.PublicKey, jose.A256GCM))

				rejected, err := store.GetVPTransaction(t.Context(), record.IDSignature)
				require.NoError(t, err)

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponseDecryptionForTest)
				assert.Equal(t, openid4vp.StatusResponded, rejected.Status)
				assert.NotEmpty(t, rejected.Outcome.Rejected)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldFailOnDecryptionKeyProviderError", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				fixture.provider.err = errors.New("key store unavailable")

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

				assert.Equal(t, http.StatusInternalServerError, recorder.Code)
				assert.ErrorContains(t, response.LastErr, "key store unavailable")
				assert.NotErrorIs(t, response.LastErr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldFailOnDecryptionKeyProviderErrorWhenKeyIDIsState", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				fixture.provider.err = errors.New("key store unavailable")

				key := response.Key(func(key *jose.JSONWebKey) { key.KeyID = response.Transaction.State })

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), key, jose.A256GCM))

				assert.Equal(t, http.StatusInternalServerError, recorder.Code)
				assert.ErrorContains(t, response.LastErr, "key store unavailable")
				assert.NotErrorIs(t, response.LastErr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldRefuseReplay", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				values := response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM)

				first := response.Post(t, values)
				firstErr := response.LastErr

				second := response.Post(t, values)

				record := response.Record(t)

				assert.Equal(t, http.StatusOK, first.Code)
				assert.NoError(t, firstErr)
				assert.Equal(t, http.StatusBadRequest, second.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponse)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrTransactionState)
				assert.Equal(t, openid4vp.StatusResponded, record.Status)
				assert.Empty(t, record.Outcome.Rejected)
			})

			t.Run("ShouldRejectKeyIDWhichIsState", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				key := response.Key(func(key *jose.JSONWebKey) { key.KeyID = response.Transaction.State })

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), key, jose.A256GCM))

				record := response.Record(t)

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponseDecryptionForTest)
				assert.Equal(t, openid4vp.StatusResponded, record.Status)
				assert.NotEmpty(t, record.Outcome.Rejected)
			})

			t.Run("ShouldRejectStaticKeyForUnencryptedTransaction", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				wallet := newTestWallet(t)

				request := newRequestFixture(t, store, func(config *openid4vp.Config) {
					*config = fixture.Config(nil)
					config.Anchors = wallet.Anchors()
					config.AllowUnencryptedResponse = true
				}, func(params *openid4vp.TransactionParams) {
					params.Query = newPIDQuery()
					params.ResponseMode = openid4vp.ResponseModeDirectPost
				})

				require.Equal(t, http.StatusOK, request.Fetch(t, http.MethodPost, contentTypeForm, "").Code, request.LastErr)

				record, err := store.GetVPTransaction(t.Context(), request.IDSignature)
				require.NoError(t, err)

				recorder, rerr := postFederationResponse(t, request.Verifier, staticKeyResponse(t, fixture.EncryptionKey(), map[string]any{"state": record.State, "error": "access_denied"}))

				rejected, err := store.GetVPTransaction(t.Context(), request.IDSignature)
				require.NoError(t, err)

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, rerr, openid4vp.ErrResponse)
				assert.ErrorContains(t, rerr, "the response does not use the response mode of the transaction")
				assert.Equal(t, openid4vp.StatusResponded, rejected.Status)
				assert.NotEmpty(t, rejected.Outcome.Rejected)
			})

			t.Run("ShouldRefuseStaticKeyForExpiredTransaction", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				response := fixture.Response(t, store, nil)

				response.Request.Verifier.Config.Clock = offsetClock{offset: 10 * time.Minute}

				recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, response.LastErr, openid4vp.ErrTransactionNotFound)
				assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
			})

			t.Run("ShouldRefuseStaticKeyForTransactionNotRequested", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				request := fixture.Request(t, store, nil)

				record, err := store.GetVPTransaction(t.Context(), request.IDSignature)
				require.NoError(t, err)

				recorder, rerr := postFederationResponse(t, request.Verifier, staticKeyResponse(t, fixture.EncryptionKey(), map[string]any{"state": record.State, "error": "access_denied"}))

				after, err := store.GetVPTransaction(t.Context(), request.IDSignature)
				require.NoError(t, err)

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, rerr, openid4vp.ErrTransactionState)
				assert.Equal(t, openid4vp.StatusCreated, after.Status)
			})

			t.Run("ShouldRefuseStaticKeyForDCAPITransaction", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)

				config := fixture.Config(nil)
				config.Origins = []string{"https://rp.example"}

				params := newTestDCAPIParams()
				params.Signed = true

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				handle, err := verifier.NewDCAPITransaction(t.Context(), params)
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				recorder, rerr := postFederationResponse(t, verifier, staticKeyResponse(t, fixture.EncryptionKey(), map[string]any{"state": record.State, "error": "access_denied"}))

				after, err := store.GetVPTransaction(t.Context(), record.IDSignature)
				require.NoError(t, err)

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.ErrorIs(t, rerr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, after.Status)
				assert.Nil(t, after.Outcome)
			})

			t.Run("ShouldAcceptEphemeralTransactionWithOptIn", func(t *testing.T) {
				response := newResponseFixture(t, store, func(config *openid4vp.Config) {
					config.AllowOpenIDFederation = true
				}, nil, true)

				code := response.Respond(t, response.Payload(t))

				result, err := response.Complete(t, code)

				assert.NoError(t, err)
				require.NotNil(t, result)
				assert.Len(t, result.Presentations["pid"], 1)
			})
		})
	}
}

func TestHandleResponse_OpenIDFederationDecryptionKey(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(key *jose.JSONWebKey) *jose.JSONWebKey
		err    string
	}{
		{name: "ShouldRefuseSigningKey", mutate: func(key *jose.JSONWebKey) *jose.JSONWebKey {
			key.Use = "sig"

			return key
		}, err: "not an ecdh-es or hpke encryption key"},
		{name: "ShouldRefuseKeyWrapAlgorithm", mutate: func(key *jose.JSONWebKey) *jose.JSONWebKey {
			key.Algorithm = "ECDH-ES+A128KW"

			return key
		}, err: "not an ecdh-es or hpke encryption key"},
		{name: "ShouldRefusePublicKey", mutate: func(key *jose.JSONWebKey) *jose.JSONWebKey {
			public := key.Public()

			return &public
		}, err: "not a private key with the kid of the response"},
		{name: "ShouldRefuseOtherKeyID", mutate: func(key *jose.JSONWebKey) *jose.JSONWebKey {
			key.KeyID = "enc-2"

			return key
		}, err: "not a private key with the kid of the response"},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newFederationVerifierFixture(t)
					response := fixture.Response(t, store, nil)

					key := *fixture.decryption
					fixture.provider.keys["enc-1"] = tc.mutate(&key)

					recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

					assert.Equal(t, http.StatusBadRequest, recorder.Code)
					assert.ErrorIs(t, response.LastErr, openid4vp.ErrResponse)
					assert.ErrorContains(t, response.LastErr, tc.err)
					assert.Equal(t, openid4vp.StatusRequested, response.Record(t).Status)
				})
			}
		})
	}
}

func TestHandleResponse_OpenIDFederationX25519(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			private, err := ecdh.X25519().GenerateKey(rand.Reader)
			require.NoError(t, err)

			fixture := newFederationVerifierFixture(t)
			fixture.decryption.Key = private

			response := fixture.Response(t, store, nil)
			recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

			assert.Equal(t, http.StatusOK, recorder.Code, response.LastErr)
			assert.NoError(t, response.LastErr)
			assert.NotEqual(t, openid4vp.StatusRequested, response.Record(t).Status)
		})
	}
}

func TestHandleResponse_OpenIDFederationHPKE(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			private, err := hpke.MLKEM768X25519().GenerateKey()
			require.NoError(t, err)

			fixture := newFederationVerifierFixture(t)
			fixture.decryption.Key, fixture.decryption.Algorithm = private, string(jose.HPKE_9_KE)

			response := fixture.Response(t, store, nil)
			recorder := response.Post(t, response.Encrypted(t, response.Payload(t), response.PublicKey, jose.A256GCM))

			assert.Equal(t, http.StatusOK, recorder.Code, response.LastErr)
			assert.NoError(t, response.LastErr)
			assert.NotEqual(t, openid4vp.StatusRequested, response.Record(t).Status)
		})
	}
}

func TestDCAPI_OpenIDFederation(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldRefuseWithoutOptIn", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				config := fixture.Config(nil)
				config.Origins = []string{"https://rp.example"}
				config.AllowOpenIDFederation = false

				params := newTestDCAPIParams()
				params.Signed = true

				handle, err := (&openid4vp.Verifier{Config: config, Store: store}).NewDCAPITransaction(t.Context(), params)

				assert.Nil(t, handle)
				assert.ErrorIs(t, err, openid4vp.ErrInvalidParams)
			})

			t.Run("ShouldSignAndDecryptWithStaticKey", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				wallet := newTestWallet(t)

				config := fixture.Config(nil)
				config.Origins = []string{"https://rp.example"}
				config.Anchors = wallet.Anchors()

				params := newTestDCAPIParams()
				params.Signed = true

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				handle, err := verifier.NewDCAPITransaction(t.Context(), params)
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				var data map[string]string

				require.NoError(t, json.Unmarshal(handle.Data, &data))

				header, claims := fixture.Decode(t, data["request"])

				dcAPI := &dcAPIFixture{Wallet: wallet, Verifier: verifier, Store: store, Handle: handle, Transaction: record, PublicKey: fixture.EncryptionKey()}

				result, cerr := dcAPI.Complete(t, dcAPI.ValidData(t))

				assert.Equal(t, openid4vp.ProtocolSigned, handle.Protocol)
				assert.Equal(t, "sig-1", header["kid"])
				assert.Contains(t, header, "trust_chain")
				assert.NotContains(t, header, "x5c")
				assert.Equal(t, "openid_federation:"+testFederationVerifier, claims["client_id"])
				assert.Equal(t, []any{"https://rp.example"}, claims["expected_origins"])
				assert.NotContains(t, claims, "client_metadata")
				assert.Nil(t, record.DecryptionKey)
				assert.NoError(t, cerr)
				require.NotNil(t, result)
				assert.Len(t, result.Presentations["pid"], 1)
			})

			t.Run("ShouldFailOnDecryptionKeyProviderError", func(t *testing.T) {
				fixture := newFederationVerifierFixture(t)
				wallet := newTestWallet(t)

				config := fixture.Config(nil)
				config.Origins = []string{"https://rp.example"}
				config.Anchors = wallet.Anchors()

				params := newTestDCAPIParams()
				params.Signed = true

				verifier := &openid4vp.Verifier{Config: config, Store: store}

				handle, err := verifier.NewDCAPITransaction(t.Context(), params)
				require.NoError(t, err)

				record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
				require.NoError(t, err)

				dcAPI := &dcAPIFixture{Wallet: wallet, Verifier: verifier, Store: store, Handle: handle, Transaction: record, PublicKey: fixture.EncryptionKey()}

				fixture.provider.err = errors.New("key store unavailable")

				result, cerr := dcAPI.Complete(t, dcAPI.ValidData(t))

				after := dcAPI.Record(t)

				assert.Nil(t, result)
				assert.ErrorContains(t, cerr, "key store unavailable")
				assert.NotErrorIs(t, cerr, openid4vp.ErrResponse)
				assert.Equal(t, openid4vp.StatusRequested, after.Status)
				assert.Nil(t, after.Outcome)
			})
		})
	}
}

func TestConfig_VerifierMetadata(t *testing.T) {
	fixture := newFederationVerifierFixture(t)
	config := fixture.Config(nil)

	metadata, err := config.VerifierMetadata(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*fixture.identity.Key, *fixture.decryption}})
	require.NoError(t, err)

	raw, err := json.Marshal(metadata)
	require.NoError(t, err)

	var decoded struct {
		VPFormats map[string]map[string][]string `json:"vp_formats_supported"`
		Enc       []string                       `json:"encrypted_response_enc_values_supported"`
		JWKS      jose.JSONWebKeySet             `json:"jwks"`
	}

	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Len(t, decoded.JWKS.Keys, 2)

	_, invalid := config.VerifierMetadata(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: []byte("0123456789abcdef"), KeyID: "hmac"}}})

	assert.Equal(t, map[string][]string{"sd-jwt_alg_values": {"ES256"}, "kb-jwt_alg_values": {"ES256"}}, decoded.VPFormats["dc+sd-jwt"])
	assert.Equal(t, []string{"A128GCM", "A256GCM"}, decoded.Enc)
	assert.True(t, decoded.JWKS.Keys[0].IsPublic())
	assert.True(t, decoded.JWKS.Keys[1].IsPublic())
	assert.Equal(t, "sig-1", decoded.JWKS.Keys[0].KeyID)
	assert.Equal(t, "enc-1", decoded.JWKS.Keys[1].KeyID)
	assert.NotContains(t, string(raw), `"d":`)
	assert.ErrorIs(t, invalid, openid4vp.ErrInvalidConfig)
}

func TestConfig_VerifierMetadataKeys(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(signing, encryption *jose.JSONWebKey)
		err    string
	}{
		{name: "ShouldAccept"},
		{name: "ShouldRefuseDuplicateKeyID", mutate: func(signing, encryption *jose.JSONWebKey) {
			encryption.KeyID = signing.KeyID
		}, err: "a verifier metadata key id is not unique"},
		{name: "ShouldRefuseKeyWithoutUse", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Use = ""
		}, err: "a verifier metadata key has no use of sig or enc"},
		{name: "ShouldRefuseKeyWithOtherUse", mutate: func(signing, _ *jose.JSONWebKey) {
			signing.Use = "other"
		}, err: "a verifier metadata key has no use of sig or enc"},
		{name: "ShouldRefuseKeyWithoutAlgorithm", mutate: func(signing, _ *jose.JSONWebKey) {
			signing.Algorithm = ""
		}, err: "a verifier metadata key has no alg"},
		{name: "ShouldRefuseEncryptionKeyWithOtherAlgorithm", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Algorithm = "ECDH-ES+A256KW"
		}, err: "a verifier metadata encryption key has an alg other than ECDH-ES or an HPKE key encryption algorithm"},
		{name: "ShouldRefuseRSAEncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Key = gen.MustRSAKey().Public()
		}, err: "a verifier metadata encryption key is not a key of its alg"},
		{name: "ShouldRefuseEd25519EncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			public, _, _ := ed25519.GenerateKey(nil)

			encryption.Key = public
		}, err: "a verifier metadata encryption key is not a key of its alg"},
		{name: "ShouldAcceptP256EncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Key = gen.MustES256Key().Public()
		}},
		{name: "ShouldAcceptX25519EncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			private, _ := ecdh.X25519().GenerateKey(rand.Reader)

			encryption.Key = private.PublicKey()
		}},
		{name: "ShouldAcceptHPKEEncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Algorithm = string(jose.HPKE_0_KE)
		}},
		{name: "ShouldRefuseHPKEEncryptionKeyOfAnotherCurve", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Algorithm = string(jose.HPKE_1_KE)
		}, err: "a verifier metadata encryption key is not a key of its alg"},
		{name: "ShouldAcceptPostQuantumEncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			private, _ := hpke.MLKEM768X25519().GenerateKey()

			encryption.Key, encryption.Algorithm = private.PublicKey(), string(jose.HPKE_9_KE)
		}},
		{name: "ShouldRefuseIntegratedEncryptionKey", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.Algorithm = string(jose.HPKE_0)
		}, err: "a verifier metadata encryption key has an alg other than ECDH-ES or an HPKE key encryption algorithm"},
		{name: "ShouldAcceptRSASigningKey", mutate: func(signing, _ *jose.JSONWebKey) {
			signing.Key, signing.Algorithm = gen.MustRSAKey().Public(), "PS256"
		}},
		{name: "ShouldRefuseEncryptionKeyIDOfMoreThan128Bytes", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.KeyID = strings.Repeat("a", 129)
		}, err: "a verifier metadata encryption key has a key id of more than 128 bytes"},
		{name: "ShouldAcceptEncryptionKeyIDOf128Bytes", mutate: func(_, encryption *jose.JSONWebKey) {
			encryption.KeyID = strings.Repeat("a", 128)
		}},
		{name: "ShouldAcceptSigningKeyIDOfMoreThan128Bytes", mutate: func(signing, _ *jose.JSONWebKey) {
			signing.KeyID = strings.Repeat("a", 129)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFederationVerifierFixture(t)
			config := fixture.Config(nil)

			signing, encryption := *fixture.identity.Key, *fixture.decryption

			if tc.mutate != nil {
				tc.mutate(&signing, &encryption)
			}

			metadata, err := config.VerifierMetadata(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{signing, encryption}})

			if tc.err == "" {
				assert.NoError(t, err)
				assert.NotNil(t, metadata)
			} else {
				assert.Nil(t, metadata)
				assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

type federationIdentityProvider struct {
	identity *openid4vp.ClientIdentity
	keys     map[string]*jose.JSONWebKey
	err      error
}

func (p *federationIdentityProvider) GetVerifierIdentity(_ context.Context) (*openid4vp.ClientIdentity, error) {
	return p.identity, nil
}

func (p *federationIdentityProvider) GetResponseDecryptionKey(_ context.Context, kid string) (*jose.JSONWebKey, error) {
	if p.err != nil {
		return nil, p.err
	}

	return p.keys[kid], nil
}

type federationVerifierFixture struct {
	t          *testing.T
	federation *federationtest.Federation
	identity   *openid4vp.ClientIdentity
	provider   *federationIdentityProvider
	signing    *ecdsa.PrivateKey
	decryption *jose.JSONWebKey
	chain      []string
}

func newFederationVerifierFixture(t *testing.T) *federationVerifierFixture {
	t.Helper()

	f := federationtest.New(t)
	f.SetNow(testNow)

	f.AddEntity(testFederationAnchor)

	chain := f.AddEntity(testFederationVerifier, testFederationAnchor).Chain(testFederationAnchor)
	signing := newTestKey(t)
	decryption := &jose.JSONWebKey{Key: newTestKey(t), KeyID: "enc-1", Algorithm: "ECDH-ES", Use: "enc"}

	identity := &openid4vp.ClientIdentity{
		Prefix:     openid4vp.PrefixOpenIDFederation,
		EntityID:   testFederationVerifier,
		Key:        &jose.JSONWebKey{Key: signing, KeyID: "sig-1", Algorithm: string(jose.ES256), Use: "sig"},
		TrustChain: chain,
	}

	return &federationVerifierFixture{
		federation: f,
		identity:   identity,
		provider:   &federationIdentityProvider{identity: identity, keys: map[string]*jose.JSONWebKey{"enc-1": decryption}},
		signing:    signing,
		decryption: decryption,
		chain:      chain,
	}
}

func (f *federationVerifierFixture) deepTrustChain(identity *openid4vp.ClientIdentity, intermediates int, anchorConfiguration bool) {
	f.t.Helper()

	superior := testFederationAnchor

	for i := range intermediates {
		id := fmt.Sprintf("https://intermediate-%02d.example.com", i)
		f.federation.AddEntity(id, superior)
		superior = id
	}

	const subject = "https://deep-verifier.example.com"

	chain := f.federation.AddEntity(subject, superior).Chain(testFederationAnchor)
	require.Len(f.t, chain, intermediates+3)

	if !anchorConfiguration {
		chain = chain[:len(chain)-1]
	}

	identity.EntityID = subject
	identity.TrustChain = chain
}

func (f *federationVerifierFixture) Config(mutate func(config *openid4vp.Config)) openid4vp.Config {
	config := newTestConfig(f.identity)
	config.Identity = f.provider
	config.AllowOpenIDFederation = true

	if mutate != nil {
		mutate(&config)
	}

	return config
}

func (f *federationVerifierFixture) EncryptionKey() *jose.JSONWebKey {
	public := f.decryption.Public()

	return &public
}

func (f *federationVerifierFixture) Request(t *testing.T, store openid4vp.Storage, mutate func(config *openid4vp.Config)) *requestFixture {
	t.Helper()

	return newRequestFixture(t, store, func(config *openid4vp.Config) {
		*config = f.Config(mutate)
	}, nil)
}

func (f *federationVerifierFixture) Response(t *testing.T, store openid4vp.Storage, mutate func(config *openid4vp.Config)) *responseFixture {
	t.Helper()

	wallet := newTestWallet(t)

	request := newRequestFixture(t, store, func(config *openid4vp.Config) {
		*config = f.Config(mutate)
		config.Anchors = wallet.Anchors()
	}, func(params *openid4vp.TransactionParams) {
		params.Query = newPIDQuery()
	})

	recorder := request.Fetch(t, http.MethodPost, contentTypeForm, "")
	require.Equal(t, http.StatusOK, recorder.Code, request.LastErr)

	fixture := &responseFixture{Request: request, Wallet: wallet, Store: store, PublicKey: f.EncryptionKey()}
	fixture.Transaction = fixture.Record(t)

	return fixture
}

func (f *federationVerifierFixture) Decode(t *testing.T, token string) (header, claims map[string]any) {
	t.Helper()

	signature, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)

	payload, err := signature.Verify(f.signing.Public())
	require.NoError(t, err)

	rawHeader, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(rawHeader, &header))
	require.NoError(t, json.Unmarshal(payload, &claims))

	return header, claims
}

func staticKeyResponse(t *testing.T, key *jose.JSONWebKey, payload map[string]any) url.Values {
	t.Helper()

	plaintext, err := json.Marshal(payload)
	require.NoError(t, err)

	token, err := jwt.EncryptCompactJWK(plaintext, key, jose.A256GCM)
	require.NoError(t, err)

	return url.Values{"response": {token}}
}

func postFederationResponse(t *testing.T, verifier *openid4vp.Verifier, values url.Values) (*httptest.ResponseRecorder, error) {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://rp.example/response", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", contentTypeForm)

	recorder := httptest.NewRecorder()

	err := verifier.HandleResponse(recorder, request)

	return recorder, err
}
