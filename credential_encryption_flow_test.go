// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestEncryptionRoundTrip(t *testing.T) {
	testCases := []struct {
		name           string
		enc            jose.ContentEncryption
		server, wallet jose.JSONWebKey
	}{
		{"A128GCM", jose.A128GCM, testEncryptionKey(t, "enc-1", jose.ECDH_ES), testEncryptionWalletKey(t, "wallet-1")},
		{"A256GCM", jose.A256GCM, testEncryptionKey(t, "enc-1", jose.ECDH_ES), testEncryptionWalletKey(t, "wallet-1")},
		{"X25519", jose.A256GCM, testEncryptionX25519Key(t, "enc-1"), testEncryptionX25519Key(t, "wallet-1")},
		{"HPKE", jose.A256GCM, testEncryptionKey(t, "enc-1", jose.HPKE_0_KE), testEncryptionKey(t, "wallet-1", jose.HPKE_0_KE)},
		{"PostQuantumHPKE", jose.A256GCM, testEncryptionPostQuantumKey(t, "enc-1"), testEncryptionPostQuantumKey(t, "wallet-1")},
	}

	for _, tc := range testCases {
		for _, sc := range grantManagementAPIStores {
			t.Run(tc.name+"/"+sc.name, func(t *testing.T) {
				h := newCredentialHarness(t, sc.new, false)
				h.config.CredentialIssuer.Encryption = &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{tc.server}, AlgValues: []jose.KeyAlgorithm{jose.KeyAlgorithm(tc.server.Algorithm)}}

				server, wallet, enc := tc.server, tc.wallet, tc.enc

				token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

				holder := newCredentialHolderKey(t)

				rw := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
					CredentialMemberConfigurationID:  "pid",
					"proofs":                         map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
					"credential_response_encryption": testEncryptionMember(t, wallet, string(enc)),
				}))

				header, body := testEncryptionDecrypt(t, rw, wallet)

				items, ok := body["credentials"].([]any)
				require.True(t, ok)
				require.Len(t, items, 1)

				credential, ok := items[0].(map[string]any)["credential"].(string)
				require.True(t, ok)

				verified := h.verify(credential, holder)

				assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
				assert.Equal(t, consts.ContentTypeApplicationJWT, rw.Header().Get(consts.HeaderContentType))
				assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
				assert.Equal(t, "wallet-1", header.KeyID)
				assert.Equal(t, wallet.Algorithm, header.Algorithm)
				assert.Equal(t, string(enc), header.ExtraHeaders["enc"])
				assert.Equal(t, "Arthur", verified.Payload["given_name"])
				assert.Len(t, h.datasets.calls, 1)
			})
		}
	}
}

func TestEncryptionRoundTripWithoutKeyID(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWithKeyID(testEncryptionWalletKey(t, "wallet-1"), "")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			rw := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			object, err := jose.ParseEncryptedCompact(rw.Body.String(), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM})
			require.NoError(t, err, rw.Body.String())

			plaintext, err := object.Decrypt(wallet.Key)
			require.NoError(t, err)

			body := map[string]any{}

			require.NoError(t, json.Unmarshal(plaintext, &body))

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJWT, rw.Header().Get(consts.HeaderContentType))
			assert.Empty(t, object.Header.KeyID)
			assert.Equal(t, string(jose.ECDH_ES), object.Header.Algorithm)
			assert.Len(t, body["credentials"], 1)
		})
	}
}

func TestEncryptionDeferredFailureKeepsTheTransaction(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _, _ := newNotificationHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			datasets, ok := h.config.CredentialIssuer.Datasets.(*testDeferredCredentialDatasets)
			require.True(t, ok)

			datasets.pending[0] = ErrCredentialIssuancePending

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			_, deferredBody := testEncryptionDecrypt(t, deferred, wallet)

			id, ok := deferredBody["transaction_id"].(string)
			require.True(t, ok)

			datasets.deferred = nil

			poll := map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}

			request, err := h.provider.NewDeferredCredentialRequest(h.ctx, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, poll), h.session())
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			request.ResponseEncryption = &CredentialResponseEncryption{JWK: request.ResponseEncryption.JWK, Enc: "A999GCM"}

			failed, errFailed := h.provider.NewDeferredCredentialResponse(h.ctx, request)

			transactions, notifications := len(h.memory.DeferredCredentials), len(h.memory.CredentialNotifications)

			ready := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, poll))

			_, readyBody := testEncryptionDecrypt(t, ready, wallet)

			assert.Nil(t, failed)
			assert.Equal(t, "server_error", ErrorToRFC6749Error(errFailed).ErrorField)
			assert.Equal(t, 1, transactions)
			assert.Zero(t, notifications)
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, readyBody["credentials"], 1)
			assert.NotEmpty(t, readyBody["notification_id"])
			assert.Empty(t, h.memory.DeferredCredentials)
			assert.Len(t, h.memory.CredentialNotifications, 1)
		})
	}
}

func TestEncryptionDeferred(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			first := testEncryptionWalletKey(t, "wallet-1")
			second := testEncryptionWalletKey(t, "wallet-2")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, first, "A128GCM"),
			}))

			deferredHeader, deferredBody := testEncryptionDecrypt(t, deferred, first)

			id, ok := deferredBody["transaction_id"].(string)
			require.True(t, ok)

			plain := testDeferredPoll(h, token, id)

			pending := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A256GCM, map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, second, "A256GCM"),
			}))

			pendingHeader, pendingBody := testEncryptionDecrypt(t, pending, second)

			datasets.deferred = nil

			ready := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, second, "A256GCM"),
			}))

			readyHeader, readyBody := testEncryptionDecrypt(t, ready, second)

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJWT, deferred.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, deferred.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "wallet-1", deferredHeader.KeyID)
			assert.Equal(t, float64(5), deferredBody["interval"])
			assert.Equal(t, http.StatusAccepted, plain.Code, plain.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, plain.Header().Get(consts.HeaderContentType))
			assert.Equal(t, id, credentialResponseBody(t, plain)["transaction_id"])
			assert.Equal(t, http.StatusAccepted, pending.Code, pending.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJWT, pending.Header().Get(consts.HeaderContentType))
			assert.Equal(t, "wallet-2", pendingHeader.KeyID)
			assert.Equal(t, "A256GCM", pendingHeader.ExtraHeaders["enc"])
			assert.Equal(t, id, pendingBody["transaction_id"])
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJWT, ready.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, ready.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "wallet-2", readyHeader.KeyID)
			assert.Len(t, readyBody["credentials"], 1)
		})
	}
}

func TestEncryptionPlaintextWithResponseEncryption(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _, _ := newDeferredHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{CredentialMemberConfigurationID: "plain"}))

			id := testDeferredTransactionID(t, deferred)

			credential := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}), ""))

			poll := testDeferredSend(h, h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}), ""))

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, deferred.Header().Get(consts.HeaderContentType))
			assert.Equal(t, http.StatusBadRequest, credential.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, credential))
			assert.Contains(t, credentialResponseBody(t, credential)["error_description"], "A request with 'credential_response_encryption' must be encrypted.")
			assert.Equal(t, http.StatusBadRequest, poll.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, poll))
			assert.Contains(t, credentialResponseBody(t, poll)["error_description"], "A request with 'credential_response_encryption' must be encrypted.")
			assert.Len(t, h.datasets.calls, 1)
		})
	}
}

func TestEncryptionRequestRequired(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _, _ := newDeferredHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)

			h.config.CredentialIssuer.Encryption.RequestRequired = true

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			plain := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			deferred := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{CredentialMemberConfigurationID: "plain"}))

			poll := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

			assert.Equal(t, http.StatusBadRequest, plain.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, plain))
			assert.Contains(t, credentialResponseBody(t, plain)["error_description"], "The request must be encrypted.")
			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, deferred.Header().Get(consts.HeaderContentType))
			assert.Equal(t, http.StatusBadRequest, poll.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, poll))
			assert.Len(t, h.datasets.calls, 1)
		})
	}
}

func TestEncryptionResponseRequiredDeferred(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			h.config.CredentialIssuer.Encryption.ResponseRequired = true

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			missing := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{CredentialMemberConfigurationID: "plain"}))

			deferred := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			_, body := testEncryptionDecrypt(t, deferred, wallet)

			id, ok := body["transaction_id"].(string)
			require.True(t, ok)

			datasets.deferred = nil

			poll := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, map[string]any{"transaction_id": id}))

			ready := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			_, readyBody := testEncryptionDecrypt(t, ready, wallet)

			assert.Equal(t, http.StatusBadRequest, missing.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, missing))
			assert.Contains(t, credentialResponseBody(t, missing)["error_description"], "The 'credential_response_encryption' parameter is required.")
			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, http.StatusBadRequest, poll.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, poll))
			assert.Contains(t, credentialResponseBody(t, poll)["error_description"], "The 'credential_response_encryption' parameter is required.")
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, readyBody["credentials"], 1)
			assert.Len(t, datasets.deferredCalls, 1)
		})
	}
}

func TestEncryptionWalletKeyRules(t *testing.T) {
	wallet := testEncryptionWalletKey(t, "wallet-1")

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	rsaSmall := testEncryptionRSAKey(t, "wallet-rsa", 1024)
	rsaKey := testEncryptionRSAKey(t, "wallet-rsa", 2048)

	hybrid := testEncryptionPostQuantumKey(t, "wallet-pq").Key.(hpke.PrivateKey).PublicKey().Bytes()

	copy(hybrid[len(hybrid)-32:], make([]byte, 32))

	testCases := []struct {
		name   string
		member any
		algs   []jose.KeyAlgorithm
		debug  string
	}{
		{name: "ShouldRefusePrivateKey", member: map[string]any{"jwk": testEncryptionJWKMap(t, wallet), "enc": "A128GCM"}, debug: "the 'jwk' member carries the private member 'd'"},
		{name: "ShouldRefuseMissingAlgorithm", member: map[string]any{"jwk": testEncryptionJWKMap(t, testEncryptionWithAlgorithm(wallet.Public(), "")), "enc": "A128GCM"}, debug: "the 'jwk' member has no 'alg'"},
		{name: "ShouldRefuseAlgorithmNotListed", member: map[string]any{"jwk": testEncryptionJWKMap(t, testEncryptionWithAlgorithm(wallet.Public(), string(jose.ECDH_ES_A128KW))), "enc": "A128GCM"}, debug: "the 'jwk' member 'alg' 'ECDH-ES+A128KW' is not supported"},
		{name: "ShouldRefuseRSA15", member: map[string]any{"jwk": testEncryptionJWKMap(t, testEncryptionWithAlgorithm(rsaKey.Public(), string(jose.RSA1_5))), "enc": "A128GCM"}, debug: "the 'jwk' member 'alg' 'RSA1_5' is not supported"},
		{name: "ShouldRefuseWrongCurve", member: map[string]any{"jwk": testEncryptionJWKMap(t, jose.JSONWebKey{Key: &p384.PublicKey, KeyID: "p384", Algorithm: string(jose.ECDH_ES)}), "enc": "A128GCM"}, debug: "the 'jwk' member is not suitable for the 'alg' 'ECDH-ES'"},
		{name: "ShouldRefuseX25519KeyOfSmallOrder", member: map[string]any{"jwk": map[string]any{"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "alg": "ECDH-ES"}, "enc": "A128GCM"}, debug: "the 'jwk' member is not suitable for the 'alg' 'ECDH-ES'"},
		{name: "ShouldRefuseHPKEX25519KeyOfSmallOrder", member: map[string]any{"jwk": map[string]any{"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "alg": "HPKE-3-KE"}, "enc": "A128GCM"}, algs: []jose.KeyAlgorithm{jose.ECDH_ES, jose.HPKE_3_KE}, debug: "the 'jwk' member is not suitable for the 'alg' 'HPKE-3-KE'"},
		{name: "ShouldRefusePostQuantumKeyWithX25519PartOfSmallOrder", member: map[string]any{"jwk": map[string]any{"kty": "AKP", "pub": base64.RawURLEncoding.EncodeToString(hybrid), "alg": "HPKE-9-KE"}, "enc": "A128GCM"}, algs: []jose.KeyAlgorithm{jose.ECDH_ES, jose.HPKE_9_KE}, debug: "the 'jwk' member is not suitable for the 'alg' 'HPKE-9-KE'"},
		{name: "ShouldRefuseRSAForECDH", member: map[string]any{"jwk": testEncryptionJWKMap(t, testEncryptionWithAlgorithm(rsaKey.Public(), string(jose.ECDH_ES))), "enc": "A128GCM"}, debug: "the 'jwk' member is not suitable for the 'alg' 'ECDH-ES'"},
		{name: "ShouldRefuseSmallRSA", member: map[string]any{"jwk": testEncryptionJWKMap(t, rsaSmall.Public()), "enc": "A128GCM"}, algs: []jose.KeyAlgorithm{jose.ECDH_ES, jose.RSA_OAEP_256}, debug: "the 'jwk' member is not a valid JWK"},
		{name: "ShouldRefuseSymmetricKey", member: map[string]any{"jwk": map[string]any{"kty": "oct", "k": "AAAAAAAAAAAAAAAAAAAAAA", "kid": "sym", "alg": "ECDH-ES"}, "enc": "A128GCM"}, debug: "the 'jwk' member carries the private member 'k'"},
		{name: "ShouldRefuseSigningUse", member: map[string]any{"jwk": testEncryptionJWKMap(t, testEncryptionWithUse(wallet.Public(), "sig")), "enc": "A128GCM"}, debug: "the 'jwk' member has the 'use' 'sig' which is not 'enc'"},
		{name: "ShouldRefuseContentEncryptionNotListed", member: map[string]any{"jwk": testEncryptionJWKMap(t, wallet.Public()), "enc": "A128CBC-HS256"}, debug: "the 'enc' member 'A128CBC-HS256' is not supported"},
		{name: "ShouldRefuseMissingContentEncryption", member: map[string]any{"jwk": testEncryptionJWKMap(t, wallet.Public())}, debug: "the 'enc' member must be a string"},
		{name: "ShouldRefuseNonStringContentEncryption", member: map[string]any{"jwk": testEncryptionJWKMap(t, wallet.Public()), "enc": 1}, debug: "the 'enc' member must be a string"},
		{name: "ShouldRefuseCompression", member: map[string]any{"jwk": testEncryptionJWKMap(t, wallet.Public()), "enc": "A128GCM", "zip": "DEF"}, debug: "the 'zip' member is not supported"},
		{name: "ShouldRefuseMissingKey", member: map[string]any{"enc": "A128GCM"}, debug: "the 'jwk' member is required"},
		{name: "ShouldRefuseNonObjectKey", member: map[string]any{"jwk": "key", "enc": "A128GCM"}, debug: "the 'jwk' member is not a JSON object without repeated members"},
		{name: "ShouldRefuseMalformedKey", member: map[string]any{"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "bad", "alg": "ECDH-ES"}, "enc": "A128GCM"}, debug: "the 'jwk' member is not a valid JWK"},
		{name: "ShouldRefuseNonObject", member: "value", debug: "the parameter is not a JSON object without repeated members"},
	}

	for _, tc := range testCases {
		for _, sc := range grantManagementAPIStores {
			t.Run(tc.name+"/"+sc.name, func(t *testing.T) {
				h := newCredentialHarness(t, sc.new, false)
				server := testEncryptionEnable(t, h)

				h.config.SendDebugMessagesToClients = true

				if tc.algs != nil {
					h.config.CredentialIssuer.Encryption.AlgValues = tc.algs
				}

				token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

				rw := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
					CredentialMemberConfigurationID:  "plain",
					"credential_response_encryption": tc.member,
				}))

				assert.Equal(t, http.StatusBadRequest, rw.Code, rw.Body.String())
				assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
				assert.Equal(t, "invalid_encryption_parameters", credentialError(t, rw))
				assert.Contains(t, credentialResponseBody(t, rw)["error_description"], "The 'credential_response_encryption' parameter is invalid.")
				assert.Contains(t, credentialResponseBody(t, rw)["error_description"], tc.debug)
				assert.Empty(t, h.datasets.calls)
			})
		}
	}
}

func TestEncryptionRequestDecryptionFailures(t *testing.T) {
	server := testEncryptionKey(t, "enc-1", jose.ECDH_ES)
	other := testEncryptionKey(t, "enc-2", jose.ECDH_ES)
	wrapped := testEncryptionWithAlgorithm(server, string(jose.ECDH_ES_A128KW))

	testCases := []struct {
		name  string
		key   jose.JSONWebKey
		enc   jose.ContentEncryption
		body  string
		debug string
	}{
		{name: "ShouldRefuseUnknownKeyID", key: other, debug: "the JWE 'kid' 'enc-2' matches no decryption key"},
		{name: "ShouldRefuseAlgorithmMismatch", key: wrapped, debug: "the JWE 'alg' 'ECDH-ES+A128KW' is not the 'alg' 'ECDH-ES' of the decryption key 'enc-1'"},
		{name: "ShouldRefuseContentEncryptionNotListed", key: server, enc: jose.A192GCM, debug: "unexpected content encryption algorithm"},
		{name: "ShouldRefuseMalformed", body: "a.b.c.d.e", debug: "the JWE could not be parsed"},
		{name: "ShouldRefuseJSON", body: `{"credential_configuration_id":"plain"}`, debug: "the JWE could not be parsed"},
	}

	for _, tc := range testCases {
		for _, sc := range grantManagementAPIStores {
			t.Run(tc.name+"/"+sc.name, func(t *testing.T) {
				h := newCredentialHarness(t, sc.new, false)

				h.config.SendDebugMessagesToClients = true
				h.config.CredentialIssuer.Encryption = &CredentialEncryptionConfig{
					Keys:      []jose.JSONWebKey{server},
					AlgValues: []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW},
				}

				token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

				var r *http.Request

				if tc.body != "" {
					r = testEncryptionRawRequest(h, testCredentialEndpoint, token, tc.body)
				} else {
					enc := tc.enc
					if enc == "" {
						enc = jose.A128GCM
					}

					r = testEncryptionRequest(h, testCredentialEndpoint, token, tc.key, enc, map[string]any{CredentialMemberConfigurationID: "plain"})
				}

				rw := h.send(r)

				assert.Equal(t, http.StatusBadRequest, rw.Code, rw.Body.String())
				assert.Equal(t, "invalid_encryption_parameters", credentialError(t, rw))
				assert.Contains(t, credentialResponseBody(t, rw)["error_description"], "The encrypted request could not be decrypted.")
				assert.Contains(t, credentialResponseBody(t, rw)["error_description"], tc.debug)
				assert.Empty(t, h.datasets.calls)
			})
		}
	}
}

func TestEncryptionNotConfigured(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _, _ := newDeferredHarness(t, sc.new, false)
			server := testEncryptionKey(t, "enc-1", jose.ECDH_ES)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			jwe := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{CredentialMemberConfigurationID: "plain"}))

			member := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}), ""))

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			id := testDeferredTransactionID(t, deferred)

			jwePoll := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, map[string]any{"transaction_id": id}))

			memberPoll := testDeferredSend(h, h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{
				"transaction_id":                 id,
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}), ""))

			assert.Equal(t, http.StatusBadRequest, jwe.Code)
			assert.Equal(t, "invalid_credential_request", credentialError(t, jwe))
			assert.Contains(t, credentialResponseBody(t, jwe)["error_description"], "The Credential Request must have the media type 'application/json'.")
			assert.Equal(t, http.StatusBadRequest, member.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, member))
			assert.Contains(t, credentialResponseBody(t, member)["error_description"], "Credential Response encryption is not supported.")
			assert.Equal(t, http.StatusBadRequest, jwePoll.Code)
			assert.Equal(t, "invalid_credential_request", credentialError(t, jwePoll))
			assert.Equal(t, http.StatusBadRequest, memberPoll.Code)
			assert.Equal(t, "invalid_encryption_parameters", credentialError(t, memberPoll))
			assert.Contains(t, credentialResponseBody(t, memberPoll)["error_description"], "Credential Response encryption is not supported.")
		})
	}
}

func TestEncryptionErrorsPlain(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _, _ := newNotificationHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			h.datasets.err = errors.New("denied")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			denied := h.send(testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			unknown := testDeferredSend(h, testEncryptionRequest(h, testDeferredEndpoint, token, server, jose.A128GCM, map[string]any{
				"transaction_id":                 "unknown",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			}))

			notification := testNotificationSendRequest(h, testEncryptionRequest(h, testNotificationEndpoint, token, server, jose.A128GCM, map[string]any{
				"notification_id": "unknown",
				"event":           "credential_accepted",
			}))

			assert.Equal(t, http.StatusBadRequest, denied.Code, denied.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, denied.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, denied.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "credential_request_denied", credentialError(t, denied))
			assert.Equal(t, http.StatusBadRequest, unknown.Code, unknown.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, unknown.Header().Get(consts.HeaderContentType))
			assert.Equal(t, "invalid_transaction_id", credentialError(t, unknown))
			assert.Equal(t, http.StatusBadRequest, notification.Code, notification.Body.String())
			assert.Equal(t, consts.ContentTypeApplicationJSON, notification.Header().Get(consts.HeaderContentType))
			assert.Equal(t, "invalid_notification_request", credentialError(t, notification))
		})
	}
}

func TestEncryptionWriterFailsClosed(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)
			server := testEncryptionEnable(t, h)
			wallet := testEncryptionWalletKey(t, "wallet-1")

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			r := testEncryptionRequest(h, testCredentialEndpoint, token, server, jose.A128GCM, map[string]any{
				CredentialMemberConfigurationID:  "plain",
				"credential_response_encryption": testEncryptionMember(t, wallet, "A128GCM"),
			})

			request, err := h.provider.NewCredentialRequest(h.ctx, r, h.session())
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			response, err := h.provider.NewCredentialResponse(h.ctx, request)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			hidden := httptest.NewRecorder()
			h.provider.WriteCredentialResponse(h.ctx, hidden, r, &testEncryptionHiddenRequester{CredentialRequester: request}, response)

			deferred := httptest.NewRecorder()
			h.provider.WriteDeferredCredentialResponse(h.ctx, deferred, r, nil, response)

			concrete, ok := request.(*CredentialRequest)
			require.True(t, ok)

			concrete.ResponseEncryption = &CredentialResponseEncryption{JWK: concrete.ResponseEncryption.JWK, Enc: "A999GCM"}

			failed := httptest.NewRecorder()
			h.provider.WriteCredentialResponse(h.ctx, failed, r, request, response)

			assert.Equal(t, http.StatusInternalServerError, hidden.Code)
			assert.Equal(t, consts.ContentTypeApplicationJSON, hidden.Header().Get(consts.HeaderContentType))
			assert.Equal(t, "server_error", credentialError(t, hidden))
			assert.NotContains(t, credentialResponseBody(t, hidden), "credentials")
			assert.Equal(t, http.StatusInternalServerError, deferred.Code)
			assert.Equal(t, "server_error", credentialError(t, deferred))
			assert.NotContains(t, credentialResponseBody(t, deferred), "credentials")
			assert.Equal(t, http.StatusInternalServerError, failed.Code)
			assert.Equal(t, consts.ContentTypeApplicationJSON, failed.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, failed.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "server_error", credentialError(t, failed))
			assert.NotContains(t, credentialResponseBody(t, failed), "credentials")
		})
	}
}

type testEncryptionHiddenRequester struct {
	CredentialRequester
}

func testEncryptionEnable(t *testing.T, h *credentialHarness) jose.JSONWebKey {
	t.Helper()

	server := testEncryptionKey(t, "enc-1", jose.ECDH_ES)

	h.config.CredentialIssuer.Encryption = &CredentialEncryptionConfig{Keys: []jose.JSONWebKey{server}}

	return server
}

func testEncryptionWalletKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()

	return testEncryptionKey(t, kid, jose.ECDH_ES)
}

func testEncryptionJWKMap(t *testing.T, key jose.JSONWebKey) map[string]any {
	t.Helper()

	data, err := jose.MarshalJSONWebKey(key, jose.WithLimits(jose.Limits{MinRSAModulusBits: 1024}))
	require.NoError(t, err)

	decoded := map[string]any{}

	require.NoError(t, json.Unmarshal(data, &decoded))

	return decoded
}

func testEncryptionMember(t *testing.T, wallet jose.JSONWebKey, enc string) map[string]any {
	t.Helper()

	return map[string]any{"jwk": testEncryptionJWKMap(t, wallet.Public()), "enc": enc}
}

func testEncryptionRequest(h *credentialHarness, endpoint, token string, server jose.JSONWebKey, enc jose.ContentEncryption, members map[string]any) *http.Request {
	h.t.Helper()

	public := server.Public()

	body, err := jwt.EncryptCompactJWK([]byte(h.body(members)), &public, enc)
	require.NoError(h.t, err)

	return testEncryptionRawRequest(h, endpoint, token, body)
}

func testEncryptionRawRequest(h *credentialHarness, endpoint, token, body string) *http.Request {
	h.t.Helper()

	r := h.dpopRequestAt(endpoint, token, body, "")
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationJWT)

	return r
}

func testEncryptionDecrypt(t *testing.T, rw *httptest.ResponseRecorder, wallet jose.JSONWebKey) (jose.Header, map[string]any) {
	t.Helper()

	header, plaintext, err := jwt.DecryptCompactJSON(rw.Body.String(), []jose.JSONWebKey{wallet}, []jose.KeyAlgorithm{jose.KeyAlgorithm(wallet.Algorithm)}, []jose.ContentEncryption{jose.A128GCM, jose.A256GCM})
	require.NoError(t, err, rw.Body.String())

	body := map[string]any{}

	require.NoError(t, json.Unmarshal(plaintext, &body))

	return header, body
}
