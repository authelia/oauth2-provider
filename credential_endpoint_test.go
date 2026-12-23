// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestCredentialEndpoint(t *testing.T) {
	testCases := []struct {
		name      string
		details   bool
		scope     string
		configure func(h *credentialHarness)
		request   func(h *credentialHarness, token string) *http.Request
		code      string
		status    int
		calls     int
	}{
		{
			name: "ShouldIssueForAConfigurationID",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			status: http.StatusOK,
			calls:  1,
		},
		{
			name:    "ShouldIssueForACredentialIdentifier",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1), "unknown": true}), "")
			},
			status: http.StatusOK,
			calls:  1,
		},
		{
			name:  "ShouldIssueWithoutBinding",
			scope: "plain",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")
			},
			status: http.StatusOK,
			calls:  1,
		},
		{
			name: "ShouldRejectGET",
			request: func(h *credentialHarness, token string) *http.Request {
				r := h.dpopRequest(token, "", "")
				r.Method = http.MethodGet

				return r
			},
			code:   "invalid_request",
			status: http.StatusMethodNotAllowed,
		},
		{
			name: "ShouldRejectAFormContentType",
			request: func(h *credentialHarness, token string) *http.Request {
				r := h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
				r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

				return r
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnOversizedBody",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, `{"credential_configuration_id":"pid","padding":"`+strings.Repeat("a", 1<<20)+`"}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingAccessToken",
			request: func(h *credentialHarness, token string) *http.Request {
				r := h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
				r.Header.Del(consts.HeaderAuthorization)

				return r
			},
			code:   "invalid_token",
			status: http.StatusUnauthorized,
		},
		{
			name: "ShouldRejectMalformedJSON",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, `{"credential_configuration_id":`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonObject",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, `["pid"]`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectARepeatedMember",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, `{"credential_configuration_id":"pid","credential_configuration_id":"pid","proofs":`+h.body(h.proofs(1))+`}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringConfigurationID",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: 1, "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANullConfigurationID",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: nil, "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectTrailingData",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)})+` {}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name:    "ShouldRejectANonStringCredentialIdentifier",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": 1, "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name:    "ShouldNotReflectAnUnknownCredentialIdentifier",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "\u00e9\\", "proofs": h.proofs(1)}), "")
			},
			code:   "unknown_credential_identifier",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldNotReflectAnUnknownConfiguration",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "\u00e9\\", "proofs": h.proofs(1)}), "")
			},
			code:   "unknown_credential_configuration",
			status: http.StatusBadRequest,
		},
		{
			name:    "ShouldRequireTheCredentialIdentifier",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name:    "ShouldRejectTheConfigurationIDWithAuthorizationDetails",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "pid", CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name:    "ShouldRejectAnUnknownCredentialIdentifier",
			details: true,
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "mdl", "proofs": h.proofs(1)}), "")
			},
			code:   "unknown_credential_identifier",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRequireTheConfigurationID",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectTheCredentialIdentifierWithoutAuthorizationDetails",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnUnknownConfiguration",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "unknown", "proofs": h.proofs(1)}), "")
			},
			code:   "unknown_credential_configuration",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAConfigurationWhoseScopeIsNotGranted",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "mdl", "proofs": h.proofs(1)}), "")
			},
			code:   "insufficient_scope",
			status: http.StatusForbidden,
		},
		{
			name: "ShouldRejectResponseEncryption",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1), "credential_response_encryption": map[string]any{"enc": "A128GCM"}}), "")
			},
			code:   "invalid_encryption_parameters",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectMissingProofs",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid"}), "")
			},
			code:   "invalid_proof",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectProofsWhichAreNotAnObject",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": []string{"a"}}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectASecondProofType",
			request: func(h *credentialHarness, token string) *http.Request {
				proofs := h.proofs(1)
				proofs["di_vp"] = []any{map[string]any{}}

				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": proofs}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnUnsupportedProofType",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"attestation": []string{"a"}}}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectARepeatedProofType",
			request: func(h *credentialHarness, token string) *http.Request {
				proof := h.keyProof(newCredentialHolderKey(h.t), h.nonce(), testCredentialIssuer)

				return h.dpopRequest(token, `{"credential_configuration_id":"pid","proofs":{"jwt":["`+proof+`"],"jwt":["`+proof+`"]}}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectARepeatedNestedMember",
			request: func(h *credentialHarness, token string) *http.Request {
				proof := h.keyProof(newCredentialHolderKey(h.t), h.nonce(), testCredentialIssuer)

				return h.dpopRequest(token, `{"credential_configuration_id":"pid","proofs":{"jwt":["`+proof+`"]},"other":{"a":1,"a":2}}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnEmptyProofArray",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []string{}}}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringProof",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []any{1}}}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectMoreProofsThanTheBatchSize",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(4)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectMoreThanOneProofWithoutBatchIssuance",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.BatchSize = 0
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(2)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name:  "ShouldRejectProofsWithoutBinding",
			scope: "plain",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain", "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnInvalidProof",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(h.t), h.nonce(), "https://other.example.com")}}}), "")
			},
			code:   "invalid_proof",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnInvalidNonce",
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(h.t), "not-a-nonce", testCredentialIssuer)}}}), "")
			},
			code:   "invalid_nonce",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldDenyWhenTheDatasetFails",
			configure: func(h *credentialHarness) {
				h.datasets.err = errors.New("no dataset")
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "credential_request_denied",
			status: http.StatusBadRequest,
			calls:  1,
		},
		{
			name: "ShouldPassADatasetRFC6749Error",
			configure: func(h *credentialHarness) {
				h.datasets.err = ErrInvalidCredentialRequest.WithHint("The claims are not supported.")
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
			calls:  1,
		},
		{
			name: "ShouldFailWhenTheSigningAlgorithmIsNotAdvertised",
			configure: func(h *credentialHarness) {
				h.pki.alg = jose.ES384
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
			calls:  1,
		},
		{
			name: "ShouldFailWhenTheIssuerKeyFails",
			configure: func(h *credentialHarness) {
				h.pki.err = errors.New("no key")
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
			calls:  1,
		},
		{
			name: "ShouldFailWithoutKeys",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.Keys = nil
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
		},
		{
			name: "ShouldFailWithoutDatasets",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.Datasets = nil
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(1)}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
		},
		{
			name: "ShouldFailWithoutStrategy",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.Strategy = nil
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []string{"a"}}}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
		},
		{
			name: "ShouldFailWithAnInvalidConfiguration",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.BatchSize = 1
			},
			request: func(h *credentialHarness, token string) *http.Request {
				return h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": map[string]any{"jwt": []string{"a"}}}), "")
			},
			code:   "server_error",
			status: http.StatusInternalServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

			var token string

			switch {
			case tc.details:
				token = h.issueDetails().GetAccessToken()
			case tc.scope != "":
				token = h.issue(url.Values{consts.FormParameterScope: []string{tc.scope}}, tc.scope).GetAccessToken()
			default:
				token = h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()
			}

			r := tc.request(h, token)

			if tc.configure != nil {
				tc.configure(h)
			}

			rw := h.send(r)

			assert.Equal(t, tc.status, rw.Code, rw.Body.String())
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Len(t, h.datasets.calls, tc.calls)

			if tc.code != "" {
				assert.Equal(t, tc.code, credentialError(t, rw))
				assert.Regexp(t, `^[\x20-\x21\x23-\x5B\x5D-\x7E]*$`, credentialResponseBody(t, rw)["error_description"])
			}
		})
	}
}

func TestCredentialEndpointBatchOneBadProof(t *testing.T) {
	h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

	token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

	rw := h.send(h.dpopRequest(token, h.body(map[string]any{
		CredentialMemberConfigurationID: "pid",
		"proofs": map[string]any{"jwt": []string{
			h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer),
			h.keyProof(newCredentialHolderKey(t), h.nonce(), "https://other.example.com"),
			h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer),
		}},
	}), ""))

	assert.Equal(t, http.StatusBadRequest, rw.Code)
	assert.Equal(t, "invalid_proof", credentialError(t, rw))
	assert.Empty(t, h.datasets.calls)
}

func TestCredentialEndpointBatchPartialFailure(t *testing.T) {
	testCases := []struct {
		name      string
		configure func(h *credentialHarness)
		code      string
		datasets  int
		signings  int
	}{
		{
			name: "ShouldIssueNothingWhenTheSecondDatasetFails",
			configure: func(h *credentialHarness) {
				h.datasets.failAt = new(1)
			},
			code:     "credential_request_denied",
			datasets: 2,
			signings: 0,
		},
		{
			name: "ShouldIssueNothingWhenTheSecondSigningFails",
			configure: func(h *credentialHarness) {
				h.pki.failAt = new(1)
			},
			code:     "server_error",
			datasets: 3,
			signings: 2,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			tc.configure(h)

			r := h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(3)}), "")

			request, err := h.provider.NewCredentialRequest(h.ctx, r, h.session())
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			response, err := h.provider.NewCredentialResponse(h.ctx, request)

			rw := httptest.NewRecorder()
			h.provider.WriteCredentialError(h.ctx, rw, r, err)

			datasets, signings := len(h.datasets.calls), h.pki.calls

			h.datasets.failAt, h.pki.failAt = nil, nil

			valid := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "pid", "proofs": h.proofs(3)}), ""))

			assert.Nil(t, response)
			assert.Equal(t, tc.code, credentialError(t, rw))
			assert.NotContains(t, credentialResponseBody(t, rw), "credentials")
			assert.NotContains(t, credentialResponseBody(t, rw), "credential")
			assert.Equal(t, tc.datasets, datasets)
			assert.Equal(t, tc.signings, signings)
			assert.Equal(t, http.StatusOK, valid.Code, valid.Body.String())
			assert.Len(t, credentialResponseCredentials(t, valid), 3)
		})
	}
}

func TestCredentialEndpointMethodNotAllowed(t *testing.T) {
	h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

	r := httptest.NewRequest(http.MethodPut, testCredentialEndpoint, nil)

	rw := h.send(r)

	assert.Equal(t, http.StatusMethodNotAllowed, rw.Code)
	assert.Equal(t, http.MethodPost, rw.Header().Get(consts.HeaderAllow))
	assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
}

func TestNewCredentialResponseServerErrors(t *testing.T) {
	h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

	response, err := h.provider.NewCredentialResponse(h.ctx, nil)

	require.Error(t, err)

	rw := httptest.NewRecorder()

	h.provider.WriteCredentialResponse(h.ctx, rw, httptest.NewRequest(http.MethodPost, testCredentialEndpoint, nil), nil, nil)

	assert.Nil(t, response)
	assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
	assert.Equal(t, http.StatusInternalServerError, rw.Code)
	assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
}

func TestNewCredentialResponseNilHolderKey(t *testing.T) {
	h := newCredentialHarness(t, grantManagementAPIStores[0].new, false)

	holder := newCredentialHolderKey(t)

	request := &testNilHolderKeyCredentialRequester{
		CredentialRequest: &CredentialRequest{Configuration: h.config.CredentialIssuer.Configurations[0]},
		keys:              []*jose.JSONWebKey{{Key: &holder.PublicKey}, nil},
	}

	response, err := h.provider.NewCredentialResponse(h.ctx, request)

	assert.Nil(t, response)
	assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
	assert.Empty(t, h.datasets.calls)
}

type testNilHolderKeyCredentialRequester struct {
	*CredentialRequest

	keys []*jose.JSONWebKey
}

func (r *testNilHolderKeyCredentialRequester) GetHolderKeys() []*jose.JSONWebKey {
	return r.keys
}
