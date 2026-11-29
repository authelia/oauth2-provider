// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc9449"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestWriteAccessError(t *testing.T) {
	testCases := []struct {
		name      string
		err       error
		requester AccessRequester
		code      int
	}{
		{
			name:      "ShouldWriteInvalidRequest",
			err:       ErrInvalidRequest,
			requester: nil,
			code:      http.StatusBadRequest,
		},
		{
			name:      "ShouldWriteServerError",
			err:       ErrServerError,
			requester: nil,
			code:      http.StatusInternalServerError,
		},
		// RFC 6749 Section 5.2.
		{
			name:      "ShouldWriteAccessDeniedAsBadRequest",
			err:       errorsx.WithStack(ErrAccessDenied.WithHint("hint")),
			requester: nil,
			code:      http.StatusBadRequest,
		},
		{
			name: "ShouldUseRequesterForLocalization",
			err:  ErrInvalidRequest,
			requester: func() AccessRequester {
				ar := NewAccessRequest(new(DefaultSession))
				return ar
			}(),
			code: http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			header := http.Header{}
			rw := mock.NewMockResponseWriter(ctrl)
			rw.EXPECT().Header().AnyTimes().Return(header)
			rw.EXPECT().WriteHeader(tc.code)
			rw.EXPECT().Write(gomock.Any())

			provider := &Fosite{Config: new(Config)}
			provider.WriteAccessError(t.Context(), rw, tc.requester, tc.err)

			assert.Equal(t, consts.ContentTypeApplicationJSON, header.Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, header.Get(consts.HeaderCacheControl))
			assert.Equal(t, consts.PragmaNoCache, header.Get(consts.HeaderPragma))
		})
	}

	assert.Equal(t, http.StatusForbidden, ErrAccessDenied.CodeField)
}

func TestWriteAccessErrorRFC6749(t *testing.T) {
	testCases := []struct {
		name          string
		err           *RFC6749Error
		code          string
		debug         bool
		expectedDebug string
		legacyFormat  bool
	}{
		{
			name:          "ShouldReturnInvalidRequestWithDebugAndExtraFields",
			err:           ErrInvalidRequest.WithDebug("some-debug"),
			code:          "invalid_request",
			debug:         true,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnInvalidRequestWithDebugfAndExtraFields",
			err:           ErrInvalidRequest.WithDebugf("some-debug-%d", 1234),
			code:          "invalid_request",
			debug:         true,
			expectedDebug: "some-debug-1234",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnInvalidRequestWithoutDebugWithExtraFields",
			err:           ErrInvalidRequest.WithDebug("some-debug"),
			code:          "invalid_request",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnInvalidClientWithoutDebugWithExtraFields",
			err:           ErrInvalidClient.WithDebug("some-debug"),
			code:          "invalid_client",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnInvalidGrantWithoutDebugWithExtraFields",
			err:           ErrInvalidGrant.WithDebug("some-debug"),
			code:          "invalid_grant",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnInvalidScopeWithoutDebugWithExtraFields",
			err:           ErrInvalidScope.WithDebug("some-debug"),
			code:          "invalid_scope",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnUnauthorizedClientWithoutDebugWithExtraFields",
			err:           ErrUnauthorizedClient.WithDebug("some-debug"),
			code:          "unauthorized_client",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnUnsupportedGrantTypeWithoutDebugWithExtraFields",
			err:           ErrUnsupportedGrantType.WithDebug("some-debug"),
			code:          "unsupported_grant_type",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  true,
		},
		{
			name:          "ShouldReturnUnsupportedGrantTypeWithoutDebugWithoutExtraFields",
			err:           ErrUnsupportedGrantType.WithDebug("some-debug"),
			code:          "unsupported_grant_type",
			debug:         false,
			expectedDebug: "some-debug",
			legacyFormat:  false,
		},
		{
			name:          "ShouldReturnUnsupportedGrantTypeWithDebugWithoutExtraFields",
			err:           ErrUnsupportedGrantType.WithDebug("some-debug"),
			code:          "unsupported_grant_type",
			debug:         true,
			expectedDebug: "some-debug",
			legacyFormat:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: &Config{
				SendDebugMessagesToClients: tc.debug,
				UseLegacyErrorFormat:       tc.legacyFormat,
			}}

			rw := httptest.NewRecorder()
			provider.WriteAccessError(t.Context(), rw, nil, tc.err)

			var actual struct {
				Error       string `json:"error"`
				Description string `json:"error_description"`
				Debug       string `json:"error_debug"`
				Hint        string `json:"error_hint"`
			}

			require.NotNil(t, rw.Body)
			require.NoError(t, json.NewDecoder(rw.Body).Decode(&actual))

			assert.Equal(t, tc.code, actual.Error)

			if !tc.legacyFormat {
				assert.Empty(t, actual.Debug)
				assert.Empty(t, actual.Hint)
				assert.Contains(t, actual.Description, tc.err.DescriptionField)
				assert.Contains(t, actual.Description, tc.err.HintField)

				if tc.debug {
					assert.Contains(t, actual.Description, tc.err.DebugField)
				} else {
					assert.NotContains(t, actual.Description, tc.err.DebugField)
				}

				return
			}

			assert.EqualValues(t, tc.err.DescriptionField, actual.Description)
			assert.EqualValues(t, tc.err.HintField, actual.Hint)

			if !tc.debug {
				assert.Empty(t, actual.Debug)
				return
			}

			assert.EqualValues(t, tc.err.DebugField, actual.Debug)
		})
	}
}

func TestWriteAccessErrorEmitsDPoPNonce(t *testing.T) {
	store := storage.NewMemoryStore()
	strategy := rfc9449.NewDefaultStrategy(&Config{DPoPEnabled: true}, store)

	provider := &Fosite{Config: &Config{DPoPEnabled: true, DPoPStrategy: strategy}}

	rw := httptest.NewRecorder()
	requester := NewAccessRequest(&DefaultSession{})

	provider.WriteAccessError(t.Context(), rw, requester, ErrUseDPoPNonce)

	assert.NotEmpty(t, rw.Header().Get(consts.HeaderDPoPNonce))
}

func TestWriteAccessErrorDoesNotEmitDPoPNonceForOtherErrors(t *testing.T) {
	store := storage.NewMemoryStore()
	strategy := rfc9449.NewDefaultStrategy(&Config{DPoPEnabled: true}, store)

	provider := &Fosite{Config: &Config{DPoPEnabled: true, DPoPStrategy: strategy}}

	rw := httptest.NewRecorder()
	requester := NewAccessRequest(&DefaultSession{})

	provider.WriteAccessError(t.Context(), rw, requester, ErrInvalidRequest)

	assert.Empty(t, rw.Header().Get(consts.HeaderDPoPNonce))
}

// RFC 9449 Section 8 and Section 8.2.
func TestWriteAccessErrorDPoPNonceForMarkedErrors(t *testing.T) {
	testCases := []struct {
		name     string
		config   *Config
		strategy bool
		err      error
		code     string
		expected bool
	}{
		{name: "ShouldSupplyANonceForAMarkedAuthorizationPending", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrAuthorizationPending.WithDPoPNonce(), code: "authorization_pending", expected: true},
		{name: "ShouldSupplyANonceForAMarkedSlowDown", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrSlowDown.WithDPoPNonce(), code: "slow_down", expected: true},
		{name: "ShouldSupplyANonceForAMarkedErrorWhichIsWrapped", config: &Config{DPoPEnabled: true}, strategy: true, err: errorsx.WithStack(ErrAuthorizationPending.WithDPoPNonce().WithHint("Pending.")), code: "authorization_pending", expected: true},
		{name: "ShouldNotSupplyANonceForAuthorizationPending", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrAuthorizationPending, code: "authorization_pending"},
		{name: "ShouldNotSupplyANonceForSlowDown", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrSlowDown, code: "slow_down"},
		{name: "ShouldNotSupplyANonceForInvalidGrant", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrInvalidGrant, code: "invalid_grant"},
		{name: "ShouldNotSupplyANonceForInvalidDPoPProof", config: &Config{DPoPEnabled: true}, strategy: true, err: ErrInvalidDPoPProof, code: "invalid_dpop_proof"},
		{name: "ShouldNotSupplyANonceWhenDPoPIsDisabled", config: &Config{}, strategy: true, err: ErrAuthorizationPending.WithDPoPNonce(), code: "authorization_pending"},
		{name: "ShouldNotSupplyANonceWithoutAStrategy", config: &Config{DPoPEnabled: true}, err: ErrAuthorizationPending.WithDPoPNonce(), code: "authorization_pending"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.strategy {
				tc.config.DPoPStrategy = rfc9449.NewDefaultStrategy(tc.config, storage.NewMemoryStore())
			}

			provider := &Fosite{Config: tc.config}

			rw := httptest.NewRecorder()

			provider.WriteAccessError(t.Context(), rw, NewAccessRequest(&DefaultSession{}), tc.err)

			var body map[string]any

			require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

			assert.Equal(t, http.StatusBadRequest, rw.Code)
			assert.Equal(t, tc.code, body["error"])
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))

			nonces := rw.Header().Values(consts.HeaderDPoPNonce)

			if !tc.expected {
				assert.Empty(t, nonces)

				return
			}

			require.Len(t, nonces, 1)
			assert.NoError(t, tc.config.DPoPStrategy.ValidateDPoPNonce(t.Context(), nonces[0]))
		})
	}
}

func TestWriteAccessErrorWritesAMarkedErrorWhenTheNonceCannotBeIssued(t *testing.T) {
	provider := &Fosite{Config: &Config{DPoPEnabled: true, DPoPStrategy: &failingNonceDPoPStrategy{}}}

	rw := httptest.NewRecorder()

	provider.WriteAccessError(t.Context(), rw, NewAccessRequest(&DefaultSession{}), ErrAuthorizationPending.WithDPoPNonce())

	var body map[string]any

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

	assert.Equal(t, http.StatusBadRequest, rw.Code)
	assert.Equal(t, "authorization_pending", body["error"])
	assert.Empty(t, rw.Header().Values(consts.HeaderDPoPNonce))
}

func TestWriteAccessErrorDoesNotEmitDPoPNonceWithoutStrategy(t *testing.T) {
	provider := &Fosite{Config: new(Config)}

	rw := httptest.NewRecorder()
	requester := NewAccessRequest(&DefaultSession{})

	provider.WriteAccessError(t.Context(), rw, requester, ErrUseDPoPNonce)

	assert.Empty(t, rw.Header().Get(consts.HeaderDPoPNonce))
}

type failingNonceDPoPStrategy struct {
	DPoPStrategy
}

func (s *failingNonceDPoPStrategy) NewDPoPNonce(context.Context) (string, error) {
	return "", ErrServerError
}
