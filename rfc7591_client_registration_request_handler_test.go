// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestFositeNewRFC7591ClientRegistrationRequest(t *testing.T) {
	ctx := t.Context()

	authenticated := NewRequest()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	store := mock.NewMockStorage(ctrl)

	config := &Config{
		RFC7591ClientRegistrationEndpointAuthStrategy: &staticEndpointAuth{requester: authenticated},
	}

	provider := New(store, config)

	t.Run("ShouldParseJSONBody", func(t *testing.T) {
		body := `{"redirect_uris":["https://example.com/cb"],"client_name":"Example"}`

		r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/register", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")

		requester, err := provider.NewRFC7591ClientRegistrationRequest(ctx, r)
		require.NoError(t, err)

		assert.Equal(t, []string{"https://example.com/cb"}, requester.GetMetadata().RedirectURIs)
		assert.Equal(t, "Example", requester.GetMetadata().ClientName)
		assert.Equal(t, authenticated, requester.GetAuthenticatedRequester())
	})

	testCases := []struct {
		name        string
		method      string
		contentType string
		body        string
		expected    error
		err         string
	}{
		{name: "ShouldRejectNonPOST", method: http.MethodGet},
		{name: "ShouldRejectMalformedJSON", method: http.MethodPost, contentType: "application/json", body: `{`},
		{name: "ShouldRejectRepeatedMember", method: http.MethodPost, contentType: "application/json", body: `{"redirect_uris":["https://example.com/cb"],"redirect_uris":["https://other.example.com/cb"]}`, expected: ErrInvalidClientMetadata},
		{name: "ShouldRejectNullBody", method: http.MethodPost, contentType: "application/json", body: `null`, expected: ErrInvalidClientMetadata, err: "The value of one of the client metadata fields is invalid and the server has rejected this request. The request body must be a JSON object."},
		{name: "ShouldRejectMultipleJSONDocuments", method: http.MethodPost, contentType: "application/json", body: `{} {}`, expected: ErrInvalidClientMetadata, err: "The value of one of the client metadata fields is invalid and the server has rejected this request. The request body must contain a single JSON object."},
		{name: "ShouldRejectTrailingGarbage", method: http.MethodPost, contentType: "application/json", body: `{"client_name":"Example"} not-json`, expected: ErrInvalidClientMetadata},
		{name: "ShouldRejectMissingContentType", method: http.MethodPost, body: `{}`},
		{name: "ShouldRejectWrongContentType", method: http.MethodPost, contentType: "application/x-www-form-urlencoded", body: `{}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://auth.example.com/register", strings.NewReader(tc.body))

			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}

			_, err := provider.NewRFC7591ClientRegistrationRequest(ctx, r)
			require.Error(t, err)

			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)
			}

			if tc.err != "" {
				assert.EqualError(t, ErrorToDebugRFC6749Error(err), tc.err)
			}
		})
	}

	t.Run("ShouldAcceptTrailingWhitespace", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/register", strings.NewReader(`{"client_name":"Example"}`+"\n\n"))
		r.Header.Set("Content-Type", "application/json")

		requester, err := provider.NewRFC7591ClientRegistrationRequest(ctx, r)
		require.NoError(t, err)

		assert.Equal(t, "Example", requester.GetMetadata().ClientName)
	})

	failures := []struct {
		name   string
		config *Config
		err    string
	}{
		{"ShouldReturnServerErrorWhenAuthStrategyMissing", &Config{}, "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. 'RFC7591ClientRegistrationConfigProvider' not implemented"},
		{"ShouldPropagateAuthStrategyError", &Config{RFC7591ClientRegistrationEndpointAuthStrategy: &staticEndpointAuth{err: errorsx.WithStack(ErrRequestUnauthorized)}}, "The request could not be authorized. Check that you provided valid credentials in the right format."},
	}

	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/register", strings.NewReader(`{}`))
			r.Header.Set("Content-Type", "application/json")

			_, err := New(store, tc.config).NewRFC7591ClientRegistrationRequest(ctx, r)
			require.Error(t, err)
			assert.EqualError(t, ErrorToDebugRFC6749Error(err), tc.err)
		})
	}
}

func TestFositeWriteRFC7591ClientRegistrationResponse(t *testing.T) {
	ctx := t.Context()

	provider := &Fosite{Config: new(Config)}

	response := NewClientRegistrationResponse()
	response.SetMetadata(&ClientRegistrationMetadata{RedirectURIs: []string{"https://example.com/cb"}})
	response.SetClientID("abc")
	response.SetStatusCode(http.StatusCreated)

	rw := httptest.NewRecorder()

	provider.WriteRFC7591ClientRegistrationResponse(ctx, rw, NewClientRegistrationRequest(), response)

	assert.Equal(t, http.StatusCreated, rw.Code)
	assert.Equal(t, "application/json; charset=utf-8", rw.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rw.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", rw.Header().Get("Pragma"))
	assert.Contains(t, rw.Body.String(), `"client_id":"abc"`)
}

func TestFositeWriteRFC7591ClientRegistrationError(t *testing.T) {
	provider := &Fosite{Config: new(Config)}

	rw := httptest.NewRecorder()

	provider.WriteRFC7591ClientRegistrationError(t.Context(), rw, nil, NewClientRegistrationRequest(), errorsx.WithStack(ErrInvalidClientMetadata.WithHint("bad metadata")))

	assert.Equal(t, http.StatusBadRequest, rw.Code)
	assert.Contains(t, rw.Body.String(), `"error":"invalid_client_metadata"`)
}

type staticEndpointAuth struct {
	requester Requester
	err       error
}

func (s *staticEndpointAuth) AuthenticateClientRegistrationRequest(_ context.Context, _ *http.Request, _ string) (requester Requester, err error) {
	return s.requester, s.err
}
