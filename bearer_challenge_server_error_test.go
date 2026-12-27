// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestServerErrorWrappingACredentialErrorIsNotAChallenge(t *testing.T) {
	provider := &Fosite{Config: &Config{}}

	testCases := []struct {
		name string
		have func(rw http.ResponseWriter, r *http.Request, err error)
	}{
		{"ShouldNotChallengeForClientRegistration", func(rw http.ResponseWriter, r *http.Request, err error) {
			provider.WriteRFC7591ClientRegistrationError(t.Context(), rw, r, nil, err)
		}},
		{"ShouldNotChallengeForGrantManagement", func(rw http.ResponseWriter, r *http.Request, err error) {
			provider.WriteGrantManagementError(t.Context(), rw, r, err)
		}},
		{"ShouldNotChallengeForACredential", func(rw http.ResponseWriter, r *http.Request, err error) {
			provider.WriteCredentialError(t.Context(), rw, r, err)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/endpoint", nil)
			r.Header.Set(consts.HeaderAuthorization, "Bearer token")

			rw := httptest.NewRecorder()

			tc.have(rw, r, ErrServerError.WithWrap(ErrInvalidToken))

			assert.Equal(t, http.StatusInternalServerError, rw.Code)
			assert.Empty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
			assert.Contains(t, rw.Body.String(), `"error":"server_error"`)
		})
	}
}
