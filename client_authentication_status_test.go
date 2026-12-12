// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2/internal/consts"
)

func TestWithClientAuthenticationStatus(t *testing.T) {
	challenged := *ErrInvalidClient
	challenged.challenge = `Basic realm="oauth2"`

	testCases := []struct {
		name      string
		have      *RFC6749Error
		status    int
		challenge string
	}{
		{name: "ShouldAnswerInvalidClientWithoutAChallengeWithBadRequest", have: ErrInvalidClient, status: http.StatusBadRequest},
		{name: "ShouldAnswerInvalidClientWithAChallengeWithUnauthorized", have: &challenged, status: http.StatusUnauthorized, challenge: `Basic realm="oauth2"`},
		{name: "ShouldKeepInvalidClientWrittenWithBadRequest", have: ErrInvalidClient.WithCode(http.StatusBadRequest), status: http.StatusBadRequest},
		{name: "ShouldKeepAnotherUnauthorizedError", have: ErrInvalidToken, status: http.StatusUnauthorized},
		{name: "ShouldKeepAnotherError", have: ErrInvalidRequest, status: http.StatusBadRequest},
		{name: "ShouldHandleNil", have: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rw := httptest.NewRecorder()

			actual := withClientAuthenticationStatus(rw, tc.have)

			if tc.have == nil {
				assert.Nil(t, actual)

				return
			}

			assert.Equal(t, tc.status, actual.CodeField)
			assert.Equal(t, tc.have.ErrorField, actual.ErrorField)
			assert.Equal(t, tc.challenge, rw.Header().Get(consts.HeaderWWWAuthenticate))
		})
	}

	assert.Equal(t, http.StatusUnauthorized, ErrInvalidClient.CodeField)
}
