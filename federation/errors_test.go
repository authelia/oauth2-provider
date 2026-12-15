// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteError(t *testing.T) {
	testCases := []struct {
		name   string
		have   error
		code   string
		status int
	}{
		{"ShouldWriteInvalidRequest", ErrInvalidRequest, "invalid_request", http.StatusBadRequest},
		{"ShouldWriteInvalidClient", ErrInvalidClient, "invalid_client", http.StatusBadRequest},
		{"ShouldWriteInvalidIssuer", ErrInvalidIssuer, "invalid_issuer", http.StatusNotFound},
		{"ShouldWriteInvalidSubject", ErrInvalidSubject, "invalid_subject", http.StatusNotFound},
		{"ShouldWriteInvalidTrustAnchor", ErrInvalidTrustAnchor, "invalid_trust_anchor", http.StatusNotFound},
		{"ShouldWriteInvalidTrustChain", ErrInvalidTrustChain, "invalid_trust_chain", http.StatusBadRequest},
		{"ShouldWriteInvalidMetadata", ErrInvalidMetadata, "invalid_metadata", http.StatusBadRequest},
		{"ShouldWriteNotFound", ErrNotFound, "not_found", http.StatusNotFound},
		{"ShouldWriteUnsupportedParameter", ErrUnsupportedParameter, "unsupported_parameter", http.StatusBadRequest},
		{"ShouldWriteServerError", ErrServerError, "server_error", http.StatusInternalServerError},
		{"ShouldWriteTemporarilyUnavailable", ErrTemporarilyUnavailable, "temporarily_unavailable", http.StatusServiceUnavailable},
		{"ShouldWriteWrappedError", fmt.Errorf("fetch: %w", ErrInvalidSubject), "invalid_subject", http.StatusNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rw := httptest.NewRecorder()

			WriteError(rw, tc.have)

			body := decodeErrorBody(t, rw)

			assert.Equal(t, tc.status, rw.Code)
			assert.Equal(t, tc.code, body["error"])
			assert.NotEmpty(t, body["error_description"])
			assert.Len(t, body, 2)
		})
	}

	t.Run("ShouldWriteDescription", func(t *testing.T) {
		rw := httptest.NewRecorder()

		WriteError(rw, ErrInvalidRequest.WithDescription("Required request parameter [%s] was missing.", "sub"))

		body := decodeErrorBody(t, rw)

		assert.Equal(t, http.StatusBadRequest, rw.Code)
		assert.Equal(t, "invalid_request", body["error"])
		assert.Equal(t, "Required request parameter [sub] was missing.", body["error_description"])
	})

	t.Run("ShouldNotWriteCause", func(t *testing.T) {
		rw := httptest.NewRecorder()

		WriteError(rw, ErrInvalidTrustChain.WithCause(errors.New("secret detail")))

		assert.Equal(t, http.StatusBadRequest, rw.Code)
		assert.NotContains(t, rw.Body.String(), "secret detail")
	})

	for name, have := range map[string]error{
		"ShouldWriteOtherErrorAsServerError":    errors.New("secret detail"),
		"ShouldWriteNilAsServerError":           nil,
		"ShouldWriteNilErrorValueAsServerError": (*Error)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			rw := httptest.NewRecorder()

			WriteError(rw, have)

			body := decodeErrorBody(t, rw)

			assert.Equal(t, http.StatusInternalServerError, rw.Code)
			assert.Equal(t, "server_error", body["error"])
			assert.Equal(t, ErrServerError.Description, body["error_description"])
			assert.NotContains(t, rw.Body.String(), "secret detail")
		})
	}

	t.Run("ShouldWriteServerErrorWithoutStatus", func(t *testing.T) {
		rw := httptest.NewRecorder()

		WriteError(rw, &Error{Code: "invalid_request", Description: "The request is not valid."})

		body := decodeErrorBody(t, rw)

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.Equal(t, "server_error", body["error"])
		assert.Equal(t, ErrServerError.Description, body["error_description"])
	})

	t.Run("ShouldWriteDescriptionWhenEmpty", func(t *testing.T) {
		rw := httptest.NewRecorder()

		WriteError(rw, ErrInvalidSubject.WithDescription(""))

		body := decodeErrorBody(t, rw)

		assert.Equal(t, http.StatusNotFound, rw.Code)
		assert.Equal(t, "invalid_subject", body["error"])
		assert.Equal(t, "The request could not be processed.", body["error_description"])
	})
}

func TestError(t *testing.T) {
	cause := errors.New("the cause")

	t.Run("ShouldFormat", func(t *testing.T) {
		assert.EqualError(t, &Error{Code: "invalid_request", Description: "The request is not valid."}, "invalid_request: The request is not valid.")
		assert.EqualError(t, &Error{Code: "invalid_request"}, "invalid_request")
		assert.EqualError(t, ErrNotFound.WithDescription("No entity.").WithCause(cause), "not_found: No entity.: the cause")
	})

	t.Run("ShouldMatchOnCode", func(t *testing.T) {
		err := ErrInvalidIssuer.WithDescription("The issuer '%s' is not served.", "https://ta.example")

		assert.ErrorIs(t, err, ErrInvalidIssuer)
		assert.ErrorIs(t, fmt.Errorf("resolve: %w", err), ErrInvalidIssuer)
		assert.NotErrorIs(t, err, ErrInvalidSubject)
		assert.NotErrorIs(t, err, cause)
	})

	t.Run("ShouldUnwrapCause", func(t *testing.T) {
		err := ErrInvalidTrustChain.WithCause(cause)

		assert.ErrorIs(t, err, cause)
		assert.ErrorIs(t, err, ErrInvalidTrustChain)
		assert.Equal(t, cause, errors.Unwrap(err))
		assert.NoError(t, errors.Unwrap(ErrInvalidTrustChain))
	})

	t.Run("ShouldReturnCopies", func(t *testing.T) {
		description := ErrInvalidMetadata.Description

		described := ErrInvalidMetadata.WithDescription("The policy conflicts.")
		caused := described.WithCause(cause)

		assert.NotSame(t, ErrInvalidMetadata, described)
		assert.NotSame(t, described, caused)
		assert.Equal(t, description, ErrInvalidMetadata.Description)
		assert.NoError(t, errors.Unwrap(ErrInvalidMetadata))
		assert.NoError(t, errors.Unwrap(described))
		assert.Equal(t, "The policy conflicts.", caused.Description)
		assert.Equal(t, http.StatusBadRequest, caused.Status)
		assert.Equal(t, "invalid_metadata", caused.Code)
	})

	t.Run("ShouldHandleNil", func(t *testing.T) {
		var err *Error

		assert.Equal(t, "", err.Error())
		assert.NoError(t, err.Unwrap())
		assert.False(t, err.Is(ErrServerError))
		assert.Nil(t, err.WithDescription("The %s.", "description"))
		assert.Nil(t, err.WithCause(cause))
	})
}

func decodeErrorBody(t *testing.T, rw *httptest.ResponseRecorder) (body map[string]any) {
	t.Helper()

	assert.Equal(t, "application/json", rw.Header().Get("Content-Type"))
	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

	return body
}
