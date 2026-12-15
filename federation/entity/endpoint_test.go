// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
)

func TestExchangeReceive(t *testing.T) {
	testCases := []struct {
		name     string
		methods  []string
		method   string
		accepted bool
		allow    string
		text     string
	}{
		{"ShouldAcceptGet", []string{http.MethodGet}, http.MethodGet, true, "", ""},
		{"ShouldAcceptHeadWithGet", []string{http.MethodGet}, http.MethodHead, true, "", ""},
		{"ShouldAcceptPostWithGet", []string{http.MethodGet, http.MethodPost}, http.MethodPost, true, "", ""},
		{"ShouldAcceptHeadWithGetAndPost", []string{http.MethodGet, http.MethodPost}, http.MethodHead, true, "", ""},
		{"ShouldAcceptPostOnly", []string{http.MethodPost}, http.MethodPost, true, "", ""},
		{"ShouldRefusePostWithGet", []string{http.MethodGet}, http.MethodPost, false, "GET, HEAD", "The endpoint is requested with the HTTP GET method."},
		{"ShouldRefusePutWithGetAndPost", []string{http.MethodGet, http.MethodPost}, http.MethodPut, false, "GET, HEAD, POST", "The endpoint is requested with the HTTP GET or POST method."},
		{"ShouldRefuseGetWithPost", []string{http.MethodPost}, http.MethodGet, false, "POST", "The endpoint is requested with the HTTP POST method."},
		{"ShouldRefuseHeadWithPost", []string{http.MethodPost}, http.MethodHead, false, "POST", "The endpoint is requested with the HTTP POST method."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e, reported := testHelperEntity()

			recorder := httptest.NewRecorder()

			x := e.receive(recorder, httptest.NewRequestWithContext(t.Context(), tc.method, "/endpoint", nil), "endpoint", "", tc.methods...)

			if tc.accepted {
				require.NotNil(t, x)
				assert.Empty(t, recorder.Header())

				return
			}

			require.Nil(t, x)

			code, description := testHelperError(t, recorder)

			assert.Equal(t, http.StatusMethodNotAllowed, recorder.Code)
			assert.Equal(t, "invalid_request", code)
			assert.Equal(t, tc.text, description)
			assert.Equal(t, []string{tc.allow}, recorder.Header().Values("Allow"))
			assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
			assert.Empty(t, *reported)
		})
	}
}

func TestExchangeParameters(t *testing.T) {
	const form = "application/x-www-form-urlencoded"

	testCases := []struct {
		name        string
		method      string
		target      string
		contentType string
		body        string
		status      int
		values      []string
	}{
		{"ShouldReadTheQueryOfGet", http.MethodGet, "/endpoint?a=1&a=2", "", "", 0, []string{"1", "2"}},
		{"ShouldNotReadTheBodyOfGet", http.MethodGet, "/endpoint", form, "a=1", 0, nil},
		{"ShouldReadTheQueryOfHead", http.MethodHead, "/endpoint?a=1", "", "", 0, []string{"1"}},
		{"ShouldReadTheBodyOfPost", http.MethodPost, "/endpoint", form, "a=1&b=2&a=3", 0, []string{"1", "3"}},
		{"ShouldNotReadTheQueryOfPost", http.MethodPost, "/endpoint?a=query", form, "b=2", 0, nil},
		{"ShouldNotMergeTheQueryOfPost", http.MethodPost, "/endpoint?a=query", form, "a=body", 0, []string{"body"}},
		{"ShouldIgnoreAQueryOfPostWhichIsNotEncoded", http.MethodPost, "/endpoint?a=%zz", form, "a=body", 0, []string{"body"}},
		{"ShouldReadTheBodyWithACharset", http.MethodPost, "/endpoint", form + "; charset=UTF-8", "a=1", 0, []string{"1"}},
		{"ShouldReadTheBodyWithAContentTypeInUpperCase", http.MethodPost, "/endpoint", "Application/X-WWW-Form-Urlencoded", "a=1", 0, []string{"1"}},
		{"ShouldReadAnEmptyBody", http.MethodPost, "/endpoint", form, "", 0, nil},
		{"ShouldReadABodyOfTheLargestSize", http.MethodPost, "/endpoint", form, "a=" + strings.Repeat("b", maxFormBytes-2), 0, []string{strings.Repeat("b", maxFormBytes-2)}},
		{"ShouldRefuseAQueryWhichIsNotEncoded", http.MethodGet, "/endpoint?a=%zz", "", "", http.StatusBadRequest, nil},
		{"ShouldRefuseABodyWhichIsNotEncoded", http.MethodPost, "/endpoint", form, "a=%zz", http.StatusBadRequest, nil},
		{"ShouldRefuseNoContentType", http.MethodPost, "/endpoint", "", "a=1", http.StatusBadRequest, nil},
		{"ShouldRefuseJSON", http.MethodPost, "/endpoint", "application/json", `{"a":"1"}`, http.StatusBadRequest, nil},
		{"ShouldRefuseMultipart", http.MethodPost, "/endpoint", "multipart/form-data; boundary=x", "a=1", http.StatusBadRequest, nil},
		{"ShouldRefuseAContentTypeWhichIsNotAMediaType", http.MethodPost, "/endpoint", form + ";;=", "a=1", http.StatusBadRequest, nil},
		{"ShouldRefuseABodyWhichIsLarger", http.MethodPost, "/endpoint", form, "a=" + strings.Repeat("b", maxFormBytes-1), http.StatusRequestEntityTooLarge, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e, reported := testHelperEntity()

			request := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, strings.NewReader(tc.body))

			if tc.contentType != "" {
				request.Header.Set("Content-Type", tc.contentType)
			}

			recorder := httptest.NewRecorder()

			x := e.receive(recorder, request, "endpoint", "", http.MethodGet, http.MethodPost)
			require.NotNil(t, x)

			values, err := x.parameters("a")

			if tc.status == 0 {
				require.NoError(t, err)
				assert.Equal(t, tc.values, values)

				return
			}

			var refused *federation.Error

			require.ErrorAs(t, err, &refused)

			assert.Equal(t, "invalid_request", refused.Code)
			assert.Equal(t, tc.status, refused.Status)

			_, again := x.parameters("b")
			assert.Equal(t, err, again)

			x.refuse(err)

			assert.Equal(t, tc.status, recorder.Code)
			assert.Empty(t, *reported)
		})
	}

	t.Run("ShouldRefuseABodyWhichCannotBeRead", func(t *testing.T) {
		e, _ := testHelperEntity()

		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/endpoint", testFailingReader{})
		request.Header.Set("Content-Type", form)

		_, _, err := e.receive(httptest.NewRecorder(), request, "endpoint", "", http.MethodPost).parameter("a")

		assert.ErrorIs(t, err, federation.ErrInvalidRequest)
		assert.NotContains(t, err.Error(), "SECRET")
	})

	t.Run("ShouldRefuseAParameterOfPostWhichIsRepeated", func(t *testing.T) {
		e, _ := testHelperEntity()

		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/endpoint", strings.NewReader("a=1&a=2&b=true&c=TRUE"))
		request.Header.Set("Content-Type", form)

		x := e.receive(httptest.NewRecorder(), request, "endpoint", "", http.MethodPost)

		_, _, err := x.parameter("a")
		assert.ErrorIs(t, err, federation.ErrInvalidRequest)

		value, present, err := x.boolean("b")
		require.NoError(t, err)

		assert.True(t, value)
		assert.True(t, present)

		_, _, err = x.boolean("c")
		assert.ErrorIs(t, err, federation.ErrInvalidRequest)
	})
}

func TestExchangeRefuse(t *testing.T) {
	cause := errors.New("SECRET-CAUSE")

	cancelled, cancel := context.WithCancel(t.Context())

	cancel()

	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()

	testCases := []struct {
		name     string
		err      error
		status   int
		code     string
		reported bool
	}{
		{"ShouldWriteAnErrorOfTheClient", federation.ErrInvalidRequest.WithDescription("The text."), http.StatusBadRequest, "invalid_request", false},
		{"ShouldWriteNotFound", federation.ErrNotFound.WithCause(cause), http.StatusNotFound, "not_found", false},
		{"ShouldWriteAServerError", federation.ErrServerError.WithCause(cause), http.StatusInternalServerError, "server_error", true},
		{"ShouldWriteAServerErrorWithAnotherDescription", federation.ErrServerError.WithDescription("SECRET-CAUSE"), http.StatusInternalServerError, "server_error", true},
		{"ShouldWriteAnErrorOfAnotherType", cause, http.StatusInternalServerError, "server_error", true},
		{"ShouldWriteAnErrorWithoutAStatus", &federation.Error{Code: "invalid_request", Description: "SECRET-CAUSE"}, http.StatusInternalServerError, "server_error", true},
		{"ShouldWriteAnotherErrorOfTheServer", &federation.Error{Code: "other", Description: "SECRET-CAUSE", Status: http.StatusBadGateway}, http.StatusInternalServerError, "server_error", true},
		{"ShouldPassTemporarilyUnavailable", federation.ErrTemporarilyUnavailable.WithCause(cause), http.StatusServiceUnavailable, "temporarily_unavailable", true},
		{"ShouldPassTemporarilyUnavailableWithoutItsDescription", federation.ErrTemporarilyUnavailable.WithDescription("SECRET-CAUSE"), http.StatusServiceUnavailable, "temporarily_unavailable", true},
		{"ShouldPassTemporarilyUnavailableWhichIsWrapped", fmt.Errorf("SECRET-CAUSE: %w", federation.ErrTemporarilyUnavailable), http.StatusServiceUnavailable, "temporarily_unavailable", true},
		{"ShouldReportARequestWhichReachedItsDeadline", ended(expired), http.StatusInternalServerError, "server_error", true},
		{"ShouldNotReportARequestWhichWasCancelled", ended(cancelled), http.StatusInternalServerError, "server_error", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e, reported := testHelperEntity()

			recorder := httptest.NewRecorder()

			x := e.receive(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/endpoint", nil), "endpoint", "", http.MethodGet)
			require.NotNil(t, x)

			x.refuse(tc.err)

			code, _ := testHelperError(t, recorder)

			assert.Equal(t, tc.status, recorder.Code)
			assert.Equal(t, tc.code, code)
			assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
			assert.NotContains(t, recorder.Body.String(), "SECRET")

			if tc.reported {
				assert.Equal(t, []error{tc.err}, *reported)
			} else {
				assert.Empty(t, *reported)
			}
		})
	}

	assert.NoError(t, ended(t.Context()))
	assert.ErrorIs(t, ended(cancelled), context.Canceled)
}

type testFailingReader struct{}

func (testFailingReader) Read([]byte) (n int, err error) {
	return 0, errors.New("SECRET-CAUSE")
}

func testHelperEntity() (e *Entity, reported *[]error) {
	reported = &[]error{}

	return &Entity{config: Config{OnError: func(_ context.Context, err error) { *reported = append(*reported, err) }}}, reported
}

func testHelperError(t *testing.T, recorder *httptest.ResponseRecorder) (code, description string) {
	t.Helper()

	var body struct {
		Code        string `json:"error"`
		Description string `json:"error_description"`
	}

	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	require.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))

	return body.Code, body.Description
}
