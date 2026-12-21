// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

func TestComplete(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, func(params *openid4vp.TransactionParams) {
				params.Query.Credentials[0].Multiple = true
			}, true)

			payload := fixture.Payload(t)
			payload["vp_token"] = map[string][]string{"pid": {fixture.Wallet.PresentPID(t, fixture.Transaction), "not-a-presentation"}}

			code := fixture.Respond(t, payload)

			result, err := fixture.Complete(t, code)
			require.NoError(t, err)
			require.Len(t, result.Presentations["pid"], 1)
			require.Len(t, result.Discarded, 1)

			_, again := fixture.Complete(t, code)

			assert.Equal(t, fixture.Transaction.Query, result.Query)
			assert.Equal(t, "Erika", result.Presentations["pid"][0].Claims["given_name"])
			assert.Nil(t, result.Presentations["pid"][0].Credential)
			assert.Equal(t, &openid4vp.Discarded{QueryID: "pid", Index: 1, Reason: result.Discarded[0].Reason}, result.Discarded[0])
			assert.NotEmpty(t, result.Discarded[0].Reason)
			assert.JSONEq(t, `{"session":"abc"}`, string(result.Context))
			assert.ErrorIs(t, again, openid4vp.ErrTransactionNotFound)
		})
	}
}

func TestComplete_RejectedDiscards(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			payload := fixture.Payload(t)
			payload["vp_token"] = map[string][]string{"pid": {"not-a-presentation"}}

			recorder := fixture.Post(t, fixture.Encrypted(t, payload, fixture.PublicKey, jose.A128GCM))

			result, err := fixture.Complete(t, "")

			rejected, ok := errors.AsType[*openid4vp.RejectedError](err)
			require.True(t, ok)
			require.Len(t, rejected.Discarded, 1)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Nil(t, result)
			assert.ErrorIs(t, err, openid4vp.ErrResponse)
			assert.Equal(t, dcql.ErrNotSatisfied.Error(), rejected.Reason)
			assert.Equal(t, "pid", rejected.Discarded[0].QueryID)
			assert.Equal(t, 0, rejected.Discarded[0].Index)
			assert.NotEmpty(t, rejected.Discarded[0].Reason)
			assert.Equal(t, "openid4vp response was rejected: dcql query is not satisfied by the presented credentials", err.Error())
		})
	}
}

func TestComplete_RejectedError(t *testing.T) {
	testCases := []struct {
		name     string
		reason   string
		expected string
	}{
		{"ShouldNotRepeatPrefix", "openid4vp response is invalid: the state is missing or does not match", "openid4vp response was rejected: response is invalid: the state is missing or does not match"},
		{"ShouldKeepForeignReason", "dcql query is not satisfied by the presented credentials", "openid4vp response was rejected: dcql query is not satisfied by the presented credentials"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := &openid4vp.RejectedError{Reason: tc.reason}

			assert.Equal(t, tc.expected, err.Error())
		})
	}
}

func TestComplete_Errors(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("UnknownTransaction", func(t *testing.T) {
				fixture := newResponseFixture(t, store, nil, nil, true)

				result, err := fixture.Request.Verifier.Complete(t.Context(), "unknown", "")

				assert.Nil(t, result)
				assert.ErrorIs(t, err, openid4vp.ErrTransactionNotFound)
			})

			t.Run("Pending", func(t *testing.T) {
				fixture := newResponseFixture(t, store, nil, nil, true)

				result, err := fixture.Complete(t, "")

				assert.Nil(t, result)
				assert.ErrorIs(t, err, openid4vp.ErrTransactionPending)
				assert.Equal(t, openid4vp.StatusRequested, fixture.Record(t).Status)
			})

			t.Run("WrongResponseCode", func(t *testing.T) {
				fixture := newResponseFixture(t, store, nil, nil, true)

				code := fixture.Respond(t, fixture.Payload(t))

				_, wrong := fixture.Complete(t, "wrong")
				result, err := fixture.Complete(t, code)

				assert.ErrorIs(t, wrong, openid4vp.ErrResponseCode)
				assert.NoError(t, err)
				assert.NotNil(t, result)
			})

			t.Run("EmptyResponseCode", func(t *testing.T) {
				fixture := newResponseFixture(t, store, nil, nil, true)

				fixture.Respond(t, fixture.Payload(t))

				result, err := fixture.Complete(t, "")

				assert.Nil(t, result)
				assert.ErrorIs(t, err, openid4vp.ErrResponseCode)
			})

			t.Run("CrossDevice", func(t *testing.T) {
				fixture := newResponseFixture(t, store, func(config *openid4vp.Config) {
					config.AllowCrossDevice = true
				}, func(params *openid4vp.TransactionParams) {
					params.Flow = openid4vp.FlowCrossDevice
					params.RedirectURI = ""
				}, true)

				recorder := fixture.Post(t, fixture.Encrypted(t, fixture.Payload(t), fixture.PublicKey, jose.A128GCM))
				require.Equal(t, http.StatusOK, recorder.Code)

				result, err := fixture.Complete(t, "")

				assert.NoError(t, err)
				assert.Len(t, result.Presentations["pid"], 1)
			})
		})
	}
}

func TestComplete_Expired(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, true)

			code := fixture.Respond(t, fixture.Payload(t))

			fixture.Request.Verifier.Config.Clock = offsetClock{offset: 5 * time.Minute}

			result, err := fixture.Complete(t, code)
			status, serr := fixture.Request.Verifier.Status(t.Context(), fixture.Request.TransactionID)

			assert.Nil(t, result)
			assert.ErrorIs(t, err, openid4vp.ErrTransactionNotFound)
			assert.Empty(t, status)
			assert.ErrorIs(t, serr, openid4vp.ErrTransactionNotFound)
		})
	}
}

func TestStatus(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newResponseFixture(t, store, nil, nil, false)
			verifier := fixture.Request.Verifier
			id := fixture.Request.TransactionID

			created, cerr := verifier.Status(t.Context(), id)

			require.Equal(t, http.StatusOK, fixture.Request.Fetch(t, http.MethodPost, contentTypeForm, "").Code)

			requested, rerr := verifier.Status(t.Context(), id)

			code := fixture.Respond(t, fixture.Payload(t))

			responded, perr := verifier.Status(t.Context(), id)

			_, unknown := verifier.Status(t.Context(), "unknown")

			_, err := fixture.Complete(t, code)
			require.NoError(t, err)

			_, completed := verifier.Status(t.Context(), id)

			assert.NoError(t, cerr)
			assert.NoError(t, rerr)
			assert.NoError(t, perr)
			assert.Equal(t, openid4vp.StatusCreated, created)
			assert.Equal(t, openid4vp.StatusRequested, requested)
			assert.Equal(t, openid4vp.StatusResponded, responded)
			assert.ErrorIs(t, unknown, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, completed, openid4vp.ErrTransactionNotFound)
		})
	}
}

func (f *responseFixture) Respond(t *testing.T, payload map[string]any) string {
	t.Helper()

	recorder := f.Post(t, f.Encrypted(t, payload, f.PublicKey, jose.A128GCM))
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	var body map[string]string

	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))

	return responseCode(t, body["redirect_uri"], "https://rp.example/cb?response_code=")
}
