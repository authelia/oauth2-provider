// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/ssfreceiver"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestReceiverIssuedAtAheadOverStore(t *testing.T) {
	const day = 24 * time.Hour

	for _, st := range testStores() {
		t.Run(st.name, func(t *testing.T) {
			t.Run("ShouldKnowSETIssuedAtTheBoundUntilRefusedAsTooOld", func(t *testing.T) {
				now := time.Now().Truncate(time.Second)
				clock := func() time.Time { return now }

				p := newTestStorePush(t, testStore{new: func(func() time.Time) ssfreceiver.Storage { return st.new(clock) }})

				p.receiver.SetClock(clock)

				token := p.sign(t, testSessionRevokedClaims(p.server.URL, "jti-1", now.Add(ssfreceiver.DefaultMaxTokenAhead).Unix()))
				start := now

				for _, elapsed := range []time.Duration{0, time.Second, day, 180 * day, 365 * day, 394 * day, 395*day - time.Second, 395 * day} {
					now = start.Add(elapsed)

					rw, err := p.push(t, token)

					require.NoError(t, err, elapsed)
					assert.Equal(t, http.StatusAccepted, rw.Code, elapsed)
					assert.Len(t, p.handler.events, 1, elapsed)
				}

				for _, elapsed := range []time.Duration{395*day + time.Second, 396 * day, 800 * day} {
					now = start.Add(elapsed)

					rw, err := p.push(t, token)

					require.NoError(t, err, elapsed)
					assert.Equal(t, http.StatusBadRequest, rw.Code, elapsed)
					assert.JSONEq(t, `{"err":"invalid_request","description":"The SET was issued too long ago."}`, rw.Body.String(), elapsed)
					assert.Len(t, p.handler.events, 1, elapsed)
				}
			})

			limited := testStore{new: func(clock func() time.Time) ssfreceiver.Storage { return testYearLimitStore{Storage: st.new(clock)} }}

			issued := map[string]any{
				"Integer":      int64(9000000000000000000),
				"Float":        1e300,
				"Milliseconds": time.Now().UnixMilli(),
				"PastTheBound": time.Now().Add(ssfreceiver.DefaultMaxTokenAhead + time.Hour).Unix(),
			}

			t.Run("ShouldRefuseOnPush", func(t *testing.T) {
				for name, iat := range issued {
					t.Run(name, func(t *testing.T) {
						p := newTestStorePush(t, limited)

						token := p.sign(t, testSessionRevokedClaims(p.server.URL, "jti-1", iat))

						for range 2 {
							rw, err := p.push(t, token)

							require.NoError(t, err)
							assert.Equal(t, http.StatusBadRequest, rw.Code)
							assert.Equal(t, "application/json", rw.Header().Get("Content-Type"))
							assert.JSONEq(t, `{"err":"invalid_request","description":"The SET was issued too far ahead of the current time."}`, rw.Body.String())
						}

						assert.Empty(t, p.handler.events)
						assert.Empty(t, p.handler.resolved)

						known, err := p.store.IsSSFReceiverTokenKnown(t.Context(), p.server.URL, testStreamID, "jti-1")

						require.NoError(t, err)
						assert.False(t, known)
					})
				}
			})

			t.Run("ShouldReportOnPoll", func(t *testing.T) {
				for name, iat := range issued {
					t.Run(name, func(t *testing.T) {
						p := newTestStorePoll(t, limited)

						for range 2 {
							p.respond(false, "jti-1", p.set(t, p.key, "jti-1", map[string]any{"iat": iat}), "jti-2", p.sessionRevoked(t, "jti-2"))

							result := p.poll(t, ssfreceiver.PollRequest{})

							assert.Equal(t, []string{"jti-2"}, result.Ack)
							assert.Empty(t, result.Unacknowledged)
							require.Len(t, result.SetErrs, 1)
							assert.Equal(t, ssfreceiver.SetErrorInvalidRequest, result.SetErrs["jti-1"].Err)
							assert.Equal(t, "The SET was issued too far ahead of the current time.", result.SetErrs["jti-1"].Description)
						}

						assert.Equal(t, []string{"jti-2"}, p.handler.handled())
						assert.False(t, p.known(t, "jti-1"))
						assert.True(t, p.known(t, "jti-2"))
					})
				}
			})

			t.Run("ShouldRefuseVerificationOnPush", func(t *testing.T) {
				for name, iat := range issued {
					t.Run(name, func(t *testing.T) {
						p := newTestStorePush(t, limited)

						require.NoError(t, p.store.SetSSFReceiverStreamVerificationState(t.Context(), p.server.URL, testStreamID, "expected", time.Now()))

						claims := testSessionRevokedClaims(p.server.URL, "jti-1", iat)

						claims["sub_id"] = map[string]any{"format": "opaque", "id": testStreamID}
						claims["events"] = map[string]any{jwt.SecurityEventTypeSSFVerification: map[string]any{"state": "expected"}}

						rw, err := p.push(t, p.sign(t, claims))

						require.NoError(t, err)
						assert.Equal(t, http.StatusBadRequest, rw.Code)
						assert.JSONEq(t, `{"err":"invalid_request","description":"The SET was issued too far ahead of the current time."}`, rw.Body.String())

						stored := p.stored(t)

						assert.True(t, stored.VerifiedAt.IsZero())
						assert.Equal(t, "expected", stored.VerificationState)
						assert.False(t, stored.VerificationRequestedAt.IsZero())
					})
				}
			})
		})
	}
}

// testYearLimitStore refuses to remember a received SET until a time past the year 9999, as a SQL store does.
type testYearLimitStore struct {
	ssfreceiver.Storage
}

func (s testYearLimitStore) MarkSSFReceiverTokenReceived(ctx context.Context, issuer, streamID, jti string, expiresAt time.Time) (err error) {
	if expiresAt.Year() > 9999 {
		return errors.New("the datetime value is out of range")
	}

	return s.Storage.MarkSSFReceiverTokenReceived(ctx, issuer, streamID, jti, expiresAt)
}

func testSessionRevokedClaims(issuer, jti string, iat any) map[string]any {
	return map[string]any{
		"iss":    issuer,
		"aud":    "https://rx.example.com",
		"iat":    iat,
		"jti":    jti,
		"sub_id": map[string]any{"format": "email", "email": "user@example.com"},
		"events": map[string]any{jwt.SecurityEventTypeCAEPSessionRevoked: map[string]any{"event_timestamp": time.Now().Unix()}},
	}
}

func (p *testStorePush) sign(t *testing.T, claims map[string]any) (token string) {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.key}, (&jose.SignerOptions{}).WithType("secevent+jwt").WithHeader("kid", "sig-1"))
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signature, err := signer.Sign(payload)
	require.NoError(t, err)

	token, err = signature.CompactSerialize()
	require.NoError(t, err)

	return token
}

func (p *testStorePush) push(t *testing.T, token string) (rw *httptest.ResponseRecorder, err error) {
	t.Helper()

	r := httptest.NewRequest(http.MethodPost, testPushURL, strings.NewReader(token))

	r.Header.Set("Content-Type", "application/secevent+jwt")
	r.Header.Set("Authorization", testPushSecret)

	record, err := p.store.GetSSFReceiverStreamByPushEndpoint(t.Context(), testPushURL)
	require.NoError(t, err)

	rw = httptest.NewRecorder()

	err = p.receiver.HandlePush(t.Context(), rw, r, record)

	return rw, err
}
