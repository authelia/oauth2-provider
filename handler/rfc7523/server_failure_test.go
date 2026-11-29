// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestHandlerKeySetFetchFailureDoesNotSayWhatFailed(t *testing.T) {
	const location = "http://127.0.0.1:8443/secret/internal/path"

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		hint     string
	}{
		{"ShouldAnswerATransientFailureWithANeutralHint", oauth2.ErrTemporarilyUnavailable.WithHintf("Unable to fetch JSON Web Keys from location '%s'.", location), oauth2.ErrTemporarilyUnavailable, hintTryAgainLater},
		{"ShouldAnswerARateLimitedFetchWithANeutralHint", oauth2.ErrTooManyRequests.WithHintf("Unable to fetch JSON Web Keys from location '%s'.", location), oauth2.ErrTooManyRequests, hintTryAgainLater},
		{"ShouldAnswerAnUnusableLocationAsAServerError", oauth2.ErrServerError.WithHintf("Expected a successful status code from location '%s'.", location), oauth2.ErrServerError, ""},
		{"ShouldAnswerAnErrorWhichIsNotAnRFC6749ErrorAsAServerError", errors.New("no fetcher"), oauth2.ErrServerError, ""},
	}

	for _, store := range jwtBearerStores {
		t.Run(store.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					f := newJWTBearerFixture(t, store.new())

					f.handler.Config.(*oauth2.Config).JWKSFetcherStrategy = &failingJWKSFetcher{err: tc.have}

					f.trust(func(trusted *oauth2.RFC7523TrustedIssuer) {
						trusted.JSONWebKeys = nil
						trusted.JSONWebKeysURI = location
					})

					f.requester.GrantTypes = []string{consts.GrantTypeOAuthJWTBearer}
					f.requester.Form.Add(consts.FormParameterAssertion, f.createTestAssertion(f.createStandardClaim(), keyID))

					err := f.handler.HandleTokenEndpointRequest(f.ctx, f.requester)

					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))

					rfc := oauth2.ErrorToRFC6749Error(err)

					assert.Equal(t, tc.hint, rfc.HintField)

					rw := httptest.NewRecorder()

					(&oauth2.Fosite{Config: &oauth2.Config{}}).WriteAccessError(t.Context(), rw, nil, err)

					assert.Equal(t, tc.expected.CodeField, rw.Code)

					for _, value := range []string{rw.Body.String(), rfc.HintField, rfc.GetDescription()} {
						for _, disclosure := range []string{"JSON Web Key", "issuer", "127.0.0.1", "8443", "/secret/internal/path", "http://"} {
							assert.NotContains(t, value, disclosure)
						}
					}
				})
			}
		})
	}
}

func TestUnverifiedErrorOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		hint     string
	}{
		{"ShouldHideTheReasonOfARejection", oauth2.ErrInvalidGrant.WithHint("No key of the issuer verifies the grant."), oauth2.ErrInvalidGrant, hintAssertionUnverified},
		{"ShouldNotReadAServerErrorWrappingARejectionAsARejection", oauth2.ErrServerError.WithWrap(oauth2.ErrInvalidGrant), oauth2.ErrServerError, ""},
		{"ShouldNeutralizeATransientFailureWrappingARejection", oauth2.ErrTemporarilyUnavailable.WithHint("keys").WithWrap(oauth2.ErrInvalidGrant), oauth2.ErrTemporarilyUnavailable, hintTryAgainLater},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := unverifiedError(tc.have)

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, tc.hint, oauth2.ErrorToRFC6749Error(err).HintField)
		})
	}
}

type failingJWKSFetcher struct {
	err error
}

func (f *failingJWKSFetcher) Resolve(_ context.Context, _ string, _ bool) (*jose.JSONWebKeySet, error) {
	return nil, f.err
}
