// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// TestAuthTimeRequirements holds the validator and the strategy to the same decision for every combination of the
// parameters and metadata which concern the 'auth_time' claim.
//
// OpenID Connect Core 1.0 Section 2: "When a max_age request is made or when auth_time is requested as an Essential
// Claim, then this Claim is REQUIRED; otherwise, its inclusion is OPTIONAL".
//
//nolint:gocyclo
func TestAuthTimeRequirements(t *testing.T) {
	const (
		maxAgeNone      = "NoMaxAge"
		maxAgeParameter = "MaxAge"
		maxAgeDefault   = "DefaultMaxAge"

		timeOld     = "BeforeTheRequest"
		timeRequest = "AtTheRequest"
		timeDuring  = "DuringTheRequest"
		timeUnset   = "Unset"
		timeZero    = "Zero"
	)

	rat := time.Now().UTC().Truncate(time.Second)

	authTimes := map[string]*jwt.NumericDate{
		timeOld:     jwt.NewNumericDate(rat.Add(-10 * time.Second)),
		timeRequest: jwt.NewNumericDate(rat),
		timeDuring:  jwt.NewNumericDate(rat.Add(2 * time.Second)),
		timeUnset:   nil,
		timeZero:    {},
	}

	for _, prompt := range []string{"", consts.PromptTypeNone, consts.PromptTypeLogin} {
		for _, maxAge := range []string{maxAgeNone, maxAgeParameter, maxAgeDefault} {
			for _, essential := range []bool{false, true} {
				for _, enforce := range []bool{false, true} {
					for _, requireAuthTime := range []bool{false, true} {
						for name, authTime := range authTimes {
							unknown := name == timeUnset || name == timeZero
							required := maxAge != maxAgeNone || requireAuthTime || (essential && enforce)

							var expected string

							switch {
							case unknown && required && prompt == consts.PromptTypeNone:
								expected = oauth2.ErrLoginRequired.ErrorField
							case unknown && (maxAge != maxAgeNone || requireAuthTime):
								expected = oauth2.ErrServerError.ErrorField
							case unknown && prompt == consts.PromptTypeLogin:
								expected = oauth2.ErrLoginRequired.ErrorField
							case unknown && required:
								expected = oauth2.ErrServerError.ErrorField
							case prompt == consts.PromptTypeLogin && name == timeOld:
								expected = oauth2.ErrLoginRequired.ErrorField
							case prompt == consts.PromptTypeNone && name == timeDuring:
								expected = oauth2.ErrLoginRequired.ErrorField
							}

							newRequest := func() *oauth2.Request {
								client := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}, RequireAuthTime: requireAuthTime}
								request := &oauth2.Request{Client: client, Form: url.Values{}, Session: newAuthTimeTestSession(authTime, rat)}

								if prompt != "" {
									request.Form.Set(consts.FormParameterPrompt, prompt)
								}

								switch maxAge {
								case maxAgeParameter:
									request.Form.Set(consts.FormParameterMaximumAge, "60")
								case maxAgeDefault:
									client.DefaultMaxAge = new(int64(60))
								}

								if essential {
									request.SetClaims(&oauth2.ClaimsRequest{IDToken: map[string]*oauth2.ClaimRequest{consts.ClaimAuthenticationTime: {Essential: true}}})
								}

								return request
							}

							t.Run(fmt.Sprintf("Prompt=%s/%s/Essential=%t/Enforced=%t/RequireAuthTime=%t/%s", prompt, maxAge, essential, enforce, requireAuthTime, name), func(t *testing.T) {
								config := &oauth2.Config{MinParameterEntropy: oauth2.MinParameterEntropy, EnforceClaimsParameter: enforce}
								strategy := newRS256IDTokenStrategy(config)
								validator := NewOpenIDConnectRequestValidator(strategy, config)

								authorize := oauth2.NewAuthorizeRequest()
								authorize.Request = *newRequest()
								authorize.ResponseTypes = oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow}

								_, err := validator.ValidatePrompt(t.Context(), authorize)
								if err == nil {
									err = validator.ValidateClaims(t.Context(), authorize)
								}

								token, issueErr := strategy.GenerateIDToken(t.Context(), time.Hour, newRequest())

								if expected == "" {
									assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
									assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(issueErr))
									assertAuthTimeClaim(t, token, authTime, unknown)
								} else {
									assert.Equal(t, expected, authTimeTestErrorCode(err))
									assert.Equal(t, oauth2.ErrServerError.ErrorField, authTimeTestErrorCode(issueErr))
								}

								refresh := oauth2.NewAccessRequest(nil)
								refresh.Request = *newRequest()
								refresh.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

								token, err = strategy.GenerateIDToken(t.Context(), time.Hour, refresh)

								if unknown && (requireAuthTime || (essential && enforce)) {
									assert.Equal(t, oauth2.ErrServerError.ErrorField, authTimeTestErrorCode(err))

									return
								}

								assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
								assertAuthTimeClaim(t, token, authTime, unknown)
							})
						}
					}
				}
			}
		}
	}
}

// TestPromptNoneRequiresRequestedAt ensures a 'prompt' value of 'none' is refused without a requested at time whether or
// not the time of the authentication is known.
func TestPromptNoneRequiresRequestedAt(t *testing.T) {
	testCases := []struct {
		name     string
		authTime *jwt.NumericDate
	}{
		{"ShouldRefuseAKnownAuthTime", jwt.NewNumericDate(time.Now().Add(-time.Minute))},
		{"ShouldRefuseAnUnsetAuthTime", nil},
		{"ShouldRefuseAZeroAuthTime", &jwt.NumericDate{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{MinParameterEntropy: oauth2.MinParameterEntropy}
			strategy := newRS256IDTokenStrategy(config)

			request := &oauth2.Request{
				Client:  &oauth2.DefaultClient{ID: "client"},
				Form:    url.Values{consts.FormParameterPrompt: {consts.PromptTypeNone}},
				Session: newAuthTimeTestSession(tc.authTime, time.Time{}),
			}

			_, err := NewOpenIDConnectRequestValidator(strategy, config).ValidateSession(t.Context(), request)

			assert.Equal(t, oauth2.ErrServerError.ErrorField, authTimeTestErrorCode(err))

			_, err = strategy.GenerateIDToken(t.Context(), time.Hour, request)

			assert.Equal(t, oauth2.ErrServerError.ErrorField, authTimeTestErrorCode(err))
		})
	}
}

func newAuthTimeTestSession(authTime *jwt.NumericDate, rat time.Time) (session *DefaultSession) {
	claims := &jwt.IDTokenClaims{Subject: testSubjectPeter, AuthTime: authTime}

	return &DefaultSession{Subject: testSubjectPeter, Claims: claims.Clone(), Headers: &jwt.Headers{}, RequestedAt: rat}
}

func authTimeTestErrorCode(err error) (code string) {
	if err == nil {
		return ""
	}

	return oauth2.ErrorToRFC6749Error(err).ErrorField
}

func assertAuthTimeClaim(t *testing.T, token string, authTime *jwt.NumericDate, unknown bool) {
	t.Helper()

	claims := map[string]any{}

	_, err := jwt.UnsafeParseSignedAny(token, &claims)
	require.NoError(t, err)

	if unknown {
		assert.NotContains(t, claims, consts.ClaimAuthenticationTime)

		return
	}

	assert.Equal(t, float64(authTime.Unix()), claims[consts.ClaimAuthenticationTime])
}
