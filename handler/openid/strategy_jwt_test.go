// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/clone/clonetest"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestDefaultSession_GetRequestedAt(t *testing.T) {
	testCases := []struct {
		name     string
		have     *DefaultSession
		expected time.Time
		zero     bool
	}{
		{
			"ShouldHandleZero",
			&DefaultSession{},
			time.Time{},
			true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			have := tc.have.GetRequestedAt()

			assert.Equal(t, tc.expected, have)
			assert.Equal(t, tc.zero, have.IsZero())
			assert.Equal(t, tc.zero, tc.expected.IsZero())
		})
	}
}

func TestDefaultSession_Clone(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldReturnNilForNilReceiver",
			check: func(t *testing.T) {
				var s *DefaultSession

				assert.Nil(t, s.Clone())
			},
		},
		{
			name: "ShouldPreserveNilFields",
			check: func(t *testing.T) {
				assert.Equal(t, &DefaultSession{}, (&DefaultSession{}).Clone())
			},
		},
		{
			name: "ShouldDeepCopyEveryField",
			check: func(t *testing.T) {
				now := time.Unix(1700000000, 0).UTC()

				s := &DefaultSession{
					Claims: &jwt.IDTokenClaims{
						JTI:                                 "jti",
						Issuer:                              "https://auth.example.com",
						Subject:                             "alice",
						Audience:                            []string{"client"},
						ExpirationTime:                      jwt.NewNumericDate(now.Add(time.Hour)),
						IssuedAt:                            jwt.NewNumericDate(now),
						AuthTime:                            jwt.NewNumericDate(now),
						Nonce:                               "nonce",
						SessionID:                           "sid",
						AuthenticationContextClassReference: "acr",
						AuthenticationMethodsReferences:     []string{"pwd"},
						AuthorizedParty:                     "client",
						AccessTokenHash:                     "at_hash",
						CodeHash:                            "c_hash",
						StateHash:                           "s_hash",
						Confirmation:                        map[string]any{"jwk": map[string]any{"kty": "EC"}},
						Extra:                               map[string]any{"act": map[string]any{"sub": "bob"}},
					},
					Headers:                              &jwt.Headers{Extra: map[string]any{"typ": "JWT"}},
					ExpiresAt:                            map[oauth2.TokenType]time.Time{oauth2.IDToken: now.Add(time.Hour)},
					Username:                             "alice@example",
					Subject:                              "alice",
					JWKThumbprint:                        "jkt",
					ClientCertificateThumbprint:          "x5t",
					ClientAttestationJWKThumbprint:       "attestation-jkt",
					PublicKeyJWK:                         []byte(`{"kty":"EC"}`),
					RequestedJWKThumbprint:               "requested-jkt",
					KeyBindingGranted:                    true,
					RequestedAuthenticationContextClaims: []string{"acr"},
					RefreshTokenMode:                     oauth2.RefreshTokenModeOnline,
					AccessTokenDigest:                    "digest",
					ApprovalID:                           "approval",
					UserCodeBindingSubject:               "peter",
					ExpiryDeadline:                       time.Unix(1700003600, 0).UTC(),
					RequestedAt:                          now,
					GrantID:                              "grant-1",
					GrantManagementAction:                oauth2.GrantManagementActionMerge,
					GrantGeneration:                      3,
					GrantApprovedAt:                      time.Unix(1700000000, 0).UTC(),
					GrantPermissions: &oauth2.GrantPermissions{
						Scopes: []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}, Audience: []string{"https://rs1"}}},
						Claims: []string{"email"},
						AuthorizationDetails: oauth2.AuthorizationDetails{{
							Type:       "account_information",
							Locations:  []string{"https://rs1"},
							Actions:    []string{"read"},
							DataTypes:  []string{"balances"},
							Identifier: new("account-1"),
							Privileges: []string{"admin"},
							Extra:      map[string]any{"limit": map[string]any{"currency": "EUR"}},
						}},
					},
				}

				clonetest.AssertDeepCopy(t, s, s.Clone())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestJWTStrategy_GenerateIDToken(t *testing.T) {
	config := &oauth2.Config{
		Issuer:              "https://as.example.com",
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	var j = newRS256IDTokenStrategy(config)

	second := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Second)

	testCases := []struct {
		name  string
		setup func() (requester *oauth2.AccessRequest)
		err   string
	}{
		{
			name: "ShouldPassPromptLoginWithReauthenticationInTheSameSecond",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(second.Add(800 * time.Millisecond)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: second.Add(300 * time.Millisecond),
				})

				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeLogin)

				return requester
			},
		},
		{
			name: "ShouldPassMaxAgeZeroWithReauthenticationInTheSameSecond",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(second.Add(800 * time.Millisecond)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: second.Add(300 * time.Millisecond),
				})

				requester.Form.Set(consts.FormParameterMaximumAge, "0")

				return requester
			},
		},
		{
			name: "ShouldHandleNonce",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: testSubjectPeter,
					},
					Headers: &jwt.Headers{},
				})

				requester.Form.Set(consts.FormParameterNonce, "some-secure-nonce-state")

				return requester
			},
			err: "",
		},
		{
			name: "ShouldHandleNonceAndMaxAge",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.Now(),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now(),
				})

				requester.Form.Set(consts.FormParameterNonce, "some-secure-nonce-state")
				requester.Form.Set(consts.FormParameterMaximumAge, "1234")

				return requester
			},
			err: "",
		},
		{
			name: "ShouldFailExpiresInPast",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:        testSubjectPeter,
						ExpirationTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers: &jwt.Headers{},
				})

				requester.Form.Set(consts.FormParameterNonce, "some-secure-nonce-state")

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because expiry claim can not be in the past.",
		},
		{
			name: "ShouldFailAuthMaxAgeNoAuthTime",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: testSubjectPeter,
					},
					Headers: &jwt.Headers{},
				})

				requester.Form.Set(consts.FormParameterNonce, "some-secure-nonce-state")
				requester.Form.Set(consts.FormParameterMaximumAge, "1234")

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time claim is required when max_age is set.",
		},
		{
			name: "ShouldFailEmptySubject",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims:  &jwt.IDTokenClaims{},
					Headers: &jwt.Headers{},
				})
				requester.Form.Set(consts.FormParameterNonce, "some-secure-nonce-state")

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because subject is an empty string.",
		},
		{
			name: "ShouldPassWithSubject",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: testSubjectPeter,
					},
					Headers: &jwt.Headers{},
				})

				return requester
			},
			err: "",
		},
		{
			name: "ShouldPassMaxAgeWhenSameAuthTimeAndRequestTime",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.Now(),
					},
					RequestedAt: time.Now(),
					Headers:     &jwt.Headers{},
				})
				requester.Form.Set(consts.FormParameterMaximumAge, "60")

				return requester
			},
			err: "",
		},
		{
			name: "ShouldFailAuthTimeBeforeMaxAge",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now(),
				})

				requester.Form.Set(consts.FormParameterMaximumAge, "60")

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time does not satisfy max_age time.",
		},
		{
			name: "ShouldFailPromptNoneAndAuthTimeIndicatesFreshLogin",
			setup: func() (requester *oauth2.AccessRequest) {
				now := time.Unix(1000000000, 0).UTC()

				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: &jwt.NumericDate{Time: now},
					},
					Headers:     &jwt.Headers{},
					RequestedAt: now.Add(-time.Minute),
				})

				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeNone)

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because prompt was set to 'none' but auth_time ('2001-09-09 01:46:40 +0000 UTC') happened after the authorization request ('2001-09-09 01:45:40 +0000 UTC') was registered, indicating that the user was logged in during this request which is not allowed.",
		},
		{
			name: "ShouldPassPromptNoneWithAuthTimeFreshLoginFlowRefresh",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.Now(),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeNone)
				requester.Form.Set(consts.FormParameterGrantType, consts.GrantTypeRefreshToken)
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				return requester
			},
			err: "",
		},
		{
			name: "ShouldPassPromptNoneAndAuthTimeOldLogin",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeNone)

				return requester
			},
			err: "",
		},
		{
			name: "should pass because prompt=login was requested and auth_time indicates fresh login",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.Now(),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeLogin)

				return requester
			},
			err: "",
		},
		{
			name: "ShouldFailPromptLoginAuthTimeIsBeforeRequest",
			setup: func() (requester *oauth2.AccessRequest) {
				now := time.Unix(1000000000, 0).UTC()

				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(now.Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: now.Add(-time.Minute),
				})
				requester.Form.Set(consts.FormParameterPrompt, consts.PromptTypeLogin)

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because prompt was set to 'login' but auth_time ('2001-09-09 00:46:40 +0000 UTC') happened before the authorization request ('2001-09-09 01:45:40 +0000 UTC') was registered, indicating that the user was not re-authenticated which is forbidden.",
		},
		{
			name: "ShouldPassIDTokenHintSubjectMatches",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				token, _ := j.GenerateIDToken(t.Context(), time.Duration(0), oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: testSubjectPeter,
					},
					Headers: &jwt.Headers{},
				}))
				requester.Form.Set(consts.FormParameterIDTokenHint, token)

				return requester
			},
			err: "",
		},
		{
			name: "ShouldPassIDTokenHintExpired",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				token, _ := j.GenerateIDToken(t.Context(), time.Duration(0), oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:        testSubjectPeter,
						ExpirationTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers: &jwt.Headers{},
				}))
				requester.Form.Set(consts.FormParameterIDTokenHint, token)

				return requester
			},
			err: "",
		},
		{
			name: "ShouldFailIDTokenHintDoesNotMatch",
			setup: func() (requester *oauth2.AccessRequest) {
				requester = oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject:  testSubjectPeter,
						AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
					},
					Headers:     &jwt.Headers{},
					RequestedAt: time.Now().Add(-time.Minute),
				})
				token, _ := j.GenerateIDToken(t.Context(), time.Duration(0), oauth2.NewAccessRequest(&DefaultSession{
					Claims: &jwt.IDTokenClaims{Subject: "alice"}, Headers: &jwt.Headers{},
				}))
				requester.Form.Set(consts.FormParameterIDTokenHint, token)

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Subject from authorization mismatches ID Token subject from 'id_token_hint'.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var requester *oauth2.AccessRequest

			if tc.setup != nil {
				requester = tc.setup()
			} else {
				requester = oauth2.NewAccessRequest(&DefaultSession{})
			}

			token, err := j.GenerateIDToken(t.Context(), time.Duration(0), requester)

			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.NotEmpty(t, token)
			}
		})
	}
}

func TestJWTStrategy_GenerateIDTokenAuthTime(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	j := newRS256IDTokenStrategy(config)

	const errAuthTimeMissing = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Unable to determine validity of prompt parameter because auth_time is missing in ID Token claims."

	now := time.Now().UTC().Truncate(time.Second)

	testCases := []struct {
		name     string
		prompt   string
		grant    string
		authTime *jwt.NumericDate
		expected any
		err      string
	}{
		{name: "ShouldOmitAnUnknownAuthTime", expected: nil},
		{name: "ShouldOmitAnUnknownAuthTimeOnRefresh", grant: consts.GrantTypeRefreshToken, expected: nil},
		{name: "ShouldOmitAZeroAuthTime", authTime: &jwt.NumericDate{}, expected: nil},
		{name: "ShouldOmitAZeroAuthTimeOnRefresh", grant: consts.GrantTypeRefreshToken, authTime: &jwt.NumericDate{}, expected: nil},
		{name: "ShouldOmitAnUnknownAuthTimeWithPromptConsent", prompt: consts.PromptTypeConsent, expected: nil},
		{name: "ShouldOmitAnUnknownAuthTimeWithPromptSelectAccount", prompt: consts.PromptTypeSelectAccount, expected: nil},
		{name: "ShouldKeepAKnownAuthTime", authTime: jwt.NewNumericDate(now.Add(-time.Minute)), expected: float64(now.Add(-time.Minute).Unix())},
		// OpenID Connect Core 1.0 Section 2: the 'auth_time' Claim is REQUIRED for a 'max_age' request or when it is
		// requested as an Essential Claim, "otherwise, its inclusion is OPTIONAL".
		{name: "ShouldOmitAnUnknownAuthTimeWithPromptNone", prompt: consts.PromptTypeNone, expected: nil},
		{
			name:   "ShouldFailPromptLoginWithAnUnknownAuthTime",
			prompt: consts.PromptTypeLogin + " " + consts.PromptTypeConsent,
			err:    errAuthTimeMissing,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requester := oauth2.NewAccessRequest(&DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject:  testSubjectPeter,
					AuthTime: tc.authTime,
				},
				Headers:     &jwt.Headers{},
				RequestedAt: now,
			})

			if tc.grant != "" {
				requester.GrantTypes = oauth2.Arguments{tc.grant}
			}

			if tc.prompt != "" {
				requester.Form.Set(consts.FormParameterPrompt, tc.prompt)
			}

			token, err := j.GenerateIDToken(t.Context(), time.Hour, requester)

			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			claims := map[string]any{}

			_, err = jwt.UnsafeParseSignedAny(token, &claims)
			require.NoError(t, err)

			if tc.expected == nil {
				assert.NotContains(t, claims, consts.ClaimAuthenticationTime)

				return
			}

			assert.Equal(t, tc.expected, claims[consts.ClaimAuthenticationTime])
		})
	}
}

func TestJWTStrategy_GenerateIDTokenRefreshExemption(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy := newRS256IDTokenStrategy(config)

	newSession := func() *DefaultSession {
		return &DefaultSession{
			Claims: &jwt.IDTokenClaims{
				Subject:  testSubjectPeter,
				AuthTime: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
			},
			Headers:     &jwt.Headers{},
			RequestedAt: time.Now().Add(-time.Minute),
		}
	}

	stale := url.Values{
		consts.FormParameterMaximumAge: {"60"},
		consts.FormParameterGrantType:  {consts.GrantTypeRefreshToken},
	}

	testCases := []struct {
		name  string
		setup func() oauth2.Requester
		err   string
	}{
		{
			name: "ShouldEnforceMaxAgeForAuthorizeRequestWithRefreshGrantTypeParameter",
			setup: func() oauth2.Requester {
				requester := oauth2.NewAuthorizeRequest()
				requester.Session = newSession()
				requester.Form = stale

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time does not satisfy max_age time.",
		},
		{
			name: "ShouldEnforceMaxAgeForDeviceAuthorizeRequestWithRefreshGrantTypeParameter",
			setup: func() oauth2.Requester {
				requester := oauth2.NewDeviceAuthorizeRequest()
				requester.Session = newSession()
				requester.Form = stale

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time does not satisfy max_age time.",
		},
		{
			name: "ShouldEnforceMaxAgeForAccessRequestWithoutRefreshGrantType",
			setup: func() oauth2.Requester {
				requester := oauth2.NewAccessRequest(newSession())
				requester.Form = stale
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeAuthorizationCode}

				return requester
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time does not satisfy max_age time.",
		},
		{
			name: "ShouldSkipFreshnessChecksForRefreshGrant",
			setup: func() oauth2.Requester {
				requester := oauth2.NewAccessRequest(newSession())
				requester.Form = stale
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				return requester
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := strategy.GenerateIDToken(t.Context(), time.Duration(0), tc.setup())

			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)

				return
			}

			assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.NotEmpty(t, token)
		})
	}
}

func TestJWTStrategy_GenerateIDTokenRefreshNonce(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy := newRS256IDTokenStrategy(config)

	testCases := []struct {
		name     string
		grant    string
		expected any
	}{
		{"ShouldOmitNonceForRefreshGrant", consts.GrantTypeRefreshToken, nil},
		{"ShouldSetNonceForAuthorizationCodeGrant", consts.GrantTypeAuthorizationCode, "request-form-nonce"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requester := oauth2.NewAccessRequest(&DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject: testSubjectPeter,
					Nonce:   "original-authentication-nonce",
				},
				Headers: &jwt.Headers{},
			})

			requester.GrantTypes = oauth2.Arguments{tc.grant}
			requester.Form.Set(consts.FormParameterNonce, "request-form-nonce")

			token, err := strategy.GenerateIDToken(t.Context(), time.Duration(0), requester)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			decoded, err := jwt.Parse(token, func(token *jwt.Token) (any, error) {
				return key.PublicKey, nil
			})
			require.NoError(t, err)

			assert.Equal(t, tc.expected, decoded.Claims.ToMapClaims()[consts.ClaimNonce])
		})
	}
}

func TestJWTStrategy_GenerateIDTokenFAPI2SecurityProfileClient(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy := newRS256IDTokenStrategy(config)

	testCases := []struct {
		name  string
		fapi2 bool
		err   string
	}{
		{name: "ShouldSignWithRS256ForAnotherClient"},
		{name: "ShouldNotSignWithRS256ForAFAPI2Client", fapi2: true, err: "the signing algorithm 'RS256' is not permitted"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}, FAPI2SecurityProfile: tc.fapi2}

			requester := oauth2.NewAccessRequest(&DefaultSession{
				Claims:  &jwt.IDTokenClaims{Subject: testSubjectPeter},
				Headers: &jwt.Headers{},
			})

			requester.Client = client
			requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

			token, err := strategy.GenerateIDToken(t.Context(), time.Duration(0), requester)

			logout, logoutErr := strategy.GenerateBackChannelLogoutToken(t.Context(), client, time.Minute, testSubjectPeter, "sid", []string{"client"}, nil)

			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				require.ErrorContains(t, logoutErr, tc.err)
				assert.Empty(t, token)
				assert.Empty(t, logout)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(logoutErr))
			assert.NotEmpty(t, token)
			assert.NotEmpty(t, logout)
		})
	}
}

func TestJWTStrategy_GenerateIDTokenClientAuthenticationTime(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy := newRS256IDTokenStrategy(config)

	const (
		errMaxAgeAuthTimeMissing = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time claim is required when max_age is set."
		errMaxAgeUnmet           = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time does not satisfy max_age time."
		errRequireAuthTime       = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time claim is required when the client registered require_auth_time."
	)

	now := time.Now().UTC().Truncate(time.Second)

	old := jwt.NewNumericDate(now.Add(-48 * time.Hour))

	access := func(grant string) func() oauth2.Requester {
		return func() oauth2.Requester {
			requester := oauth2.NewAccessRequest(nil)
			requester.GrantTypes = oauth2.Arguments{grant}

			return requester
		}
	}

	authorize := func() oauth2.Requester { return oauth2.NewAuthorizeRequest() }
	device := func() oauth2.Requester { return oauth2.NewDeviceAuthorizeRequest() }
	ciba := func() oauth2.Requester { return oauth2.NewRequest() }

	testCases := []struct {
		name     string
		request  func() oauth2.Requester
		form     url.Values
		maxAge   *int64
		require  bool
		authTime *jwt.NumericDate
		expected any
		err      string
	}{
		{name: "ShouldOmitAuthTimeWithoutTheMetadata", request: authorize, expected: nil},
		{name: "ShouldFailDefaultMaxAgeWithAnUnknownAuthTime", request: authorize, maxAge: new(int64(300)), err: errMaxAgeAuthTimeMissing},
		{name: "ShouldFailDefaultMaxAgeWithAnOldAuthTime", request: authorize, maxAge: new(int64(300)), authTime: old, err: errMaxAgeUnmet},
		{name: "ShouldFailDefaultMaxAgeOfZeroWithAnAuthTimeBeforeTheRequest", request: authorize, maxAge: new(int64(0)), authTime: jwt.NewNumericDate(now.Add(-time.Minute)), err: errMaxAgeUnmet},
		{name: "ShouldPassDefaultMaxAgeOfZeroWithAnAuthTimeAtTheRequest", request: authorize, maxAge: new(int64(0)), authTime: jwt.NewNumericDate(now), expected: float64(now.Unix())},
		{name: "ShouldPassDefaultMaxAgeWithARecentAuthTime", request: authorize, maxAge: new(int64(300)), authTime: jwt.NewNumericDate(now.Add(-time.Minute)), expected: float64(now.Add(-time.Minute).Unix())},
		{name: "ShouldPassTheLargestDefaultMaxAgeWithAnAuthTimeAtTheRequest", request: authorize, maxAge: new(int64(math.MaxInt64)), authTime: jwt.NewNumericDate(now), expected: float64(now.Unix())},
		{name: "ShouldPassADefaultMaxAgeJustBeyondADurationWithAnAuthTimeAtTheRequest", request: authorize, maxAge: new(int64(9223372037)), authTime: jwt.NewNumericDate(now), expected: float64(now.Unix())},
		{name: "ShouldPreferTheMaxAgeParameterOverTheDefaultMaxAge", request: authorize, form: url.Values{consts.FormParameterMaximumAge: {"259200"}}, maxAge: new(int64(300)), authTime: old, expected: float64(old.Unix())},
		{name: "ShouldFailDefaultMaxAgeForTheDeviceFlow", request: device, maxAge: new(int64(300)), authTime: old, err: errMaxAgeUnmet},
		{name: "ShouldFailDefaultMaxAgeForCIBA", request: ciba, maxAge: new(int64(300)), authTime: old, err: errMaxAgeUnmet},
		{name: "ShouldFailDefaultMaxAgeForTheAuthorizationCodeGrant", request: access(consts.GrantTypeAuthorizationCode), maxAge: new(int64(300)), authTime: old, err: errMaxAgeUnmet},
		{name: "ShouldSkipDefaultMaxAgeOnRefresh", request: access(consts.GrantTypeRefreshToken), maxAge: new(int64(300)), authTime: old, expected: float64(old.Unix())},
		{name: "ShouldSkipDefaultMaxAgeOnTokenExchange", request: access(consts.GrantTypeOAuthTokenExchange), maxAge: new(int64(300)), authTime: old, expected: float64(old.Unix())},
		{name: "ShouldSkipDefaultMaxAgeOnTokenExchangeWithAnUnknownAuthTime", request: access(consts.GrantTypeOAuthTokenExchange), maxAge: new(int64(300)), expected: nil},
		{name: "ShouldEnforceTheMaxAgeParameterOnTokenExchange", request: access(consts.GrantTypeOAuthTokenExchange), form: url.Values{consts.FormParameterMaximumAge: {"300"}}, authTime: old, err: errMaxAgeUnmet},
		{name: "ShouldFailRequireAuthTimeWithAnUnknownAuthTime", request: authorize, require: true, err: errRequireAuthTime},
		{name: "ShouldFailRequireAuthTimeWithAZeroAuthTime", request: authorize, require: true, authTime: &jwt.NumericDate{}, err: errRequireAuthTime},
		{name: "ShouldFailRequireAuthTimeWithAnUnknownAuthTimeOnRefresh", request: access(consts.GrantTypeRefreshToken), require: true, err: errRequireAuthTime},
		{name: "ShouldFailRequireAuthTimeWithAnUnknownAuthTimeOnTokenExchange", request: access(consts.GrantTypeOAuthTokenExchange), require: true, err: errRequireAuthTime},
		{name: "ShouldIncludeAuthTimeForRequireAuthTime", request: authorize, require: true, authTime: old, expected: float64(old.Unix())},
		{name: "ShouldIncludeAuthTimeForRequireAuthTimeOnRefresh", request: access(consts.GrantTypeRefreshToken), require: true, authTime: old, expected: float64(old.Unix())},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requester := tc.request()

			requester.SetSession(&DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject:  testSubjectPeter,
					AuthTime: tc.authTime,
				},
				Headers:     &jwt.Headers{},
				RequestedAt: now,
			})

			client := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "foo"}, DefaultMaxAge: tc.maxAge, RequireAuthTime: tc.require}

			switch r := requester.(type) {
			case *oauth2.AccessRequest:
				r.Client = client
			case *oauth2.AuthorizeRequest:
				r.Client = client
			case *oauth2.DeviceAuthorizeRequest:
				r.Client = client
			case *oauth2.Request:
				r.Client = client
			}

			maps.Copy(requester.GetRequestForm(), tc.form)

			token, err := strategy.GenerateIDToken(t.Context(), time.Hour, requester)

			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			claims := map[string]any{}

			_, err = jwt.UnsafeParseSignedAny(token, &claims)
			require.NoError(t, err)

			if tc.expected == nil {
				assert.NotContains(t, claims, consts.ClaimAuthenticationTime)

				return
			}

			assert.Equal(t, tc.expected, claims[consts.ClaimAuthenticationTime])
		})
	}
}

func TestJWTStrategy_GenerateIDTokenEssentialAuthTime(t *testing.T) {
	const (
		essential = `{"id_token":{"auth_time":{"essential":true}}}`
		voluntary = `{"id_token":{"auth_time":null}}`
		userinfo  = `{"userinfo":{"auth_time":{"essential":true}}}`

		errEssentialAuthTime = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate ID Token because authentication time claim is required when the 'claims' parameter requests it as an Essential Claim."
	)

	now := time.Now().UTC().Truncate(time.Second)

	known := jwt.NewNumericDate(now.Add(-48 * time.Hour))

	access := func(grant string) func() oauth2.Requester {
		return func() oauth2.Requester {
			requester := oauth2.NewAccessRequest(nil)
			requester.GrantTypes = oauth2.Arguments{grant}

			return requester
		}
	}

	authorize := func() oauth2.Requester { return oauth2.NewAuthorizeRequest() }

	testCases := []struct {
		name     string
		enforce  bool
		request  func() oauth2.Requester
		raw      string
		authTime *jwt.NumericDate
		expected any
		err      string
	}{
		{name: "ShouldIncludeEssentialAuthTime", enforce: true, request: authorize, raw: essential, authTime: known, expected: float64(known.Unix())},
		{name: "ShouldFailEssentialAuthTimeUnknown", enforce: true, request: authorize, raw: essential, err: errEssentialAuthTime},
		{name: "ShouldFailEssentialAuthTimeZero", enforce: true, request: authorize, raw: essential, authTime: &jwt.NumericDate{}, err: errEssentialAuthTime},
		{name: "ShouldIncludeEssentialAuthTimeForTheAuthorizationCodeGrant", enforce: true, request: access(consts.GrantTypeAuthorizationCode), raw: essential, authTime: known, expected: float64(known.Unix())},
		{name: "ShouldFailEssentialAuthTimeUnknownForTheAuthorizationCodeGrant", enforce: true, request: access(consts.GrantTypeAuthorizationCode), raw: essential, err: errEssentialAuthTime},
		{name: "ShouldIncludeEssentialAuthTimeOnRefresh", enforce: true, request: access(consts.GrantTypeRefreshToken), raw: essential, authTime: known, expected: float64(known.Unix())},
		{name: "ShouldFailEssentialAuthTimeUnknownOnRefresh", enforce: true, request: access(consts.GrantTypeRefreshToken), raw: essential, err: errEssentialAuthTime},
		{name: "ShouldOmitVoluntaryAuthTimeUnknown", enforce: true, request: authorize, raw: voluntary, expected: nil},
		{name: "ShouldOmitUserInfoEssentialAuthTimeUnknown", enforce: true, request: authorize, raw: userinfo, expected: nil},
		{name: "ShouldOmitAuthTimeUnknownWithoutClaims", enforce: true, request: authorize, expected: nil},
		{name: "ShouldOmitEssentialAuthTimeUnknownWhenNotEnforced", request: authorize, raw: essential, expected: nil},
		{name: "ShouldOmitEssentialAuthTimeUnknownOnRefreshWhenNotEnforced", request: access(consts.GrantTypeRefreshToken), raw: essential, expected: nil},
		{name: "ShouldIncludeEssentialAuthTimeWhenNotEnforced", request: authorize, raw: essential, authTime: known, expected: float64(known.Unix())},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				MinParameterEntropy:    oauth2.MinParameterEntropy,
				EnforceClaimsParameter: tc.enforce,
			}

			idTokenStrategy := newRS256IDTokenStrategy(config)

			requester := tc.request()

			requester.SetSession(&DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject:  testSubjectPeter,
					AuthTime: tc.authTime,
				},
				Headers:     &jwt.Headers{},
				RequestedAt: now,
			})

			client := &oauth2.DefaultClient{ID: "foo"}

			switch r := requester.(type) {
			case *oauth2.AccessRequest:
				r.Client = client
			case *oauth2.AuthorizeRequest:
				r.Client = client
			}

			if tc.raw != "" {
				claims, err := oauth2.ParseClaimsRequest(url.Values{consts.FormParameterClaims: {tc.raw}})
				require.NoError(t, err)

				requester.(oauth2.ClaimsRequester).SetClaims(claims)
			}

			token, err := idTokenStrategy.GenerateIDToken(t.Context(), time.Hour, requester)

			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			claims := map[string]any{}

			_, err = jwt.UnsafeParseSignedAny(token, &claims)
			require.NoError(t, err)

			if tc.expected == nil {
				assert.NotContains(t, claims, consts.ClaimAuthenticationTime)

				return
			}

			assert.Equal(t, tc.expected, claims[consts.ClaimAuthenticationTime])
		})
	}
}

func TestJWTStrategy_GenerateIDTokenMinimumACR(t *testing.T) {
	config := &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy := newRS256IDTokenStrategy(config)

	testCases := []struct {
		name     string
		acr      string
		form     url.Values
		defaults []string
		claims   *oauth2.ClaimsRequest
		expected any
	}{
		{name: "ShouldOmitWhenNotRequested", expected: nil},
		{name: "ShouldSetMinimumWhenRequestedValuesAreNotRecorded", form: url.Values{consts.FormParameterAuthenticationContextClassReferenceValues: {oauth2.ACRPhishingResistant}}, expected: oauth2.ACRMinimum},
		{name: "ShouldSetMinimumWhenDefaultValuesAreNotRecorded", defaults: []string{oauth2.ACRPhishingResistant}, expected: oauth2.ACRMinimum},
		{name: "ShouldOmitWhenTheACRClaimIsRequestedWithValues", defaults: []string{oauth2.ACRPhishingResistant}, claims: &oauth2.ClaimsRequest{IDToken: map[string]*oauth2.ClaimRequest{consts.ClaimAuthenticationContextClassReference: {Values: []any{oauth2.ACRPhishingResistantHardware}}}}, expected: nil},
		{name: "ShouldSetMinimumWhenTheACRClaimIsRequestedWithoutValues", defaults: []string{oauth2.ACRPhishingResistant}, claims: &oauth2.ClaimsRequest{IDToken: map[string]*oauth2.ClaimRequest{consts.ClaimAuthenticationContextClassReference: nil}}, expected: oauth2.ACRMinimum},
		{name: "ShouldKeepTheRecordedValue", acr: oauth2.ACRPhishingResistantHardware, defaults: []string{oauth2.ACRPhishingResistant}, expected: oauth2.ACRPhishingResistantHardware},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject:                             testSubjectPeter,
					AuthenticationContextClassReference: tc.acr,
				},
				Headers: &jwt.Headers{},
			}

			requester := oauth2.NewAuthorizeRequest()
			requester.Session = session
			requester.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "foo"}, DefaultACRValues: tc.defaults}
			requester.SetClaims(tc.claims)

			maps.Copy(requester.Form, tc.form)

			token, err := strategy.GenerateIDToken(t.Context(), time.Duration(0), requester)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			decoded, err := jwt.Parse(token, func(token *jwt.Token) (any, error) {
				return key.PublicKey, nil
			})
			require.NoError(t, err)

			assert.Equal(t, tc.expected, decoded.Claims.ToMapClaims()[consts.ClaimAuthenticationContextClassReference])
			assert.Equal(t, tc.acr, session.Claims.AuthenticationContextClassReference)
		})
	}
}

func TestDefaultSession_MarshalJSON(t *testing.T) {
	testCases := []struct {
		name     string
		have     *DefaultSession
		expected string
	}{
		{
			"ShouldHandleEmptyTime",
			&DefaultSession{
				Claims:      nil,
				Headers:     nil,
				ExpiresAt:   nil,
				Username:    "",
				Subject:     "",
				RequestedAt: time.Time{},
			},
			`{"requested_at":"0001-01-01T00:00:00Z"}`,
		},
		{
			"ShouldHandleTimeValue",
			&DefaultSession{
				Claims:      nil,
				Headers:     nil,
				ExpiresAt:   nil,
				Username:    "",
				Subject:     "",
				RequestedAt: time.Unix(1743845057, 1000).UTC(),
			},
			`{"requested_at":"2025-04-05T09:24:17.000001Z"}`,
		},
		{
			"ShouldHandleRequestedAuthenticationContextClaims",
			&DefaultSession{
				RequestedAt:                          time.Time{},
				RequestedAuthenticationContextClaims: []string{consts.ClaimAuthenticationContextClassReference, consts.ClaimAuthenticationTime},
			},
			`{"requested_at":"0001-01-01T00:00:00Z","requested_authentication_context_claims":["acr","auth_time"]}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, string(data))

			actual := &DefaultSession{}

			require.NoError(t, json.Unmarshal(data, actual))

			assert.Equal(t, tc.have, actual)
		})
	}
}

func TestDefaultStrategy_GenerateIDTokenConfirmation(t *testing.T) {
	const rawJWK = `{"crv":"P-256","kty":"EC","x":"x","y":"y"}`

	newSession := func(jwk []byte) *DefaultSession {
		session := NewDefaultSession()
		session.Claims.Subject = "peter"
		session.SetDPoPJWKThumbprint("thumbprint")
		session.SetRequestedDPoPJWKThumbprint("thumbprint")
		session.SetOIDCKeyBindingGranted(true)

		if jwk != nil {
			session.SetDPoPPublicKeyJWK(jwk)
		}

		return session
	}

	t.Run("ShouldEmitConfirmationForBoundGrant", func(t *testing.T) {
		idTokenStrategy, config := newTestIDTokenStrategy(t)
		config.OIDCKeyBindingEnabled = true
		config.DPoPEnabled = true

		session := newSession([]byte(rawJWK))

		request := oauth2.NewAccessRequest(session)
		request.Client = &oauth2.DefaultClient{ID: "client"}
		request.GrantTypes = oauth2.Arguments{consts.GrantTypeAuthorizationCode}
		request.GrantedScope = oauth2.Arguments{consts.ScopeOpenID, consts.ScopeBoundKey}

		ctx := context.WithValue(t.Context(), oauth2.AccessRequestContextKey, oauth2.AccessRequester(request))

		token, err := idTokenStrategy.GenerateIDToken(ctx, time.Hour, request)
		require.NoError(t, err)

		assert.Equal(t, jwt.JSONWebTokenTypeDPoPIDToken, headerTypeOf(t, token))
		assert.Contains(t, string(payloadOf(t, token)), `"cnf"`)
	})

	t.Run("ShouldNotEmitConfirmationWithoutAccessRequestInContext", func(t *testing.T) {
		idTokenStrategy, config := newTestIDTokenStrategy(t)
		config.OIDCKeyBindingEnabled = true
		config.DPoPEnabled = true

		session := newSession([]byte(rawJWK))

		request := oauth2.NewAccessRequest(session)
		request.Client = &oauth2.DefaultClient{ID: "client"}
		request.GrantTypes = oauth2.Arguments{consts.GrantTypeAuthorizationCode}
		request.GrantedScope = oauth2.Arguments{consts.ScopeOpenID, consts.ScopeBoundKey}

		token, err := idTokenStrategy.GenerateIDToken(t.Context(), time.Hour, request)
		require.NoError(t, err)

		assert.NotContains(t, string(payloadOf(t, token)), `"cnf"`)
	})
}

func TestDefaultStrategy_GenerateIDTokenRefusesSigningAlgorithmNone(t *testing.T) {
	jwks := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{Key: gen.MustES256Key().Public(), KeyID: "enc", Use: consts.JSONWebTokenUseEncryption, Algorithm: string(jose.ECDH_ES_A128KW)},
		},
	}

	testCases := []struct {
		name   string
		client *oauth2.DefaultRegisteredClient
	}{
		{
			name: "ShouldRefuseNone",
			client: &oauth2.DefaultRegisteredClient{
				DefaultClient:            &oauth2.DefaultClient{ID: "client"},
				IDTokenSignedResponseAlg: consts.JSONWebTokenAlgNone,
			},
		},
		{
			name: "ShouldRefuseNoneWhenEncrypted",
			client: &oauth2.DefaultRegisteredClient{
				DefaultClient:               &oauth2.DefaultClient{ID: "client"},
				JSONWebKeys:                 jwks,
				IDTokenSignedResponseAlg:    consts.JSONWebTokenAlgNone,
				IDTokenEncryptedResponseAlg: string(jose.ECDH_ES_A128KW),
				IDTokenEncryptedResponseEnc: string(jose.A128GCM),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idTokenStrategy, _ := newTestIDTokenStrategy(t)

			session := NewDefaultSession()
			session.Claims.Subject = "peter"

			request := oauth2.NewAccessRequest(session)
			request.Client = tc.client
			request.GrantTypes = oauth2.Arguments{consts.GrantTypeAuthorizationCode}
			request.GrantedScope = oauth2.Arguments{consts.ScopeOpenID}

			token, err := idTokenStrategy.GenerateIDToken(t.Context(), time.Hour, request)

			assert.ErrorContains(t, err, "the signing algorithm 'none' is not permitted")
			assert.Empty(t, token)

			token, err = idTokenStrategy.GenerateBackChannelLogoutToken(t.Context(), tc.client, time.Minute, "peter", "sid", []string{"client"}, nil)

			assert.ErrorContains(t, err, "the signing algorithm 'none' is not permitted")
			assert.Empty(t, token)
		})
	}
}

func headerTypeOf(t *testing.T, token string) string {
	t.Helper()

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)

	header := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &header))

	typ, _ := header[jwt.JSONWebTokenHeaderType].(string)

	return typ
}

func payloadOf(t *testing.T, token string) []byte {
	t.Helper()

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	return raw
}

func newTestIDTokenStrategy(t *testing.T) (strategy *DefaultStrategy, config *oauth2.Config) {
	t.Helper()

	config = &oauth2.Config{
		MinParameterEntropy: oauth2.MinParameterEntropy,
	}

	strategy = newRS256IDTokenStrategy(config)

	return strategy, config
}

func newRS256IDTokenStrategy(config *oauth2.Config) *DefaultStrategy {
	return &DefaultStrategy{
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
		},
		Config: config,
	}
}

func TestJWTStrategy_GenerateIDTokenNullClaims(t *testing.T) {
	testCases := []struct {
		name     string
		preserve bool
	}{
		{"ShouldRemove", false},
		{"ShouldPreserveWhenConfigured", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				MinParameterEntropy:       oauth2.MinParameterEntropy,
				PreserveIDTokenNullClaims: tc.preserve,
			}

			strategy := newRS256IDTokenStrategy(config)

			var groups []string

			session := &DefaultSession{
				Claims: &jwt.IDTokenClaims{
					Subject: testSubjectPeter,
					Extra:   map[string]any{"department": nil, "groups": groups, "roles": []any{nil}, "title": ""},
				},
				Headers: &jwt.Headers{},
			}

			requester := oauth2.NewAuthorizeRequest()
			requester.Session = session
			requester.Client = &oauth2.DefaultClient{ID: "foo"}

			token, err := strategy.GenerateIDToken(t.Context(), time.Duration(0), requester)
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			decoded, err := jwt.Parse(token, func(token *jwt.Token) (any, error) {
				return key.PublicKey, nil
			})
			require.NoError(t, err)

			actual := decoded.Claims.ToMapClaims()

			assert.Equal(t, testSubjectPeter, actual[consts.ClaimSubject])
			assert.Equal(t, []any{nil}, actual["roles"])
			assert.Equal(t, "", actual["title"])

			for _, name := range []string{"department", "groups"} {
				value, ok := actual[name]

				assert.Equal(t, tc.preserve, ok, name)
				assert.Nil(t, value, name)
			}

			assert.Contains(t, session.Claims.Extra, "department", "the claims of the session must not be modified")
		})
	}
}
