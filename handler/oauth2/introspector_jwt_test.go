// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestIntrospectJWT(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
		},
		Config: config,
	}

	validator := &StatelessJWTValidator{
		StatelessJWTStrategy: strategy,
		Config: &oauth2.Config{
			ScopeStrategy: oauth2.HierarchicScopeStrategy,
		},
	}

	testCases := []struct {
		name     string
		token    func(t *testing.T) string
		err      error
		expected string
		scopes   []string
	}{
		{
			name: "ShouldFailTokenExpired",
			token: func(t *testing.T) string {
				token := jwtExpiredCase(oauth2.AccessToken, time.Unix(1726972738, 0))
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)
				require.NoError(t, err)

				return tokenString
			},
			err:      oauth2.ErrTokenExpired,
			expected: "Token expired. The token expired. Token expired at 1726969138.",
		},
		{
			name: "ShouldPassScopeGranted",
			token: func(t *testing.T) string {
				token := jwtValidCase(oauth2.AccessToken)
				token.GrantedScope = []string{"foo", "bar"}
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)

				require.NoError(t, err)

				return tokenString
			},
			scopes: []string{"foo"},
		},
		{
			name: "ShouldFailWrongTyp",
			token: func(t *testing.T) string {
				token := jwtInvalidTypCase(oauth2.AccessToken)
				token.GrantedScope = []string{"foo", "bar"}
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)

				require.NoError(t, err)

				return tokenString
			},
			scopes:   []string{"foo"},
			err:      oauth2.ErrRequestUnauthorized,
			expected: "The request could not be authorized. Check that you provided valid credentials in the right format. The provided token is not a valid RFC9068 JWT Profile Access Token as it is missing the header 'typ' value of 'at+jwt'.",
		},
		{
			name: "ShouldFailScopeNotGranted",
			token: func(t *testing.T) string {
				token := jwtValidCase(oauth2.AccessToken)
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)
				require.NoError(t, err)

				return tokenString
			},
			scopes:   []string{"foo"},
			err:      oauth2.ErrInvalidScope,
			expected: "The requested scope is invalid, unknown, or malformed. The request scope 'foo' has not been granted or is not allowed to be requested.",
		},
		{
			name: "ShouldFailInvalidSignature",
			token: func(t *testing.T) string {
				token := jwtValidCase(oauth2.AccessToken)
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)
				require.NoError(t, err)

				parts := strings.Split(tokenString, ".")
				require.Len(t, parts, 3, "%s - %v", tokenString, parts)
				dec, err := base64.RawURLEncoding.DecodeString(parts[1])
				require.NoError(t, err)

				s := strings.ReplaceAll(string(dec), "peter", "piper")
				parts[1] = base64.RawURLEncoding.EncodeToString([]byte(s))

				return strings.Join(parts, ".")
			},
			err:      oauth2.ErrTokenSignatureMismatch,
			expected: "Token signature mismatch. Check that you provided a valid token in the right format. Token has an invalid signature.",
		},
		{
			name: "ShouldPass",
			token: func(t *testing.T) string {
				token := jwtValidCase(oauth2.AccessToken)
				tokenString, _, err := strategy.GenerateAccessToken(t.Context(), token)
				require.NoError(t, err)

				return tokenString
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.scopes == nil {
				tc.scopes = []string{}
			}

			areq := oauth2.NewAccessRequest(nil)
			_, err := validator.IntrospectToken(t.Context(), tc.token(t), oauth2.AccessToken, areq, tc.scopes)

			if tc.err != nil {
				assert.EqualError(t, err, tc.err.Error())
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
			} else {
				require.NoError(t, err)
				assert.Equal(t, "peter", areq.Session.GetSubject())
			}
		})
	}
}

func TestIntrospectJWTRecoversDPoPBinding(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		DPoPEnabled:                   true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
		},
		Config: config,
	}

	validator := &StatelessJWTValidator{
		StatelessJWTStrategy: strategy,
		Config: &oauth2.Config{
			ScopeStrategy: oauth2.HierarchicScopeStrategy,
		},
	}

	testCases := []struct {
		name     string
		jkt      string
		expected string
	}{
		{"ShouldRecoverBindingWhenDPoPBound", "test-jkt", "test-jkt"},
		{"ShouldReportUnboundWhenNotDPoPBound", "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := jwtValidCase(oauth2.AccessToken)

			if tc.jkt != "" {
				r.GetSession().(oauth2.DPoPBoundSession).SetDPoPJWKThumbprint(tc.jkt)
			}

			tokenString, _, err := strategy.GenerateAccessToken(t.Context(), r)
			require.NoError(t, err)

			areq := oauth2.NewAccessRequest(nil)

			_, err = validator.IntrospectToken(t.Context(), tokenString, oauth2.AccessToken, areq, []string{})
			require.NoError(t, err)

			bound, ok := areq.GetSession().(oauth2.DPoPBoundSession)
			require.True(t, ok, "expected the merged session to support DPoP binding, got %T", areq.GetSession())
			assert.Equal(t, tc.expected, bound.GetDPoPJWKThumbprint())
		})
	}
}

func TestIntrospectJWTRecoversMTLSBinding(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		MTLSEnabled:                   true,
		DPoPEnabled:                   true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
		},
		Config: config,
	}

	validator := &StatelessJWTValidator{
		StatelessJWTStrategy: strategy,
		Config: &oauth2.Config{
			ScopeStrategy: oauth2.HierarchicScopeStrategy,
		},
	}

	testCases := []struct {
		name     string
		x5t      string
		jkt      string
		expected string
	}{
		{name: "ShouldRecoverBindingWhenCertificateBound", x5t: "test-x5t", expected: "test-x5t"},
		{name: "ShouldRecoverBindingWhenBoundByBoth", x5t: "test-x5t", jkt: "test-jkt", expected: "test-x5t"},
		{name: "ShouldReportUnboundWhenNotCertificateBound", expected: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := jwtValidCase(oauth2.AccessToken)

			if tc.x5t != "" {
				r.GetSession().(oauth2.MTLSBoundSession).SetClientCertificateSHA256Thumbprint(tc.x5t)
			}

			if tc.jkt != "" {
				r.GetSession().(oauth2.DPoPBoundSession).SetDPoPJWKThumbprint(tc.jkt)
			}

			tokenString, _, err := strategy.GenerateAccessToken(t.Context(), r)
			require.NoError(t, err)

			areq := oauth2.NewAccessRequest(nil)

			_, err = validator.IntrospectToken(t.Context(), tokenString, oauth2.AccessToken, areq, []string{})
			require.NoError(t, err)

			bound, ok := areq.GetSession().(oauth2.MTLSBoundSession)
			require.True(t, ok, "expected the merged session to support mutual-TLS binding, got %T", areq.GetSession())
			assert.Equal(t, tc.expected, bound.GetClientCertificateSHA256Thumbprint())

			assert.Equal(t, tc.jkt, areq.GetSession().(oauth2.DPoPBoundSession).GetDPoPJWKThumbprint())
		})
	}
}

func TestIntrospectJWTRecoversClientID(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
		},
		Config: config,
	}

	validator := &StatelessJWTValidator{
		StatelessJWTStrategy: strategy,
		Config: &oauth2.Config{
			ScopeStrategy: oauth2.HierarchicScopeStrategy,
		},
	}

	r := jwtValidCase(oauth2.AccessToken)
	r.Client = &oauth2.DefaultClient{ID: "client-abc"}

	tokenString, _, err := strategy.GenerateAccessToken(t.Context(), r)
	require.NoError(t, err)

	areq := oauth2.NewAccessRequest(nil)

	_, err = validator.IntrospectToken(t.Context(), tokenString, oauth2.AccessToken, areq, []string{})
	require.NoError(t, err)

	require.NotNil(t, areq.GetClient())
	assert.Equal(t, "client-abc", areq.GetClient().GetID())
}

func TestIntrospectJWTAuthorizationDetails(t *testing.T) {
	details := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}}}

	testCases := []struct {
		name     string
		handlers []oauth2.AuthorizationDetailsTypeHandler
		expected oauth2.AuthorizationDetails
	}{
		{name: "ShouldRecoverWhenEnabled", handlers: []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}, expected: details},
		{name: "ShouldNotRecoverWhenDisabled"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				EnforceJWTProfileAccessTokens: true,
				GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
			}

			strategy := &JWTProfileCoreStrategy{
				HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
				Strategy: &jwt.DefaultStrategy{
					Config: config,
					Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
				},
				Config: config,
			}

			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: strategy,
				Config: &oauth2.Config{
					ScopeStrategy:                    oauth2.HierarchicScopeStrategy,
					AuthorizationDetailsTypeHandlers: tc.handlers,
				},
			}

			r := jwtValidCase(oauth2.AccessToken)
			r.SetGrantedAuthorizationDetails(details)

			tokenString, _, err := strategy.GenerateAccessToken(t.Context(), r)
			require.NoError(t, err)

			areq := oauth2.NewAccessRequest(nil)

			_, err = validator.IntrospectToken(t.Context(), tokenString, oauth2.AccessToken, areq, []string{})
			require.NoError(t, err)

			assert.Equal(t, tc.expected, areq.GetGrantedAuthorizationDetails())
			assert.Equal(t, tc.expected, areq.GetRequestedAuthorizationDetails())
		})
	}
}

func TestAccessTokenJWTToRequestIgnoresAuthorizationDetails(t *testing.T) {
	token := &jwt.Token{
		Claims: jwt.MapClaims{
			consts.ClaimAuthorizationDetails: []any{map[string]any{"type": internal.AuthorizationDetailsTypePaymentInitiation, "actions": []any{testRARActionInitiate}}},
		},
	}

	assert.Nil(t, AccessTokenJWTToRequest(token).GetGrantedAuthorizationDetails())
}

func TestStatelessJWTValidatorFAPI2SecurityProfile(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())},
		Config:           config,
	}

	const id = "fapi2-client"

	request := jwtValidCase(oauth2.AccessToken)
	request.Client.(*oauth2.DefaultClient).ID = id

	token, _, err := strategy.GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)

	testCases := []struct {
		name    string
		profile bool
		clients oauth2.ClientGetter
		err     error
	}{
		{name: "ShouldValidateWithoutClients"},
		{name: "ShouldValidateForAnotherClient", clients: statelessClients{id: &oauth2.DefaultClient{ID: id}}},
		{name: "ShouldValidateForAnUnregisteredClient", clients: statelessClients{}},
		{name: "ShouldDeferForAFAPI2Client", clients: statelessClients{id: &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: id}, FAPI2SecurityProfile: true}}, err: oauth2.ErrUnknownRequest},
		{name: "ShouldDeferForAFAPI2Server", profile: true, err: oauth2.ErrUnknownRequest},
		{name: "ShouldDeferWhenTheClientLookupFails", clients: statelessClientsFailure{}, err: oauth2.ErrUnknownRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: strategy,
				Config:               &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy, FAPI2SecurityProfile: tc.profile},
				Clients:              tc.clients,
			}

			use, err := validator.IntrospectToken(t.Context(), token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, use)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, oauth2.AccessToken, use)
		})
	}
}

func TestStatelessJWTValidatorCarriesTheRegisteredClient(t *testing.T) {
	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())},
		Config:           config,
	}

	issue := func(t *testing.T, id string) string {
		t.Helper()

		request := jwtValidCase(oauth2.AccessToken)
		request.Client.(*oauth2.DefaultClient).ID = id
		request.GrantedScope = oauth2.Arguments{"orders"}

		token, _, err := strategy.GenerateAccessToken(t.Context(), request)
		require.NoError(t, err)

		return token
	}

	const id = "scoped-client"

	registered := &scopeStrategyClient{DefaultClient: &oauth2.DefaultClient{ID: id}, strategy: oauth2.HierarchicScopeStrategy}

	testCases := []struct {
		name     string
		id       string
		clients  oauth2.ClientGetter
		scopes   []string
		err      error
		expected oauth2.Client
	}{
		{name: "ShouldApplyTheScopeStrategyOfTheRegisteredClient", id: id, clients: statelessClients{id: registered}, scopes: []string{"orders.read"}, expected: registered},
		{name: "ShouldApplyTheConfiguredScopeStrategyWithoutClients", id: id, scopes: []string{"orders.read"}, err: oauth2.ErrInvalidScope},
		{name: "ShouldKeepTheTokenClientForAClientNotInTheStore", id: "https://client.example.com/client.json", clients: statelessClients{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: strategy,
				Config:               &oauth2.Config{ScopeStrategy: oauth2.ExactScopeStrategy},
				Clients:              tc.clients,
			}

			request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})

			_, err := validator.IntrospectToken(t.Context(), issue(t, tc.id), oauth2.AccessToken, request, tc.scopes)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, tc.id, request.GetClient().GetID())

			if tc.expected != nil {
				assert.Same(t, tc.expected, request.GetClient())
			} else {
				assert.IsType(t, &oauth2.DefaultClient{}, request.GetClient())
			}
		})
	}
}

func TestStatelessJWTValidatorIssuerAndExpiry(t *testing.T) {
	const issuer = "https://as.example.com"

	config := &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
		Issuer:                        issuer,
	}

	signer := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	strategy := &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy:         signer,
		Config:           config,
	}

	request := jwtValidCase(oauth2.AccessToken)
	request.GetSession().(*JWTSession).JWTClaims.Issuer = issuer

	token, _, err := strategy.GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)

	sign := func(t *testing.T, exp any) string {
		t.Helper()

		claims := jwt.MapClaims{
			consts.ClaimIssuer:           issuer,
			consts.ClaimSubject:          "peter",
			consts.ClaimClientIdentifier: "client",
			consts.ClaimIssuedAt:         time.Now().Add(-time.Hour).Unix(),
			consts.ClaimJWTID:            "jti",
		}

		if exp != nil {
			claims[consts.ClaimExpirationTime] = exp
		}

		signed, _, err := signer.Encode(t.Context(), claims, jwt.WithHeaders(&jwt.Headers{Extra: map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken}}))
		require.NoError(t, err)

		return signed
	}

	unexpiring := sign(t, nil)

	testCases := []struct {
		name   string
		token  string
		issuer string
		err    string
	}{
		{name: "ShouldAcceptTheIssuer", token: token, issuer: issuer},
		{name: "ShouldRejectAnotherIssuer", token: token, issuer: "https://other.example.com", err: "its 'iss' claim 'https://as.example.com' is not the issuer 'https://other.example.com'"},
		{name: "ShouldNotCheckTheIssuerWhenNoneIsConfigured", token: token},
		{name: "ShouldRejectATokenWithoutAnExpiry", token: unexpiring, issuer: issuer, err: "missing the 'exp' claim"},
		{name: "ShouldRejectATokenWithAZeroExpiry", token: sign(t, 0), issuer: issuer, err: "missing the 'exp' claim"},
		{name: "ShouldRejectAnExpiredToken", token: sign(t, time.Now().Add(-time.Minute).Unix()), issuer: issuer},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: strategy,
				Config:               &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy, Issuer: tc.issuer},
			}

			_, err := validator.IntrospectToken(t.Context(), tc.token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

			if tc.err == "" && !strings.HasPrefix(tc.name, "ShouldReject") {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			require.Error(t, err)

			if tc.err != "" {
				require.ErrorIs(t, err, oauth2.ErrRequestUnauthorized)
				assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), tc.err)
			}
		})
	}
}

func TestStatelessJWTValidatorRejectsAnEpochExpiry(t *testing.T) {
	validator := &StatelessJWTValidator{Config: &oauth2.Config{}}

	testCases := []struct {
		name     string
		exp      any
		expected error
	}{
		{"ShouldRejectZero", json.Number("0"), oauth2.ErrRequestUnauthorized},
		{"ShouldRejectAFractionOfASecond", json.Number("0.4"), oauth2.ErrRequestUnauthorized},
		{"ShouldRejectAFloatFractionOfASecond", float64(0.4), oauth2.ErrRequestUnauthorized},
		{"ShouldRejectANegativeValue", json.Number("-1"), oauth2.ErrRequestUnauthorized},
		{"ShouldAcceptAFutureValue", json.Number(strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)), nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.validateIssuerAndExpiry(t.Context(), &jwt.Token{Claims: jwt.MapClaims{consts.ClaimExpirationTime: tc.exp}})

			if tc.expected == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.expected)
			}
		})
	}
}

func TestStatelessJWTValidatorTokenFormat(t *testing.T) {
	const prefix = "authelia_%s_"

	config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo")}

	testCases := []struct {
		name     string
		prefix   string
		token    string
		definite bool
	}{
		{name: "ShouldSkipAnUnprefixedOpaqueToken", token: "key.signature"},
		{name: "ShouldSkipATokenWithoutSegments", token: "token"},
		{name: "ShouldSkipAnEmptyToken", token: ""},
		{name: "ShouldSkipAPrefixedAccessToken", prefix: prefix, token: "authelia_at_key.signature"},
		{name: "ShouldSkipAPrefixedRegistrationToken", prefix: prefix, token: "authelia_cr_key.signature"},
		{name: "ShouldRejectAMalformedSignedJWT", token: "header.payload.signature", definite: true},
		{name: "ShouldSkipAnEncryptedJWTItCannotDecrypt", token: "header.key.iv.ciphertext.tag"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: &JWTProfileCoreStrategy{
					HMACCoreStrategy: NewHMACCoreStrategy(config, tc.prefix),
					Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())},
					Config:           config,
				},
				Config: &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy},
			}

			_, err := validator.IntrospectToken(t.Context(), tc.token, oauth2.AccessToken, oauth2.NewAccessRequest(&JWTSession{}), nil)

			require.Error(t, err)

			if tc.definite {
				assert.NotErrorIs(t, err, oauth2.ErrUnknownRequest)
			} else {
				assert.ErrorIs(t, err, oauth2.ErrUnknownRequest)
			}
		})
	}
}

func BenchmarkIntrospectJWT(b *testing.B) {
	config := &oauth2.Config{}

	strategy := &JWTProfileCoreStrategy{
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()),
		},
		Config: config,
	}

	v := &StatelessJWTValidator{
		StatelessJWTStrategy: strategy,
	}

	jwt := jwtValidCase(oauth2.AccessToken)
	token, _, err := strategy.GenerateAccessToken(b.Context(), jwt)
	assert.NoError(b, err)

	areq := oauth2.NewAccessRequest(nil)

	for n := 0; n < b.N; n++ {
		_, err = v.IntrospectToken(b.Context(), token, oauth2.AccessToken, areq, []string{})
	}

	assert.NoError(b, err)
}

type scopeStrategyClient struct {
	*oauth2.DefaultClient

	strategy oauth2.ScopeStrategy
}

func (c *scopeStrategyClient) GetScopeStrategy(_ context.Context) oauth2.ScopeStrategy {
	return c.strategy
}

type statelessClientsFailure struct{}

func (statelessClientsFailure) GetClient(context.Context, string) (client oauth2.Client, err error) {
	return nil, errors.New("storage failure")
}

type statelessClients map[string]oauth2.Client

func (c statelessClients) GetClient(_ context.Context, id string) (client oauth2.Client, err error) {
	var ok bool

	if client, ok = c[id]; !ok {
		return nil, oauth2.ErrNotFound
	}

	return client, nil
}
