// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/internal/consts"
)

func TestGetFAPI1SecurityProfile(t *testing.T) {
	baseline := newFAPI1Client(FAPI1SecurityProfileBaseline)
	advanced := newFAPI1Client(FAPI1SecurityProfileAdvanced)

	testCases := []struct {
		name     string
		ctx      context.Context
		config   any
		client   Client
		expected FAPI1SecurityProfile
	}{
		{"ShouldReturnNoneByDefault", t.Context(), &Config{}, &DefaultClient{}, FAPI1SecurityProfileNone},
		{"ShouldReturnTheClientProfile", t.Context(), &Config{}, baseline, FAPI1SecurityProfileBaseline},
		{"ShouldReturnTheStricterClientProfile", t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}, advanced, FAPI1SecurityProfileAdvanced},
		{"ShouldReturnTheStricterConfigProfile", t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}, baseline, FAPI1SecurityProfileAdvanced},
		{"ShouldReturnTheContextProfile", newSecurityProfileContext(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}), nil, nil, FAPI1SecurityProfileAdvanced},
		{"ShouldReturnNoneWithoutConfigAndClient", t.Context(), nil, nil, FAPI1SecurityProfileNone},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, GetFAPI1SecurityProfile(tc.ctx, tc.config, tc.client))
		})
	}
}

func TestFAPI1SecurityProfileString(t *testing.T) {
	testCases := []struct {
		name     string
		have     FAPI1SecurityProfile
		expected string
	}{
		{"ShouldReturnNone", FAPI1SecurityProfileNone, "none"},
		{"ShouldReturnBaseline", FAPI1SecurityProfileBaseline, "FAPI 1.0 Baseline"},
		{"ShouldReturnAdvanced", FAPI1SecurityProfileAdvanced, "FAPI 1.0 Advanced"},
		{"ShouldReturnUnknown", FAPI1SecurityProfile(9), "FAPI1SecurityProfile(9)"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.have.String())
		})
	}
}

func TestSecurityProfileSigningAlgValues(t *testing.T) {
	testCases := []struct {
		name     string
		config   *Config
		client   Client
		expected []string
	}{
		{"ShouldNotRestrictWithoutAProfile", &Config{}, &DefaultClient{}, nil},
		{"ShouldNotRestrictForBaseline", &Config{FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}, nil, nil},
		{"ShouldRestrictForAdvanced", &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}, nil, []string{"PS256", "ES256"}},
		{"ShouldRestrictForAnAdvancedClient", &Config{}, newFAPI1Client(FAPI1SecurityProfileAdvanced), []string{"PS256", "ES256"}},
		{"ShouldRestrictForFAPI2", &Config{FAPI2SecurityProfile: true}, nil, FAPI2SecurityProfileSigningAlgValues},
		{"ShouldIntersectForBoth", &Config{FAPI2SecurityProfile: true}, newFAPI1Client(FAPI1SecurityProfileAdvanced), []string{"PS256", "ES256"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, SecurityProfileSigningAlgValues(t.Context(), tc.config, tc.client))
		})
	}

	t.Run("ShouldRestrictTheServer", func(t *testing.T) {
		assert.True(t, IsSecurityProfileRestrictingSigningAlgValues(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}))
		assert.False(t, IsSecurityProfileRestrictingSigningAlgValues(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}))
	})

	t.Run("ShouldFilter", func(t *testing.T) {
		algs := []string{"RS256", "PS256", "ES256", "EdDSA"}

		assert.Equal(t, []string{"PS256", "ES256"}, FilterSecurityProfileSigningAlgValues(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}, nil, algs))
		assert.Equal(t, algs, FilterSecurityProfileSigningAlgValues(t.Context(), &Config{}, nil, algs))
		assert.Len(t, SecurityProfileEncodeOptions(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}, nil), 1)
		assert.Nil(t, SecurityProfileEncodeOptions(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}, nil))
	})
}

func TestIsSecurityProfileHeld(t *testing.T) {
	assert.False(t, IsSecurityProfileHeld(t.Context(), &Config{}, &DefaultClient{}, nil))
	assert.True(t, IsSecurityProfileHeld(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}))
	assert.True(t, IsSecurityProfileHeld(t.Context(), &Config{FAPI2SecurityProfile: true}))
	assert.True(t, IsSecurityProfileHeld(t.Context(), &Config{}, nil, newFAPI1Client(FAPI1SecurityProfileBaseline)))
	assert.True(t, IsSecurityProfileHeld(t.Context(), &Config{}, newFAPI2Client()))
}

func TestFAPI1SecurityProfileClientAuthenticationMethods(t *testing.T) {
	f := &Fosite{Config: &Config{}}

	public := newFAPI1Client(FAPI1SecurityProfileBaseline)
	public.Public = true

	advancedPublic := newFAPI1Client(FAPI1SecurityProfileAdvanced)
	advancedPublic.Public = true

	testCases := []struct {
		name   string
		client Client
		method string
		err    bool
	}{
		{"ShouldAllowClientSecretJWTForBaseline", newFAPI1Client(FAPI1SecurityProfileBaseline), consts.ClientAuthMethodClientSecretJWT, false},
		{"ShouldAllowPrivateKeyJWTForBaseline", newFAPI1Client(FAPI1SecurityProfileBaseline), consts.ClientAuthMethodPrivateKeyJWT, false},
		{"ShouldAllowTLSClientAuthForBaseline", newFAPI1Client(FAPI1SecurityProfileBaseline), consts.ClientAuthMethodTLSClientAuth, false},
		{"ShouldRejectClientSecretBasicForBaseline", newFAPI1Client(FAPI1SecurityProfileBaseline), consts.ClientAuthMethodClientSecretBasic, true},
		{"ShouldRejectNoneForAConfidentialBaselineClient", newFAPI1Client(FAPI1SecurityProfileBaseline), consts.ClientAuthMethodNone, true},
		{"ShouldAllowNoneForAPublicBaselineClient", public, consts.ClientAuthMethodNone, false},
		{"ShouldRejectClientSecretJWTForAdvanced", newFAPI1Client(FAPI1SecurityProfileAdvanced), consts.ClientAuthMethodClientSecretJWT, true},
		{"ShouldRejectNoneForAPublicAdvancedClient", advancedPublic, consts.ClientAuthMethodNone, true},
		{"ShouldAllowSelfSignedTLSClientAuthForAdvanced", newFAPI1Client(FAPI1SecurityProfileAdvanced), consts.ClientAuthMethodSelfSignedTLSClientAuth, false},
		{"ShouldAllowClientSecretBasicForAnotherClient", &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}, consts.ClientAuthMethodClientSecretBasic, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := f.checkEndpointAuthMethod(t.Context(), tc.client, tc.method, &TokenEndpointClientAuthStrategy{})

			if tc.err {
				assert.ErrorIs(t, err, ErrInvalidClient)
			} else {
				assert.NoError(t, err)
			}
		})
	}

	t.Run("ShouldApplyTheServerProfile", func(t *testing.T) {
		server := &Fosite{Config: &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}}

		assert.ErrorIs(t, server.checkEndpointAuthMethod(t.Context(), &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}, consts.ClientAuthMethodClientSecretBasic, &TokenEndpointClientAuthStrategy{}), ErrInvalidClient)
	})
}

func TestFAPI1SecurityProfilePolicies(t *testing.T) {
	config := &Config{}
	f := &Fosite{Config: config}

	advanced := newFAPI1Client(FAPI1SecurityProfileAdvanced)
	baseline := newFAPI1Client(FAPI1SecurityProfileBaseline)

	t.Run("ShouldEnforceSenderConstrainedAccessTokensForAdvanced", func(t *testing.T) {
		assert.True(t, IsSenderConstrainedAccessTokenEnforced(t.Context(), config, advanced))
		assert.False(t, IsSenderConstrainedAccessTokenEnforced(t.Context(), config, baseline))
		assert.True(t, IsSenderConstrainedAccessTokenEnforced(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced}, &DefaultClient{}))
	})

	t.Run("ShouldRequireASignedRequestObjectForAdvanced", func(t *testing.T) {
		skip := &Fosite{Config: &Config{RequireSignedRequestObjectSkipPushedAuthorizationRequests: true}}

		assert.True(t, f.requireSignedRequestObject(t.Context(), advanced, false))
		assert.True(t, skip.requireSignedRequestObject(t.Context(), advanced, true))
		assert.False(t, f.requireSignedRequestObject(t.Context(), baseline, false))
	})

	t.Run("ShouldRequireTheRequestObjectAudienceAndLifetimeForAdvanced", func(t *testing.T) {
		require, lifetime := f.RequestObjectAudienceAndLifetime(t.Context(), advanced)
		assert.True(t, require)
		assert.Equal(t, FAPI1AdvancedMaximumRequestObjectLifetime, lifetime)

		disabled := &Fosite{Config: &Config{RequestObjectMaximumLifetime: -1}}

		require, lifetime = disabled.RequestObjectAudienceAndLifetime(t.Context(), advanced)
		assert.True(t, require)
		assert.Equal(t, FAPI1AdvancedMaximumRequestObjectLifetime, lifetime)

		shorter := &Fosite{Config: &Config{RequestObjectMaximumLifetime: time.Minute}}

		_, lifetime = shorter.RequestObjectAudienceAndLifetime(t.Context(), advanced)
		assert.Equal(t, time.Minute, lifetime)

		require, _ = f.RequestObjectAudienceAndLifetime(t.Context(), baseline)
		assert.False(t, require)
	})

	t.Run("ShouldRequireAnHTTPSRedirectURI", func(t *testing.T) {
		loopback, _ := url.Parse("http://127.0.0.1:8080/cb")
		secure, _ := url.Parse(testFAPI1RedirectURI)

		assert.ErrorIs(t, ValidateRedirectURISecurity(t.Context(), config, baseline, loopback), ErrInvalidRequest)
		assert.NoError(t, ValidateRedirectURISecurity(t.Context(), config, baseline, secure))
		assert.NoError(t, ValidateRedirectURISecurity(t.Context(), config, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, ApplicationType: consts.ApplicationTypeNative}, loopback))

		public := newFAPI1Client(FAPI1SecurityProfileBaseline)
		public.Public = true

		assert.ErrorIs(t, ValidateRedirectURISecurity(t.Context(), &Config{AllowInsecureRedirectURIForPublicClients: true}, public, loopback), ErrInvalidRequest)
	})
}

func TestFAPI1ResponseType(t *testing.T) {
	testCases := []struct {
		name          string
		profile       FAPI1SecurityProfile
		responseTypes Arguments
		responseMode  string
		err           error
	}{
		{"ShouldAllowCodeForBaseline", FAPI1SecurityProfileBaseline, Arguments{consts.ResponseTypeAuthorizationCodeFlow}, "", nil},
		{"ShouldAllowHybridForBaseline", FAPI1SecurityProfileBaseline, Arguments{consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow}, "", nil},
		{"ShouldRejectTokenForBaseline", FAPI1SecurityProfileBaseline, Arguments{consts.ResponseTypeImplicitFlowToken}, "", ErrUnsupportedResponseType},
		{"ShouldRejectCodeTokenForBaseline", FAPI1SecurityProfileBaseline, Arguments{consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowToken}, "", ErrUnsupportedResponseType},
		{"ShouldRejectCodeIDTokenTokenForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeImplicitFlowToken}, "", ErrUnsupportedResponseType},
		{"ShouldAllowHybridForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken}, "", nil},
		{"ShouldAllowCodeWithJWTForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow}, consts.ResponseModeJWT, nil},
		{"ShouldRejectCodeWithQueryForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow}, consts.ResponseModeQuery, ErrInvalidRequest},
		{"ShouldRejectCodeWithQueryJWTForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow}, consts.ResponseModeQueryJWT, ErrInvalidRequest},
		{"ShouldRejectCodeWithoutAResponseModeForAdvanced", FAPI1SecurityProfileAdvanced, Arguments{consts.ResponseTypeAuthorizationCodeFlow}, "", ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFAPI1ResponseType(newFAPI1Client(tc.profile), tc.profile, tc.responseTypes, tc.responseMode)

			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

func TestFAPI1AuthorizeRequest(t *testing.T) {
	testCases := []struct {
		name    string
		profile FAPI1SecurityProfile
		public  bool
		query   url.Values
		err     string
	}{
		{"ShouldAllowABaselineRequestWithState", FAPI1SecurityProfileBaseline, false, url.Values{consts.FormParameterState: {"strong-enough-state"}}, ""},
		{"ShouldAllowABaselineOpenIDRequestWithNonce", FAPI1SecurityProfileBaseline, false, url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterNonce: {"strong-enough-nonce"}}, ""},
		{"ShouldRejectABaselineRequestWithoutState", FAPI1SecurityProfileBaseline, false, url.Values{}, "The 'state' parameter is required"},
		{"ShouldRejectABaselineOpenIDRequestWithoutNonce", FAPI1SecurityProfileBaseline, false, url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterState: {"strong-enough-state"}}, "The 'nonce' parameter is required"},
		{"ShouldRejectABaselineRequestWithoutARedirectURI", FAPI1SecurityProfileBaseline, false, url.Values{consts.FormParameterState: {"strong-enough-state"}, consts.FormParameterRedirectURI: {""}}, "The 'redirect_uri' parameter is required"},
		{"ShouldRequireASignedRequestObjectForAdvanced", FAPI1SecurityProfileAdvanced, false, url.Values{consts.FormParameterState: {"strong-enough-state"}}, "requires a signed request object"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newFAPI1Client(tc.profile)
			client.Public = tc.public
			client.Scopes = []string{consts.ScopeOpenID}

			f := &Fosite{Store: &mtlsClientStore{clients: map[string]Client{client.GetID(): client}}, Config: &Config{ScopeStrategy: ExactScopeStrategy, AudienceStrategy: DefaultAudienceStrategy}}

			query := url.Values{
				consts.FormParameterClientID:     {client.GetID()},
				consts.FormParameterRedirectURI:  {testFAPI1RedirectURI},
				consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
			}

			maps.Copy(query, tc.query)

			if query.Get(consts.FormParameterRedirectURI) == "" {
				query.Del(consts.FormParameterRedirectURI)
			}

			r := &http.Request{Header: http.Header{}, Method: http.MethodGet, URL: &url.URL{RawQuery: query.Encode()}}

			_, err := f.NewAuthorizeRequest(t.Context(), r)

			if tc.err == "" {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.Error(t, err)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.err)
		})
	}
}

func TestFAPI1AdvancedPushedPKCE(t *testing.T) {
	client := newFAPI1Client(FAPI1SecurityProfileAdvanced)

	assert.NoError(t, validateFAPI1AdvancedPushedPKCE(client, "challenge", consts.PKCEChallengeMethodSHA256))
	assert.ErrorIs(t, validateFAPI1AdvancedPushedPKCE(client, "", ""), ErrInvalidRequest)
	assert.ErrorIs(t, validateFAPI1AdvancedPushedPKCE(client, "challenge", consts.PKCEChallengeMethodPlain), ErrInvalidRequest)

	request := &AuthorizeRequest{
		ResponseTypes: Arguments{consts.ResponseTypeAuthorizationCodeFlow},
		State:         "strong-enough-state",
		Client:        client,
		Form: url.Values{
			consts.FormParameterRedirectURI:  {testFAPI1RedirectURI},
			consts.FormParameterResponseMode: {consts.ResponseModeJWT},
		},
	}

	assert.ErrorIs(t, validateFAPI1AuthorizeRequest(t.Context(), &Config{}, request, true), ErrInvalidRequest)
	assert.NoError(t, validateFAPI1AuthorizeRequest(t.Context(), &Config{}, request, false))

	client.Public = true

	assert.ErrorIs(t, validateFAPI1AuthorizeRequest(t.Context(), &Config{}, request, false), ErrUnauthorizedClient)
}

func TestFAPI1SecurityProfileContext(t *testing.T) {
	ctx := newSecurityProfileContext(t.Context(), &Config{FAPI1SecurityProfile: FAPI1SecurityProfileAdvanced, FAPI2SecurityProfile: true})

	assert.True(t, IsFAPI2SecurityProfile(ctx, nil))
	assert.Equal(t, []string{"PS256", "ES256"}, SecurityProfileSigningAlgValues(ctx, nil, nil))

	assert.Equal(t, t.Context(), newSecurityProfileContext(t.Context(), &Config{}))
}

func TestFAPI1AdvancedNonceAndState(t *testing.T) {
	jarm := Arguments{consts.ResponseTypeAuthorizationCodeFlow}
	hybrid := Arguments{consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken}

	testCases := []struct {
		name          string
		responseTypes Arguments
		openid        bool
		nonce         string
		state         string
		pushed        bool
		err           string
	}{
		{name: "ShouldRejectAJARMOpenIDRequestWithoutNonce", responseTypes: jarm, openid: true, state: "strong-enough-state", err: "The 'nonce' parameter is required"},
		{name: "ShouldAllowAJARMOpenIDRequestWithNonce", responseTypes: jarm, openid: true, nonce: "strong-enough-nonce"},
		{name: "ShouldRejectAJARMRequestWithoutState", responseTypes: jarm, err: "The 'state' parameter is required"},
		{name: "ShouldAllowAJARMRequestWithState", responseTypes: jarm, state: "strong-enough-state"},
		{name: "ShouldRejectAHybridRequestWithoutNonce", responseTypes: hybrid, openid: true, state: "strong-enough-state", err: "The 'nonce' parameter is required"},
		{name: "ShouldRejectAPushedJARMOpenIDRequestWithoutNonce", responseTypes: jarm, openid: true, pushed: true, err: "The 'nonce' parameter is required"},
		{name: "ShouldRejectAPushedJARMOpenIDRequestWithNonceWithoutPKCE", responseTypes: jarm, openid: true, nonce: "strong-enough-nonce", pushed: true, err: "must use PKCE"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newFAPI1Client(FAPI1SecurityProfileAdvanced)

			form := url.Values{
				consts.FormParameterRedirectURI:  {testFAPI1RedirectURI},
				consts.FormParameterResponseMode: {consts.ResponseModeJWT},
			}

			var scopes Arguments

			if tc.openid {
				scopes = Arguments{consts.ScopeOpenID}
			}

			if tc.nonce != "" {
				form.Set(consts.FormParameterNonce, tc.nonce)
			}

			request := &AuthorizeRequest{
				ResponseTypes:  tc.responseTypes,
				State:          tc.state,
				Client:         client,
				Form:           form,
				RequestedScope: scopes,
			}

			err := validateFAPI1AuthorizeRequest(t.Context(), &Config{}, request, tc.pushed)

			if tc.err == "" {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.err)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), FAPI1SecurityProfileAdvanced.String())
		})
	}
}

func newFAPI1Client(profile FAPI1SecurityProfile) *DefaultRegisteredClient {
	return &DefaultRegisteredClient{
		DefaultClient: &DefaultClient{
			ID:            "fapi1-client",
			RedirectURIs:  []string{testFAPI1RedirectURI},
			ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		},
		FAPI1SecurityProfile: profile,
	}
}
