// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestOpenIDConnectDeviceAuthorizeSessionValidation(t *testing.T) {
	stale, fresh := time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(-time.Second)

	testCases := []struct {
		name    string
		client  sessionValidationTestClient
		form    url.Values
		hint    string
		refused *time.Time
		code    string
	}{
		{
			name:    "ShouldRefuseWithLoginRequiredWhenMaxAgeIsExceeded",
			form:    url.Values{consts.FormParameterMaximumAge: {"60"}},
			refused: &stale,
			code:    "login_required",
		},
		{
			name:    "ShouldRefuseWithLoginRequiredWhenDefaultMaxAgeIsExceeded",
			client:  sessionValidationTestClient{maxAge: 60, hasMaxAge: true},
			refused: &stale,
			code:    "login_required",
		},
		{
			name:   "ShouldRefuseWithServerErrorWhenRequireAuthTimeHasNoAuthTime",
			client: sessionValidationTestClient{requireAuthTime: true},
			code:   "server_error",
		},
		{
			name: "ShouldRefuseWithServerErrorWhenMaxAgeHasNoAuthTime",
			form: url.Values{consts.FormParameterMaximumAge: {"60"}},
			code: "server_error",
		},
		{
			name:    "ShouldRefuseWithLoginRequiredWhenPromptLoginWasNotFollowedByAnAuthentication",
			form:    url.Values{consts.FormParameterPrompt: {consts.PromptTypeLogin}},
			refused: &stale,
			code:    "login_required",
		},
		{
			name:    "ShouldRefuseWithLoginRequiredWhenTheIDTokenHintIsForAnotherSubject",
			hint:    "mallory",
			refused: &fresh,
			code:    "login_required",
		},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					store, memory := st.new()

					client := tc.client
					client.DefaultClient = newDeviceOrderTestClient().(*oauth2.DefaultClient)
					memory.Clients[deviceOrderTestClientID] = &client

					provider := newSessionValidationTestProvider(store, nil)

					form := url.Values{}

					maps.Copy(form, tc.form)

					if tc.hint != "" {
						form.Set(consts.FormParameterIDTokenHint, newSessionValidationTestDeviceIDToken(t, provider, tc.hint))
					}

					grant := newSessionValidationTestDeviceGrant(t, provider, form)

					err := grant.approve(t, provider, deviceOrderTestSubject, tc.refused)

					assert.Equal(t, tc.code, deviceOrderTestErrorCode(err))
					assert.Empty(t, memory.IDSessions)

					_, err = grant.poll(t, provider)

					assert.Equal(t, "authorization_pending", deviceOrderTestErrorCode(err))

					if tc.hint != "" {
						return
					}

					now := time.Now().UTC()

					require.NoError(t, grant.approve(t, provider, deviceOrderTestSubject, &now))

					response, err := grant.poll(t, provider)

					require.NoError(t, err)
					assert.NotEmpty(t, response.GetAccessToken())
					assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
				})
			}

			t.Run("ShouldIssueAnIDTokenWhenTheAuthenticationMeetsTheRequest", func(t *testing.T) {
				store, memory := st.new()

				memory.Clients[deviceOrderTestClientID] = &sessionValidationTestClient{
					DefaultClient:   newDeviceOrderTestClient().(*oauth2.DefaultClient),
					maxAge:          600,
					hasMaxAge:       true,
					requireAuthTime: true,
				}

				provider := newSessionValidationTestProvider(store, nil)

				grant := newSessionValidationTestDeviceGrant(t, provider, url.Values{
					consts.FormParameterMaximumAge:  {"300"},
					consts.FormParameterIDTokenHint: {newSessionValidationTestDeviceIDToken(t, provider, deviceOrderTestSubject)},
					consts.FormParameterNonce:       {deviceOrderTestNonce},
				})

				require.NoError(t, grant.approve(t, provider, deviceOrderTestSubject, &fresh))

				response, err := grant.poll(t, provider)

				require.NoError(t, err)
				assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
			})
		})
	}
}

func TestOpenIDConnectDeviceAuthorizePromptNoneUnknownAuthTime(t *testing.T) {
	testCases := []struct {
		name   string
		client sessionValidationTestClient
		form   url.Values
		code   string
	}{
		{name: "ShouldIssueAnIDTokenWithoutAuthTimeWhenItIsNotRequired"},
		{name: "ShouldRefuseMaxAge", form: url.Values{consts.FormParameterMaximumAge: {"60"}}, code: "login_required"},
		{name: "ShouldRefuseDefaultMaxAge", client: sessionValidationTestClient{maxAge: 60, hasMaxAge: true}, code: "login_required"},
		{name: "ShouldRefuseRequireAuthTime", client: sessionValidationTestClient{requireAuthTime: true}, code: "login_required"},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					store, memory := st.new()

					client := tc.client
					client.DefaultClient = newDeviceOrderTestClient().(*oauth2.DefaultClient)
					memory.Clients[deviceOrderTestClientID] = &client

					provider := newSessionValidationTestProvider(store, nil)

					form := url.Values{consts.FormParameterPrompt: {consts.PromptTypeNone}}

					maps.Copy(form, tc.form)

					grant := newSessionValidationTestDeviceGrant(t, provider, form)

					err := grant.approve(t, provider, deviceOrderTestSubject, nil)

					if tc.code != "" {
						assert.Equal(t, tc.code, deviceOrderTestErrorCode(err))
						assert.Empty(t, memory.IDSessions)

						return
					}

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

					response, err := grant.poll(t, provider)
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

					token, _ := response.GetExtra(consts.AccessResponseIDToken).(string)
					claims := map[string]any{}

					_, err = jwt.UnsafeParseSignedAny(token, &claims)
					require.NoError(t, err)

					assert.NotContains(t, claims, consts.ClaimAuthenticationTime)
				})
			}
		})
	}
}

func TestOpenIDConnectDeviceAuthorizeRequestValidation(t *testing.T) {
	testCases := []struct {
		name string
		form url.Values
		code string
	}{
		{
			name: "ShouldRejectAMalformedMaxAge",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterMaximumAge: {"abc"}},
			code: "invalid_request",
		},
		{
			name: "ShouldRejectANegativeMaxAge",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterMaximumAge: {"-1"}},
			code: "invalid_request",
		},
		{
			name: "ShouldRejectAnUnknownPrompt",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterPrompt: {"unknown"}},
			code: "invalid_request",
		},
		{
			name: "ShouldRejectPromptNoneWithAnotherValue",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterPrompt: {"none login"}},
			code: "invalid_request",
		},
		{
			name: "ShouldRejectAnIDTokenHintWhichIsNotAnIDToken",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterIDTokenHint: {"abc"}},
			code: "invalid_request",
		},
		{
			name: "ShouldAcceptAMalformedMaxAgeWithoutTheOpenIDScope",
			form: url.Values{consts.FormParameterMaximumAge: {"abc"}},
		},
		{
			name: "ShouldAcceptAValidMaxAgeAndPrompt",
			form: url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterMaximumAge: {"0"}, consts.FormParameterPrompt: {"login consent"}},
		},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					store, memory := st.new()

					memory.Clients[deviceOrderTestClientID] = newDeviceOrderTestClient()

					provider := newSessionValidationTestProvider(store, nil)

					form := url.Values{consts.FormParameterClientID: {deviceOrderTestClientID}}

					maps.Copy(form, tc.form)

					_, err := provider.NewRFC862DeviceAuthorizeRequest(t.Context(), newDeviceOrderTestRequest(form))

					assert.Equal(t, tc.code, deviceOrderTestErrorCode(err))
					assert.Empty(t, memory.DeviceCodes)
				})
			}
		})
	}
}

func TestOpenIDConnectDeviceAuthorizeUserAgentParameters(t *testing.T) {
	stale := time.Now().UTC().Add(-time.Hour)

	injected := url.Values{
		consts.FormParameterMaximumAge:                                {"99999999"},
		consts.FormParameterAuthenticationContextClassReferenceValues: {"1"},
		consts.FormParameterPrompt:                                    {consts.PromptTypeNone},
		consts.FormParameterNonce:                                     {"abc"},
		consts.FormParameterClaims:                                    {`{"id_token":{"acr":{"essential":true}}}`},
		consts.FormParameterScope:                                     {"openid offline_access"},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			setup := func(t *testing.T, client sessionValidationTestClient, parameters url.Values) (provider oauth2.Provider, grant sessionValidationTestDeviceGrant) {
				t.Helper()

				store, memory := st.new()

				client.DefaultClient = newDeviceOrderTestClient().(*oauth2.DefaultClient)
				memory.Clients[deviceOrderTestClientID] = &client

				provider = newSessionValidationTestProvider(store, nil)

				return provider, newSessionValidationTestDeviceGrant(t, provider, parameters)
			}

			t.Run("ShouldNotOverrideDefaultMaxAge", func(t *testing.T) {
				provider, grant := setup(t, sessionValidationTestClient{maxAge: 60, hasMaxAge: true}, nil)

				err := grant.approveWith(t, provider, injected, newSessionValidationTestSession(deviceOrderTestSubject, &stale))

				assert.Equal(t, "login_required", deviceOrderTestErrorCode(err))
			})

			t.Run("ShouldNotOverrideTheMaxAgeOfTheDeviceAuthorizationRequest", func(t *testing.T) {
				provider, grant := setup(t, sessionValidationTestClient{}, url.Values{consts.FormParameterMaximumAge: {"60"}})

				err := grant.approveWith(t, provider, injected, newSessionValidationTestSession(deviceOrderTestSubject, &stale))

				assert.Equal(t, "login_required", deviceOrderTestErrorCode(err))
			})

			t.Run("ShouldKeepOnlyTheUserCodeOfTheUserAgent", func(t *testing.T) {
				provider, grant := setup(t, sessionValidationTestClient{}, url.Values{consts.FormParameterNonce: {deviceOrderTestNonce}})

				form := url.Values{consts.FormParameterUserCode: {grant.userCode}}

				maps.Copy(form, injected)

				r := newDeviceOrderTestRequest(form)

				request, err := provider.NewRFC8628UserAuthorizeRequest(t.Context(), r, newSessionValidationTestSession(deviceOrderTestSubject, nil))

				require.NoError(t, err)

				actual := request.GetRequestForm()

				assert.Equal(t, grant.userCode, actual.Get(consts.FormParameterUserCode))
				assert.Equal(t, deviceOrderTestNonce, actual.Get(consts.FormParameterNonce))
				assert.Equal(t, consts.ScopeOpenID, actual.Get(consts.FormParameterScope))
				assert.NotContains(t, actual, consts.FormParameterMaximumAge)
				assert.NotContains(t, actual, consts.FormParameterAuthenticationContextClassReferenceValues)
				assert.NotContains(t, actual, consts.FormParameterPrompt)
				assert.NotContains(t, actual, consts.FormParameterClaims)
				assert.Equal(t, "99999999", r.Form.Get(consts.FormParameterMaximumAge))
				assert.Equal(t, "abc", r.Form.Get(consts.FormParameterNonce))
			})

			t.Run("ShouldIssueAnIDTokenWhenTheUserAgentSendsMalformedParameters", func(t *testing.T) {
				provider, grant := setup(t, sessionValidationTestClient{}, nil)

				now := time.Now().UTC()

				malformed := url.Values{consts.FormParameterMaximumAge: {"abc"}, consts.FormParameterNonce: {"abc"}, consts.FormParameterPrompt: {"unknown"}}

				require.NoError(t, grant.approveWith(t, provider, malformed, newSessionValidationTestSession(deviceOrderTestSubject, &now)))

				response, err := grant.poll(t, provider)

				require.NoError(t, err)
				assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
			})
		})
	}
}

func TestOpenIDConnectDeviceAuthorizeSessionRequestedAt(t *testing.T) {
	testCases := []struct {
		name     string
		form     url.Values
		rat      time.Duration
		zero     bool
		authTime time.Duration
		code     string
	}{
		{
			name:     "ShouldRefusePromptLoginWithAStaleAuthenticationWhenTheSessionHasNoRequestedAt",
			form:     url.Values{consts.FormParameterPrompt: {consts.PromptTypeLogin}},
			zero:     true,
			authTime: -time.Hour,
			code:     "login_required",
		},
		{
			name:     "ShouldRefuseMaxAgeWithAStaleAuthenticationWhenTheSessionHasNoRequestedAt",
			form:     url.Values{consts.FormParameterMaximumAge: {"60"}},
			zero:     true,
			authTime: -time.Hour,
			code:     "login_required",
		},
		{
			name:     "ShouldPassPromptLoginWhenAuthenticatedAfterTheRequestAndBeforeTheApproval",
			form:     url.Values{consts.FormParameterPrompt: {consts.PromptTypeLogin}},
			rat:      time.Minute,
			authTime: time.Second,
		},
		{
			name:     "ShouldPassPromptLoginWhenAuthenticatedAfterTheRequestAndTheSessionHasNoRequestedAt",
			form:     url.Values{consts.FormParameterPrompt: {consts.PromptTypeLogin}},
			zero:     true,
			authTime: time.Second,
		},
		{
			name:     "ShouldRefusePromptNoneWhenAuthenticatedAfterTheRequest",
			form:     url.Values{consts.FormParameterPrompt: {consts.PromptTypeNone}},
			rat:      time.Minute,
			authTime: 2 * time.Second,
			code:     "login_required",
		},
		{
			name:     "ShouldRefuseMaxAgeMeasuredFromTheRequest",
			form:     url.Values{consts.FormParameterMaximumAge: {"60"}},
			rat:      -time.Hour,
			authTime: -30 * time.Minute,
			code:     "login_required",
		},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					store, memory := st.new()

					memory.Clients[deviceOrderTestClientID] = newDeviceOrderTestClient()

					provider := newSessionValidationTestProvider(store, nil)

					grant := newSessionValidationTestDeviceGrant(t, provider, tc.form)

					now := time.Now().UTC()

					authTime := now.Add(tc.authTime)

					session := newSessionValidationTestSession(deviceOrderTestSubject, &authTime)

					session.RequestedAt = now.Add(tc.rat)

					if tc.zero {
						session.RequestedAt = time.Time{}
					}

					err := grant.approveWith(t, provider, nil, session)

					assert.Equal(t, tc.code, deviceOrderTestErrorCode(err))

					if tc.code != "" {
						assert.Empty(t, memory.IDSessions)

						return
					}

					response, err := grant.poll(t, provider)

					require.NoError(t, err)
					assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
				})
			}
		})
	}
}

func TestOpenIDConnectCIBASessionValidation(t *testing.T) {
	stale, missing := time.Now().UTC().Add(-time.Hour), time.Time{}

	testCases := []struct {
		name    string
		client  sessionValidationTestClient
		refused time.Time
		code    string
	}{
		{
			name:    "ShouldRefuseWithLoginRequiredWhenDefaultMaxAgeIsExceeded",
			client:  sessionValidationTestClient{maxAge: 60, hasMaxAge: true},
			refused: stale,
			code:    "login_required",
		},
		{
			name:    "ShouldRefuseWithServerErrorWhenRequireAuthTimeHasNoAuthTime",
			client:  sessionValidationTestClient{requireAuthTime: true},
			refused: missing,
			code:    "server_error",
		},
	}

	for _, st := range sessionValidationTestStores {
		t.Run(st.name, func(t *testing.T) {
			for _, mode := range []string{consts.CIBAModePoll, consts.CIBAModePush} {
				t.Run(mode, func(t *testing.T) {
					for _, tc := range testCases {
						t.Run(tc.name, func(t *testing.T) {
							store, memory := st.new()

							client := tc.client
							memory.Clients[sessionValidationTestCIBAClientID] = newSessionValidationTestCIBAClient(mode, &client)

							notifier := &sessionValidationTestNotifier{}
							provider := newSessionValidationTestProvider(store, notifier)

							flow := newSessionValidationTestCIBAFlow(t, provider, mode)

							result, err := flow.approve(t, provider, tc.refused)

							assert.Nil(t, result)
							assert.Equal(t, tc.code, deviceOrderTestErrorCode(err))
							assert.Empty(t, memory.IDSessions)
							assert.Empty(t, notifier.notifications)

							result, err = flow.approve(t, provider, time.Now().UTC())

							require.NoError(t, err)
							assert.Equal(t, oauth2.CIBAStatusApproved, result.Status)

							flow.requireIDToken(t, provider, notifier)
						})
					}

					t.Run("ShouldIssueAnIDTokenWhenTheAuthenticationMeetsTheClientRegistration", func(t *testing.T) {
						store, memory := st.new()

						memory.Clients[sessionValidationTestCIBAClientID] = newSessionValidationTestCIBAClient(mode, &sessionValidationTestClient{maxAge: 60, hasMaxAge: true, requireAuthTime: true})

						notifier := &sessionValidationTestNotifier{}
						provider := newSessionValidationTestProvider(store, notifier)

						flow := newSessionValidationTestCIBAFlow(t, provider, mode)

						result, err := flow.approve(t, provider, time.Now().UTC())

						require.NoError(t, err)
						assert.Equal(t, oauth2.CIBAStatusApproved, result.Status)

						flow.requireIDToken(t, provider, notifier)
					})
				})
			}
		})
	}
}

type sessionValidationTestClient struct {
	*oauth2.DefaultClient

	maxAge          int64
	hasMaxAge       bool
	requireAuthTime bool
}

func (c *sessionValidationTestClient) GetDefaultMaxAge() (maxAge int64, ok bool) {
	return c.maxAge, c.hasMaxAge
}

func (c *sessionValidationTestClient) GetRequireAuthTime() (require bool) {
	return c.requireAuthTime
}

type sessionValidationTestCIBAClient struct {
	*oauth2.DefaultCIBAClient

	registration *sessionValidationTestClient
}

func (c *sessionValidationTestCIBAClient) GetDefaultMaxAge() (maxAge int64, ok bool) {
	return c.registration.GetDefaultMaxAge()
}

func (c *sessionValidationTestCIBAClient) GetRequireAuthTime() (require bool) {
	return c.registration.GetRequireAuthTime()
}

type sessionValidationTestNotifier struct {
	mu            sync.Mutex
	notifications []*oauth2.BackChannelNotification
}

func (n *sessionValidationTestNotifier) NotifyBackChannelClient(_ context.Context, notification *oauth2.BackChannelNotification) (err error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.notifications = append(n.notifications, notification)

	return nil
}

type sessionValidationTestDeviceGrant struct {
	deviceCode, userCode string
}

type sessionValidationTestCIBAFlow struct {
	mode, requestID, authReqID string
}

func newSessionValidationTestProvider(store any, notifier oauth2.BackChannelNotifier) (provider oauth2.Provider) {
	config := &oauth2.Config{
		GlobalSecret:                          []byte("some-cool-secret-that-is-32bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
		Issuer:                                "https://www.authelia.com",
		RFC8628UserVerificationURL:            "https://www.authelia.com/device",
		RFC8628TokenPollingInterval:           time.Nanosecond,
		CIBAPollingInterval:                   time.Nanosecond,
	}

	if notifier != nil {
		config.BackChannelNotifier = notifier
	}

	factories := append([]Factory{
		RFC8628DeviceAuthorizeFactory,
		RFC8628DeviceAuthorizeTokenFactory,
		OpenIDConnectDeviceAuthorizeFactory,
		RFC8628UserAuthorizeFactory,
	}, CIBAFactories()...)

	return Compose(
		config,
		store,
		newTestCommonStrategy(config),
		factories...,
	)
}

func newSessionValidationTestSession(subject string, authTime *time.Time) (session *openid.DefaultSession) {
	session = openid.NewDefaultSession()

	session.Subject, session.Claims.Subject, session.UserCodeBindingSubject = subject, subject, subject

	if authTime != nil && !authTime.IsZero() {
		session.Claims.AuthTime = jwt.NewNumericDate(*authTime)
	}

	return session
}

func newSessionValidationTestDeviceGrant(t *testing.T, provider oauth2.Provider, parameters url.Values) (grant sessionValidationTestDeviceGrant) {
	t.Helper()

	form := url.Values{consts.FormParameterClientID: {deviceOrderTestClientID}, consts.FormParameterScope: {consts.ScopeOpenID}}

	maps.Copy(form, parameters)

	ctx := t.Context()

	request, err := provider.NewRFC862DeviceAuthorizeRequest(ctx, newDeviceOrderTestRequest(form))

	require.NoError(t, err)

	response, err := provider.NewRFC862DeviceAuthorizeResponse(ctx, request, newSessionValidationTestSession("", nil))

	require.NoError(t, err)

	return sessionValidationTestDeviceGrant{deviceCode: response.GetDeviceCode(), userCode: response.GetUserCode()}
}

func newSessionValidationTestDeviceIDToken(t *testing.T, provider oauth2.Provider, subject string) (token string) {
	t.Helper()

	grant := newSessionValidationTestDeviceGrant(t, provider, nil)

	now := time.Now().UTC()

	require.NoError(t, grant.approve(t, provider, subject, &now))

	response, err := grant.poll(t, provider)

	require.NoError(t, err)

	token, _ = response.GetExtra(consts.AccessResponseIDToken).(string)

	require.NotEmpty(t, token)

	return token
}

func (g sessionValidationTestDeviceGrant) approve(t *testing.T, provider oauth2.Provider, subject string, authTime *time.Time) (err error) {
	t.Helper()

	return g.approveWith(t, provider, nil, newSessionValidationTestSession(subject, authTime))
}

func (g sessionValidationTestDeviceGrant) approveWith(t *testing.T, provider oauth2.Provider, parameters url.Values, session *openid.DefaultSession) (err error) {
	t.Helper()

	ctx := t.Context()

	form := url.Values{consts.FormParameterUserCode: {g.userCode}}

	maps.Copy(form, parameters)

	request, err := provider.NewRFC8628UserAuthorizeRequest(ctx, newDeviceOrderTestRequest(form), newSessionValidationTestSession(session.GetSubject(), nil))

	require.NoError(t, err)

	for _, scope := range request.GetRequestedScopes() {
		request.GrantScope(scope)
	}

	request.SetStatus(oauth2.DeviceAuthorizeStatusApproved)

	_, err = provider.NewRFC8628UserAuthorizeResponse(ctx, request, session)

	return err
}

func (g sessionValidationTestDeviceGrant) poll(t *testing.T, provider oauth2.Provider) (response oauth2.AccessResponder, err error) {
	t.Helper()

	ctx := t.Context()

	form := url.Values{
		consts.FormParameterClientID:   {deviceOrderTestClientID},
		consts.FormParameterGrantType:  {consts.GrantTypeOAuthDeviceCode},
		consts.FormParameterDeviceCode: {g.deviceCode},
	}

	request, err := provider.NewAccessRequest(ctx, newDeviceOrderTestRequest(form), newSessionValidationTestSession("", nil))
	if err != nil {
		return nil, err
	}

	return provider.NewAccessResponse(ctx, request)
}

func newSessionValidationTestCIBAClient(mode string, registration *sessionValidationTestClient) (client oauth2.Client) {
	base := &oauth2.DefaultCIBAClient{
		BackChannelTokenDeliveryMode: mode,
		DefaultClient: &oauth2.DefaultClient{
			ID:           sessionValidationTestCIBAClientID,
			ClientSecret: oauth2.NewPlainTextClientSecret(sessionValidationTestCIBASecret),
			Scopes:       []string{consts.ScopeOpenID},
		},
	}

	if mode == consts.CIBAModePush {
		base.BackChannelClientNotificationEndpoint = "https://client.example.com/notify"
	} else {
		base.GrantTypes = []string{consts.GrantTypeOpenIDCIBA}
	}

	return &sessionValidationTestCIBAClient{DefaultCIBAClient: base, registration: registration}
}

func newSessionValidationTestCIBARequest(form url.Values) (r *http.Request) {
	r = httptest.NewRequest(http.MethodPost, "https://www.authelia.com/", strings.NewReader(form.Encode()))

	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.SetBasicAuth(sessionValidationTestCIBAClientID, sessionValidationTestCIBASecret)

	return r
}

func newSessionValidationTestCIBAFlow(t *testing.T, provider oauth2.Provider, mode string) (flow sessionValidationTestCIBAFlow) {
	t.Helper()

	ctx := t.Context()

	form := url.Values{
		consts.FormParameterScope:          {consts.ScopeOpenID},
		consts.FormParameterLoginHint:      {deviceOrderTestSubject},
		consts.FormParameterBindingMessage: {"W4SCT"},
	}

	if mode == consts.CIBAModePush {
		form.Set(consts.FormParameterClientNotificationToken, "token")
	}

	session := openid.NewDefaultSession()

	request, err := provider.NewBackChannelAuthenticationRequest(ctx, newSessionValidationTestCIBARequest(form), session)

	require.NoError(t, err)

	session.Subject, session.Claims.Subject = deviceOrderTestSubject, deviceOrderTestSubject

	request.(*oauth2.BackChannelAuthenticationRequest).RequestedAt = request.GetRequestedAt().Add(-time.Minute)

	response, err := provider.NewBackChannelAuthenticationResponse(ctx, request)

	require.NoError(t, err)

	return sessionValidationTestCIBAFlow{mode: mode, requestID: request.GetID(), authReqID: response.GetAuthRequestID()}
}

func (f sessionValidationTestCIBAFlow) approve(t *testing.T, provider oauth2.Provider, authTime time.Time) (result *oauth2.BackChannelAuthenticationDecisionResult, err error) {
	t.Helper()

	ctx := t.Context()

	decision, err := provider.NewBackChannelAuthenticationDecisionRequest(ctx, f.requestID, openid.NewDefaultSession())

	require.NoError(t, err)

	decision.GrantScope(consts.ScopeOpenID)

	return provider.ApproveBackChannelAuthentication(ctx, decision, newSessionValidationTestSession(deviceOrderTestSubject, &authTime))
}

func (f sessionValidationTestCIBAFlow) requireIDToken(t *testing.T, provider oauth2.Provider, notifier *sessionValidationTestNotifier) {
	t.Helper()

	if f.mode == consts.CIBAModePush {
		require.Len(t, notifier.notifications, 1)
		assert.Contains(t, string(notifier.notifications[0].Body), `"id_token"`)

		return
	}

	ctx := t.Context()

	form := url.Values{
		consts.FormParameterGrantType: {consts.GrantTypeOpenIDCIBA},
		consts.FormParameterAuthReqID: {f.authReqID},
	}

	request, err := provider.NewAccessRequest(ctx, newSessionValidationTestCIBARequest(form), openid.NewDefaultSession())

	require.NoError(t, err)

	response, err := provider.NewAccessResponse(ctx, request)

	require.NoError(t, err)
	assert.NotEmpty(t, response.GetAccessToken())
	assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
}
