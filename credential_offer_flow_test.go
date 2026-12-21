// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestIssuerStateAuthorize(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true, ClientID: testCredentialClientID, Subject: "peter"})

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid").GetAccessToken()

			holder := newCredentialHolderKey(t)

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
		})
	}
}

func TestIssuerStateUnknown(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			value, _, err := h.config.CredentialIssuer.Strategy.NewCredentialOfferHandle(h.ctx)
			require.NoError(t, err)

			_, errUnknown := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{value}}, "pid")
			_, errForged := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{"forged"}}, "pid")

			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errUnknown).ErrorField)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errForged).ErrorField)
		})
	}
}

func TestIssuerStateOutsideOffer(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true})

			_, errScope := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"mdl"}, consts.FormParameterIssuerState: []string{issuerState}}, "mdl")
			_, errDetails := testCredentialOfferAuthorize(h, url.Values{
				consts.FormParameterIssuerState:          []string{issuerState},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"mdl"}]`},
			})

			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errScope).ErrorField)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errDetails).ErrorField)
		})
	}
}

func TestIssuerStateSubjectMismatch(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true, Subject: "john"})

			code, err := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid")

			assert.Empty(t, code)
			assert.Equal(t, "access_denied", ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestIssuerStateClientMismatch(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true, ClientID: "other"})

			_, err := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid")

			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestIssuerStatePARThenExpiry(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, clock := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true, ClientID: testCredentialClientID})

			requestURI, err := testCredentialOfferPush(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}})
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			clock.now = clock.now.Add(5*time.Minute + time.Second)

			_, errPush := testCredentialOfferPush(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}})

			code, errAuthorize := testCredentialOfferAuthorizePushed(h, requestURI, "pid")

			_, errReplay := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid")

			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errPush).ErrorField)
			assert.NoError(t, ErrorToDebugRFC6749Error(errAuthorize))
			assert.NotEmpty(t, code)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errReplay).ErrorField)
		})
	}
}

func TestIssuerStateSingleUse(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true})

			first, errFirst := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid")
			second, errSecond := testCredentialOfferAuthorize(h, url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}, "pid")

			assert.NoError(t, ErrorToDebugRFC6749Error(errFirst))
			assert.NotEmpty(t, first)
			assert.Empty(t, second)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errSecond).ErrorField)
		})
	}
}

func TestCredentialOfferForAuthorizeRequest(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newCredentialOfferHarness(t, sc.new)

			issuerState := testCredentialOfferIssuerState(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl"}, AuthorizationCode: true, ClientID: testCredentialClientID, Subject: "peter"})

			offered, err := h.provider.NewAuthorizeRequest(h.ctx, testCredentialOfferAuthorizeRequest(url.Values{consts.FormParameterScope: []string{"pid"}, consts.FormParameterIssuerState: []string{issuerState}}))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			plain, err := h.provider.NewAuthorizeRequest(h.ctx, testCredentialOfferAuthorizeRequest(url.Values{consts.FormParameterScope: []string{"pid"}}))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			state, errOffered := h.provider.CredentialOfferForAuthorizeRequest(h.ctx, offered)
			none, errPlain := h.provider.CredentialOfferForAuthorizeRequest(h.ctx, plain)

			assert.NoError(t, errOffered)
			assert.NoError(t, errPlain)
			assert.Nil(t, none)
			require.NotNil(t, state)
			assert.Equal(t, []string{"pid", "mdl"}, state.ConfigurationIDs)
			assert.Equal(t, testCredentialClientID, state.ClientID)
			assert.Equal(t, "peter", state.Subject)
			assert.False(t, state.IssuerStateConsumed)
			assert.Empty(t, state.OfferJSON)
			assert.Empty(t, state.IssuerStateSignature)
			assert.Empty(t, state.PreAuthorizedCodeSignature)
			assert.Empty(t, state.TxCodeSignature)
		})
	}
}

func newCredentialOfferHarness(t *testing.T, stores func() (any, *storage.MemoryStore)) (*credentialHarness, *testCredentialOfferClock) {
	t.Helper()

	h := newCredentialHarness(t, stores, false)

	clock := &testCredentialOfferClock{now: time.Now().UTC()}

	h.config.Clock = clock
	h.config.PushedAuthorizeContextLifespan = time.Hour
	h.config.CredentialIssuer.CredentialOfferEndpoint = testCredentialOfferEndpoint
	h.memory.Clock = clock.Now

	handler, ok := compose.PushedAuthorizeHandlerFactory(h.config, h.provider.Store, nil).(PushedAuthorizeEndpointHandler)
	require.True(t, ok)

	h.config.PushedAuthorizeEndpointHandlers = append(h.config.PushedAuthorizeEndpointHandlers, handler)

	return h, clock
}

func testCredentialOfferIssuerState(h *credentialHarness, params *CredentialOfferParams) string {
	h.t.Helper()

	result, err := h.provider.NewCredentialOffer(h.ctx, params)
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	return result.Offer.Grants.AuthorizationCode.IssuerState
}

func testCredentialOfferAuthorizeRequest(extra url.Values) *http.Request {
	form := url.Values{
		consts.FormParameterClientID:     []string{testCredentialClientID},
		consts.FormParameterResponseType: []string{consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:  []string{testCredentialRedirectURI},
		consts.FormParameterState:        []string{"abcdefghijklmnop"},
	}

	for k, v := range extra {
		form[k] = v
	}

	return httptest.NewRequest(http.MethodGet, testCredentialIssuer+"/authorize?"+form.Encode(), nil)
}

func testCredentialOfferAuthorize(h *credentialHarness, extra url.Values, scopes ...string) (string, error) {
	h.t.Helper()

	requester, err := h.provider.NewAuthorizeRequest(h.ctx, testCredentialOfferAuthorizeRequest(extra))
	if err != nil {
		return "", err
	}

	return testCredentialOfferGrant(h, requester, scopes...)
}

func testCredentialOfferAuthorizePushed(h *credentialHarness, requestURI string, scopes ...string) (string, error) {
	h.t.Helper()

	form := url.Values{
		consts.FormParameterClientID:   []string{testCredentialClientID},
		consts.FormParameterRequestURI: []string{requestURI},
	}

	requester, err := h.provider.NewAuthorizeRequest(h.ctx, httptest.NewRequest(http.MethodGet, testCredentialIssuer+"/authorize?"+form.Encode(), nil))
	if err != nil {
		return "", err
	}

	return testCredentialOfferGrant(h, requester, scopes...)
}

func testCredentialOfferGrant(h *credentialHarness, requester AuthorizeRequester, scopes ...string) (string, error) {
	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

	responder, err := h.provider.NewAuthorizeResponse(h.ctx, requester, h.session())
	if err != nil {
		return "", err
	}

	return responder.GetCode(), nil
}

func testCredentialOfferPush(h *credentialHarness, extra url.Values) (string, error) {
	h.t.Helper()

	form := url.Values{
		consts.FormParameterResponseType: []string{consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:  []string{testCredentialRedirectURI},
		consts.FormParameterState:        []string{"abcdefghijklmnop"},
	}

	for k, v := range extra {
		form[k] = v
	}

	r := httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/par", strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.SetBasicAuth(testCredentialClientID, testCredentialClientSecret)

	requester, err := h.provider.NewPushedAuthorizeRequest(h.ctx, r)
	if err != nil {
		return "", err
	}

	responder, err := h.provider.NewPushedAuthorizeResponse(h.ctx, requester, h.session())
	if err != nil {
		return "", err
	}

	return responder.GetRequestURI(), nil
}
