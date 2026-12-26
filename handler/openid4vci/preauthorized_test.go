// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/storage"
)

func TestPreAuthorizedCodeHandlerHandleTokenEndpointRequest(t *testing.T) {
	testCases := []struct {
		name      string
		state     func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState)
		config    func(config *oauth2.CredentialIssuerConfig)
		client    *oauth2.DefaultClient
		code      string
		txCode    string
		scopes    []string
		details   oauth2.AuthorizationDetails
		audience  []string
		expected  *oauth2.RFC6749Error
		revoked   bool
		attempts  int
		consumed  bool
		granted   []string
		assigned  oauth2.AuthorizationDetails
		noStorage bool
	}{
		{
			name:     "ShouldGrantTheOffer",
			txCode:   testTxCode,
			granted:  []string{"pid_scope", "mdl_scope", "offline_access"},
			assigned: oauth2.AuthorizationDetails{newTestDerivedDetail("pid", "pid_scope"), newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldGrantTheOfferToAnAnonymousClient",
			config:   func(config *oauth2.CredentialIssuerConfig) { config.PreAuthorizedAnonymousAccess = true },
			client:   &oauth2.DefaultClient{},
			txCode:   testTxCode,
			granted:  []string{"pid_scope", "mdl_scope", "offline_access"},
			assigned: oauth2.AuthorizationDetails{newTestDerivedDetail("pid", "pid_scope"), newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldGrantTheOfferWithoutATxCode",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.TxCodeSignature = "" },
			granted:  []string{"pid_scope", "mdl_scope", "offline_access"},
			assigned: oauth2.AuthorizationDetails{newTestDerivedDetail("pid", "pid_scope"), newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldNarrowByScope",
			txCode:   testTxCode,
			scopes:   []string{"mdl_scope"},
			granted:  []string{"mdl_scope"},
			assigned: oauth2.AuthorizationDetails{newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldNarrowByDetails",
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{newTestDetail("pid")},
			granted:  []string{"offline_access", "pid_scope"},
			assigned: oauth2.AuthorizationDetails{newTestAssignedDetail("pid")},
		},
		{
			name:     "ShouldCarryTheRequestedClaims",
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{newTestClaimsDetail(newTestDetail("pid"))},
			granted:  []string{"offline_access", "pid_scope"},
			assigned: oauth2.AuthorizationDetails{newTestClaimsDetail(newTestAssignedDetail("pid"))},
		},
		{
			name:     "ShouldCarryTheRequestedClaimsOfOneDetailOnly",
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{newTestDetail("pid"), newTestClaimsDetail(newTestDetail("mdl"))},
			granted:  []string{"offline_access", "pid_scope", "mdl_scope"},
			assigned: oauth2.AuthorizationDetails{newTestAssignedDetail("pid"), newTestClaimsDetail(newTestAssignedDetail("mdl"))},
		},
		{
			name:     "ShouldRefuseTwoDetailsNamingOneConfiguration",
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{newTestDetail("pid"), newTestClaimsDetail(newTestDetail("pid"))},
			expected: oauth2.ErrInvalidAuthorizationDetails,
		},
		{
			name:     "ShouldMarkOnlyTheDetailDerivedFromAScope",
			txCode:   testTxCode,
			scopes:   []string{"mdl_scope"},
			details:  oauth2.AuthorizationDetails{newTestDetail("pid")},
			granted:  []string{"mdl_scope"},
			assigned: oauth2.AuthorizationDetails{newTestAssignedDetail("pid"), newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldNotMarkADetailRequestedExplicitlyAndByScope",
			txCode:   testTxCode,
			scopes:   []string{"pid_scope"},
			details:  oauth2.AuthorizationDetails{newTestDetail("pid")},
			granted:  []string{"pid_scope"},
			assigned: oauth2.AuthorizationDetails{newTestAssignedDetail("pid")},
		},
		{
			name:     "ShouldRefuseAClientWithoutTheGrantTypeBeforeTheCode",
			client:   &oauth2.DefaultClient{ID: "client", Scopes: []string{"pid_scope"}},
			code:     "unknown",
			expected: oauth2.ErrUnauthorizedClient,
		},
		{
			name:     "ShouldRefuseAnAnonymousClientWhenAnonymousAccessIsOff",
			client:   &oauth2.DefaultClient{},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidClient,
		},
		{
			name:     "ShouldRefuseAMissingCode",
			code:     "-",
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name:     "ShouldRefuseAnUnknownCode",
			code:     "unknown",
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldRefuseACodeWithoutAnOffer",
			code:     "unstored",
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name: "ShouldRefuseAnExpiredCodeBeforeTheClient",
			state: func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.ExpiresAt = h.clock.now
				state.ClientID = "other"
			},
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name: "ShouldRevokeAReplayedCode",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
			},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
			consumed: true,
		},
		{
			name: "ShouldRevokeAReplayedExpiredCode",
			state: func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
				state.TxCodeSignature = ""
				state.ExpiresAt = h.clock.now.Add(-time.Hour)
			},
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
			consumed: true,
		},
		{
			name: "ShouldNotRevokeAReplayedExpiredCodeWithATxCode",
			state: func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
				state.ExpiresAt = h.clock.now.Add(-time.Hour)
			},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			consumed: true,
		},
		{
			name: "ShouldNotRevokeAReplayedCodeWithATxCodeAtExpiry",
			state: func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
				state.ExpiresAt = h.clock.now
			},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			consumed: true,
		},
		{
			name: "ShouldNotRevokeAReplayedCodeFromAnotherClient",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
				state.ClientID = "other"
			},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			consumed: true,
		},
		{
			name: "ShouldNotRevokeAReplayedCodeWithAWrongTxCode",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
			},
			txCode:   "000000",
			expected: oauth2.ErrInvalidGrant,
			consumed: true,
		},
		{
			name: "ShouldRevokeAReplayedCodeRedeemedOnTheLastAttempt",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
				state.TxCodeAttempts = 5
			},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
			attempts: 5,
			consumed: true,
		},
		{
			name: "ShouldNotRevokeAReplayedCodeWithoutItsTxCode",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.PreAuthorizedCodeConsumed = true
			},
			expected: oauth2.ErrInvalidGrant,
			consumed: true,
		},
		{
			name:     "ShouldRefuseAnotherClientBeforeTheTxCode",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.ClientID = "other" },
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldRefuseAnAnonymousClientForARestrictedOffer",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.ClientID = "client" },
			config:   func(config *oauth2.CredentialIssuerConfig) { config.PreAuthorizedAnonymousAccess = true },
			client:   &oauth2.DefaultClient{},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldRefuseAMissingTxCodeBeforeTheScope",
			scopes:   []string{"unknown"},
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name:     "ShouldRefuseAnUnexpectedTxCode",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.TxCodeSignature = "" },
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name:     "ShouldRefuseAWrongTxCodeBeforeTheScope",
			txCode:   "000000",
			scopes:   []string{"unknown"},
			expected: oauth2.ErrInvalidGrant,
			attempts: 1,
		},
		{
			name:     "ShouldBurnTheCodeOnTheLastWrongTxCode",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.TxCodeAttempts = 4 },
			txCode:   "000000",
			expected: oauth2.ErrInvalidGrant,
			attempts: 5,
			consumed: true,
		},
		{
			name:     "ShouldBurnTheCodeOnTheConfiguredAttempt",
			config:   func(config *oauth2.CredentialIssuerConfig) { config.TxCodeMaxAttempts = 1 },
			txCode:   "000000",
			expected: oauth2.ErrInvalidGrant,
			attempts: 1,
			consumed: true,
		},
		{
			name:     "ShouldRefuseACorrectTxCodeOnceTheCapIsReached",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.TxCodeAttempts = 5 },
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidGrant,
			attempts: 5,
			consumed: true,
		},
		{
			name:     "ShouldAcceptACorrectTxCodeOnTheLastAttempt",
			state:    func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) { state.TxCodeAttempts = 4 },
			txCode:   testTxCode,
			attempts: 4,
			granted:  []string{"pid_scope", "mdl_scope", "offline_access"},
			assigned: oauth2.AuthorizationDetails{newTestDerivedDetail("pid", "pid_scope"), newTestDerivedDetail("mdl", "mdl_scope")},
		},
		{
			name:     "ShouldRefuseAScopeOutsideTheOffer",
			txCode:   testTxCode,
			scopes:   []string{"pid_scope", "openid"},
			expected: oauth2.ErrInvalidScope,
		},
		{
			name:     "ShouldRefuseAScopeTheClientIsNotAllowed",
			client:   &oauth2.DefaultClient{ID: "client", GrantTypes: []string{testPreAuthorizedGrantType}, Scopes: []string{"pid_scope"}},
			txCode:   testTxCode,
			expected: oauth2.ErrInvalidScope,
		},
		{
			name: "ShouldRefuseDetailsOutsideTheOffer",
			state: func(_ *preAuthorizedTestHarness, state *oauth2.CredentialOfferState) {
				state.ConfigurationIDs = []string{"pid"}
			},
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{newTestDetail("mdl")},
			expected: oauth2.ErrInvalidAuthorizationDetails,
		},
		{
			name:     "ShouldRefuseDetailsOfAnotherType",
			txCode:   testTxCode,
			details:  oauth2.AuthorizationDetails{{Type: "payment"}},
			expected: oauth2.ErrInvalidAuthorizationDetails,
		},
		{
			name:     "ShouldRefuseAnotherAudience",
			txCode:   testTxCode,
			audience: []string{"https://other.example.com"},
			expected: oauth2.ErrInvalidTarget,
		},
		{
			name:      "ShouldFailWithoutTheStorage",
			txCode:    testTxCode,
			expected:  oauth2.ErrServerError,
			noStorage: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPreAuthorizedTestHarness(t)

			if tc.config != nil {
				tc.config(h.config.CredentialIssuer)
			}

			code, id := h.offer(tc.state)

			switch tc.code {
			case "":
			case "-":
				code = ""
			case "unstored":
				var err error

				code, _, err = h.strategy.NewCredentialOfferHandle(t.Context())
				require.NoError(t, err)
			default:
				code = tc.code
			}

			if tc.noStorage {
				h.handler.Storage = nil
			}

			request := h.request(tc.client, code, tc.txCode)
			request.SetRequestedScopes(tc.scopes)
			request.SetRequestedAuthorizationDetails(tc.details)
			request.SetRequestedAudience(tc.audience)

			err := h.handler.HandleTokenEndpointRequest(t.Context(), request)

			state, errState := h.store.GetCredentialOfferSession(t.Context(), id)
			require.NoError(t, errState)

			_, errToken := h.store.GetAccessTokenSession(t.Context(), "issued", nil)

			assert.Equal(t, tc.revoked, errToken != nil)
			assert.Equal(t, tc.attempts, state.TxCodeAttempts)
			assert.Equal(t, tc.consumed, state.PreAuthorizedCodeConsumed)

			if tc.expected != nil {
				assert.Equal(t, tc.expected.ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)
				assert.Empty(t, request.GetGrantedScopes())

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, testPreAuthorizedRequestID, request.GetID())
			assert.ElementsMatch(t, tc.granted, request.GetGrantedScopes())
			assert.Equal(t, oauth2.Arguments{"https://as.example.com"}, request.GetGrantedAudience())
			assert.Equal(t, tc.assigned, request.GetGrantedAuthorizationDetails())
			assert.Equal(t, "peter", request.GetSession().GetSubject())
			assert.Equal(t, h.clock.now.Add(time.Hour).UTC(), request.GetSession().GetExpiresAt(oauth2.AccessToken))
			assert.True(t, h.session.GetExpiresAt(oauth2.AccessToken).IsZero())
		})
	}
}

func TestPreAuthorizedCodeHandlerDisabled(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	code, _ := h.offer(nil)

	enabled := h.handler.CanHandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))
	mixed := h.request(nil, code, testTxCode)
	mixed.GrantTypes = oauth2.Arguments{testPreAuthorizedGrantType, "authorization_code"}

	enabledMixed := h.handler.CanHandleTokenEndpointRequest(t.Context(), mixed)
	enabledTypes := h.handler.GrantTypesSupported(t.Context())

	h.config.CredentialIssuer.PreAuthorizedCode = false

	request := h.request(nil, code, testTxCode)

	err := h.handler.HandleTokenEndpointRequest(t.Context(), request)

	assert.True(t, enabled)
	assert.Equal(t, []string{testPreAuthorizedGrantType}, enabledTypes)
	assert.False(t, enabledMixed)
	assert.False(t, h.handler.CanHandleTokenEndpointRequest(t.Context(), request))
	assert.False(t, h.handler.CanSkipClientAuth(t.Context(), request))
	assert.Nil(t, h.handler.GrantTypesSupported(t.Context()))
	assert.ErrorIs(t, err, oauth2.ErrUnknownRequest)
}

func TestPreAuthorizedCodeHandlerClientAuthorizationDetailsTypes(t *testing.T) {
	testCases := []struct {
		name     string
		details  oauth2.AuthorizationDetails
		expected *oauth2.RFC6749Error
	}{
		{
			name: "ShouldGrantTheOfferWithoutDetailsToAClientNotAllowedTheType",
		},
		{
			name:     "ShouldRefuseDetailsOfATypeTheClientIsNotAllowed",
			details:  oauth2.AuthorizationDetails{newTestDetail("pid")},
			expected: oauth2.ErrInvalidAuthorizationDetails,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPreAuthorizedTestHarness(t)

			code, _ := h.offer(nil)

			request := h.request(nil, code, testTxCode)
			request.Client = &internal.AuthorizationDetailsClient{DefaultClient: request.Client.(*oauth2.DefaultClient), AuthorizationDetailsTypes: []string{"payment"}}
			request.SetRequestedAuthorizationDetails(tc.details)

			err := h.handler.HandleTokenEndpointRequest(t.Context(), request)

			if tc.expected != nil {
				assert.Equal(t, tc.expected.ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, oauth2.AuthorizationDetails{newTestDerivedDetail("pid", "pid_scope"), newTestDerivedDetail("mdl", "mdl_scope")}, request.GetGrantedAuthorizationDetails())
		})
	}
}

func TestPreAuthorizedCodeHandlerCanSkipClientAuth(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	request := h.request(nil, "code", "")

	disabled := h.handler.CanSkipClientAuth(t.Context(), request)

	h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = true

	assert.False(t, disabled)
	assert.True(t, h.handler.CanSkipClientAuth(t.Context(), request))
	assert.True(t, h.handler.CanHandleAuthorizationDetails(t.Context(), request))
	assert.True(t, h.handler.ValidatesAuthorizationDetailsTypes(t.Context(), request))
}

func TestPreAuthorizedCodeHandlerPopulateTokenEndpointResponse(t *testing.T) {
	testCases := []struct {
		name     string
		client   *oauth2.DefaultClient
		config   func(config *oauth2.CredentialIssuerConfig)
		consume  bool
		race     bool
		contend  bool
		expected *oauth2.RFC6749Error
		refresh  bool
	}{
		{
			name:    "ShouldIssueARefreshToken",
			refresh: true,
		},
		{
			name:   "ShouldNotIssueARefreshTokenWithoutTheGrantType",
			client: &oauth2.DefaultClient{ID: "client", GrantTypes: []string{testPreAuthorizedGrantType}, Scopes: []string{"pid_scope", "mdl_scope", "offline_access"}},
		},
		{
			name:   "ShouldNotIssueARefreshTokenToAnAnonymousClient",
			client: &oauth2.DefaultClient{},
			config: func(config *oauth2.CredentialIssuerConfig) { config.PreAuthorizedAnonymousAccess = true },
		},
		{
			name:     "ShouldRevokeWhenTheCodeWasRedeemedMeanwhile",
			consume:  true,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldRevokeWhenTheCodeIsRedeemedWhileTheTokensAreStored",
			race:     true,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldRevokeWhenTheStoreIsContendedAndTheCodeWasRedeemed",
			race:     true,
			contend:  true,
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldFailWithoutRevokingWhenTheStoreIsContendedAndTheCodeWasNotRedeemed",
			contend:  true,
			expected: oauth2.ErrServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPreAuthorizedTestHarness(t)

			if tc.config != nil {
				tc.config(h.config.CredentialIssuer)
			}

			code, id := h.offer(nil)

			request := h.request(tc.client, code, testTxCode)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(h.handler.HandleTokenEndpointRequest(t.Context(), request)))

			if tc.consume {
				require.NoError(t, h.store.ConsumeCredentialOfferPreAuthorizedCode(t.Context(), id))
			}

			if tc.race || tc.contend {
				h.handler.Storage = &racingOfferStorage{MemoryStore: h.store, race: tc.race, contend: tc.contend}
			}

			response := oauth2.NewAccessResponse()

			err := h.handler.PopulateTokenEndpointResponse(t.Context(), request, response)

			state, errState := h.store.GetCredentialOfferSession(t.Context(), id)
			require.NoError(t, errState)

			_, errToken := h.store.GetAccessTokenSession(t.Context(), "issued", nil)

			assert.Equal(t, !tc.contend || tc.race, state.PreAuthorizedCodeConsumed)

			if tc.expected != nil {
				assert.Equal(t, tc.expected.ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)
				assert.Equal(t, state.PreAuthorizedCodeConsumed, errToken != nil)
				assert.Equal(t, state.PreAuthorizedCodeConsumed, len(h.store.AccessTokens) == 0)
				assert.Empty(t, response.GetAccessToken())

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			stored, errStored := h.store.GetAccessTokenSession(t.Context(), h.core.AccessTokenSignature(t.Context(), response.GetAccessToken()), nil)
			require.NoError(t, errStored)

			refresh, _ := response.GetExtra("refresh_token").(string)

			assert.NoError(t, errToken)
			assert.Equal(t, testPreAuthorizedRequestID, stored.GetID())
			assert.Equal(t, testPreAuthorizedGrantType, stored.GetRequestForm().Get("grant_type"))
			assert.Empty(t, stored.GetRequestForm().Get("pre-authorized_code"))
			assert.Empty(t, stored.GetRequestForm().Get("tx_code"))
			assert.Equal(t, int64(3600), response.ToMap()["expires_in"])
			assert.Equal(t, request.GetGrantedAuthorizationDetails(), response.GetExtra("authorization_details"))
			assert.Equal(t, tc.refresh, refresh != "")
			assert.Equal(t, tc.refresh, len(h.store.RefreshTokens) == 1)
		})
	}
}

func TestPreAuthorizedCodeHandlerReplayAfterWrongTxCodes(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	code, id := h.offer(nil)

	request := h.request(nil, code, testTxCode)

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(h.handler.HandleTokenEndpointRequest(t.Context(), request)))
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(h.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())))

	wrong := make([]string, 0, 5)

	for range 5 {
		err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, "000000"))

		wrong = append(wrong, oauth2.ErrorToRFC6749Error(err).ErrorField)
	}

	before, errBefore := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errBefore)

	tokens := len(h.store.AccessTokens)

	err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	after, errAfter := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errAfter)

	assert.Equal(t, []string{"invalid_grant", "invalid_grant", "invalid_grant", "invalid_grant", "invalid_grant"}, wrong)
	assert.Equal(t, 0, before.TxCodeAttempts)
	assert.Equal(t, 2, tokens)
	assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
	assert.Equal(t, 0, after.TxCodeAttempts)
	assert.Empty(t, h.store.AccessTokens)
}

func TestPreAuthorizedCodeHandlerTxCodeCapConcurrent(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	counting := &countingOfferStorage{MemoryStore: h.store}

	h.handler.Storage = counting

	code, id := h.offer(nil)

	requests := make([]*oauth2.AccessRequest, 20)

	for i := range requests {
		requests[i] = h.request(nil, code, "000000")
	}

	var (
		wg   sync.WaitGroup
		errs [20]error
	)

	for i, request := range requests {
		wg.Go(func() {
			errs[i] = h.handler.HandleTokenEndpointRequest(t.Context(), request)
		})
	}

	wg.Wait()

	state, errState := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errState)

	reserved := counting.reserved.Load()

	errCorrect := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	for _, err := range errs {
		assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
	}

	assert.Equal(t, 5, state.TxCodeAttempts)
	assert.True(t, state.PreAuthorizedCodeConsumed)
	assert.Equal(t, int32(5), reserved)
	assert.Equal(t, int32(5), counting.reserved.Load())
	assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(errCorrect).ErrorField)
}

func TestPreAuthorizedCodeHandlerOfferDeletedBeforeTxCode(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	h.handler.Storage = &deletedOfferStorage{MemoryStore: h.store}

	code, _ := h.offer(nil)

	err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
}

func TestPreAuthorizedCodeHandlerTxCodeMatchReleasesItsAttempt(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	code, id := h.offer(nil)

	errWrong := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, "000000"))

	before, errBefore := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errBefore)

	err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	after, errAfter := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errAfter)

	assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(errWrong).ErrorField)
	assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	assert.Equal(t, 1, before.TxCodeAttempts)
	assert.Equal(t, 1, after.TxCodeAttempts)
}

func TestPreAuthorizedCodeHandlerTxCodeComparisonFailureReleasesItsAttempt(t *testing.T) {
	h := newPreAuthorizedTestHarness(t)

	h.config.CredentialIssuer.TxCodeMaxAttempts = 1

	code, id := h.offer(nil)

	h.config.CredentialIssuer.Strategy = &failingTxCodeStrategy{DefaultStrategy: h.strategy}

	errFailed := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	before, errBefore := h.store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, errBefore)

	h.config.CredentialIssuer.Strategy = h.strategy

	err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

	assert.Equal(t, "server_error", oauth2.ErrorToRFC6749Error(errFailed).ErrorField)
	assert.Equal(t, 0, before.TxCodeAttempts)
	assert.False(t, before.PreAuthorizedCodeConsumed)
	assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
}

func TestPreAuthorizedCodeHandlerReplayAtExpiry(t *testing.T) {
	testCases := []struct {
		name  string
		after time.Duration
	}{
		{
			name:  "ShouldNotRevokeAtTheExpiry",
			after: 5 * time.Minute,
		},
		{
			name:  "ShouldNotRevokeAfterTheExpiry",
			after: 5*time.Minute + time.Second,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPreAuthorizedTestHarness(t)

			code, id := h.offer(nil)

			request := h.request(nil, code, testTxCode)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(h.handler.HandleTokenEndpointRequest(t.Context(), request)))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(h.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())))

			counting := &countingTxCodeStrategy{DefaultStrategy: h.strategy}

			h.config.CredentialIssuer.Strategy = counting
			h.clock.now = h.clock.now.Add(tc.after)

			err := h.handler.HandleTokenEndpointRequest(t.Context(), h.request(nil, code, testTxCode))

			state, errState := h.store.GetCredentialOfferSession(t.Context(), id)
			require.NoError(t, errState)

			_, errToken := h.store.GetAccessTokenSession(t.Context(), "issued", nil)

			assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
			assert.Equal(t, int32(0), counting.compared.Load())
			assert.NoError(t, errToken)
			assert.Len(t, h.store.AccessTokens, 2)
			assert.Equal(t, 0, state.TxCodeAttempts)
		})
	}
}

func TestCredentialOfferTxCodeSignatures(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}

	strategy := &DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}

	signatures, err := strategy.CredentialOfferTxCodeSignatures(t.Context(), "code-a", testTxCode)
	require.NoError(t, err)

	again, err := strategy.CredentialOfferTxCodeSignatures(t.Context(), "code-a", testTxCode)
	require.NoError(t, err)

	other, err := strategy.CredentialOfferTxCodeSignatures(t.Context(), "code-b", testTxCode)
	require.NoError(t, err)

	wrong, err := strategy.CredentialOfferTxCodeSignatures(t.Context(), "code-a", "654321")
	require.NoError(t, err)

	rotated := newTestNonceConfig(clock, testNonceSecretB)
	rotated.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "previous", Secret: testNonceSecretA}}

	both, err := (&DefaultStrategy{Config: rotated}).CredentialOfferTxCodeSignatures(t.Context(), "code-a", testTxCode)
	require.NoError(t, err)

	_, errShort := (&DefaultStrategy{Config: newTestNonceConfig(clock, []byte("short"))}).CredentialOfferTxCodeSignatures(t.Context(), "code-a", testTxCode)

	require.Len(t, signatures, 1)
	assert.Equal(t, signatures, again)
	assert.NotEqual(t, signatures, other)
	assert.NotEqual(t, signatures, wrong)
	assert.NotContains(t, signatures[0], testTxCode)
	require.Len(t, both, 2)
	assert.NotEqual(t, signatures[0], both[0])
	assert.Equal(t, signatures[0], both[1])
	assert.Error(t, errShort)
}

func newTestClaimsDetail(detail oauth2.AuthorizationDetail) oauth2.AuthorizationDetail {
	detail.Extra[oauth2.CredentialMemberClaims] = []any{map[string]any{"path": []any{"given_name"}}}

	return detail
}

type racingOfferStorage struct {
	*storage.MemoryStore

	race    bool
	contend bool
}

func (s *racingOfferStorage) ConsumeCredentialOfferPreAuthorizedCode(ctx context.Context, id string) error {
	if s.race {
		if err := s.MemoryStore.ConsumeCredentialOfferPreAuthorizedCode(ctx, id); err != nil {
			return err
		}
	}

	if s.contend {
		return oauth2.ErrSerializationFailure
	}

	return s.MemoryStore.ConsumeCredentialOfferPreAuthorizedCode(ctx, id)
}

func (s *racingOfferStorage) GetCredentialOfferSessionByPreAuthorizedCode(ctx context.Context, signature string, session oauth2.Session) (*oauth2.CredentialOfferState, oauth2.Requester, error) {
	if session == nil {
		return nil, nil, errors.New("the session is required to hydrate the request")
	}

	return s.MemoryStore.GetCredentialOfferSessionByPreAuthorizedCode(ctx, signature, session)
}

type countingTxCodeStrategy struct {
	*DefaultStrategy

	compared atomic.Int32
}

func (s *countingTxCodeStrategy) CredentialOfferTxCodeSignatures(ctx context.Context, code, txCode string) ([]string, error) {
	s.compared.Add(1)

	return s.DefaultStrategy.CredentialOfferTxCodeSignatures(ctx, code, txCode)
}

type failingTxCodeStrategy struct {
	*DefaultStrategy
}

func (s *failingTxCodeStrategy) CredentialOfferTxCodeSignatures(_ context.Context, _, _ string) ([]string, error) {
	return nil, errors.New("the global secret is unavailable")
}

type countingOfferStorage struct {
	*storage.MemoryStore

	reserved atomic.Int32
	refused  atomic.Int32
}

func (s *countingOfferStorage) ReserveCredentialOfferTxCodeAttempt(ctx context.Context, id string, maximum int) (int, error) {
	attempts, err := s.MemoryStore.ReserveCredentialOfferTxCodeAttempt(ctx, id, maximum)
	if err != nil {
		s.refused.Add(1)
	} else {
		s.reserved.Add(1)
	}

	return attempts, err
}

type deletedOfferStorage struct {
	*storage.MemoryStore
}

func (s *deletedOfferStorage) ReserveCredentialOfferTxCodeAttempt(_ context.Context, _ string, _ int) (int, error) {
	return 0, oauth2.ErrNotFound
}

type preAuthorizedTestHarness struct {
	t        *testing.T
	clock    *testClock
	config   *oauth2.Config
	store    *storage.MemoryStore
	strategy *DefaultStrategy
	core     hoauth2.CoreStrategy
	session  *oauth2.DefaultSession
	handler  *PreAuthorizedCodeHandler
}

func newPreAuthorizedTestHarness(t *testing.T) *preAuthorizedTestHarness {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestNonceConfig(clock, testNonceSecretA)
	store := storage.NewMemoryStore()
	store.Clock = clock.Now
	strategy := &DefaultStrategy{Config: config}
	core := hoauth2.NewCoreStrategy(config, "", nil)

	config.CredentialIssuer.Strategy = strategy
	config.CredentialIssuer.PreAuthorizedCode = true
	config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{&oauth2.OpenIDCredentialAuthorizationDetailsTypeHandler{Config: config}}

	return &preAuthorizedTestHarness{
		t:        t,
		clock:    clock,
		config:   config,
		store:    store,
		strategy: strategy,
		core:     core,
		session:  &oauth2.DefaultSession{Subject: "peter"},
		handler: &PreAuthorizedCodeHandler{
			Storage:                store,
			TokenRevocationStorage: store,
			CoreStorage:            store,
			AccessTokenStrategy:    core,
			RefreshTokenStrategy:   core,
			Config:                 config,
		},
	}
}

func (h *preAuthorizedTestHarness) offer(modify func(h *preAuthorizedTestHarness, state *oauth2.CredentialOfferState)) (code, id string) {
	h.t.Helper()

	code, signature, err := h.strategy.NewCredentialOfferHandle(h.t.Context())
	require.NoError(h.t, err)

	signatures, err := h.strategy.CredentialOfferTxCodeSignatures(h.t.Context(), signature, testTxCode)
	require.NoError(h.t, err)

	state := &oauth2.CredentialOfferState{
		ID:                         "offer-" + signature,
		PreAuthorizedCodeSignature: signature,
		TxCodeSignature:            signatures[0],
		ConfigurationIDs:           []string{"pid", "mdl"},
		Scopes:                     []string{"offline_access"},
		RequestID:                  testPreAuthorizedRequestID,
		ExpiresAt:                  h.clock.now.Add(5 * time.Minute),
	}

	if modify != nil {
		modify(h, state)
	}

	requester := &oauth2.Request{
		ID:             testPreAuthorizedRequestID,
		Client:         &oauth2.DefaultClient{ID: state.ClientID},
		RequestedScope: oauth2.Arguments{"pid_scope", "mdl_scope", "offline_access"},
		Session:        h.session,
		Form:           url.Values{},
	}

	require.NoError(h.t, h.store.CreateCredentialOfferSession(h.t.Context(), state, requester))
	require.NoError(h.t, h.store.CreateAccessTokenSession(h.t.Context(), "issued", &oauth2.Request{ID: testPreAuthorizedRequestID, Client: &oauth2.DefaultClient{}, Session: &oauth2.DefaultSession{}}))

	return code, state.ID
}

func (h *preAuthorizedTestHarness) request(client *oauth2.DefaultClient, code, txCode string) *oauth2.AccessRequest {
	if client == nil {
		client = &oauth2.DefaultClient{ID: "client", GrantTypes: []string{testPreAuthorizedGrantType, "refresh_token"}, Scopes: []string{"pid_scope", "mdl_scope", "offline_access"}}
	}

	request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
	request.RequestedAt = h.clock.now
	request.GrantTypes = oauth2.Arguments{testPreAuthorizedGrantType}
	request.Client = client
	request.Form = url.Values{"grant_type": []string{testPreAuthorizedGrantType}}

	if code != "" {
		request.Form.Set("pre-authorized_code", code)
	}

	if txCode != "" {
		request.Form.Set("tx_code", txCode)
	}

	return request
}
