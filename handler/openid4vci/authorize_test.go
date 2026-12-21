// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestAuthorizeHandlerGrantsAudience(t *testing.T) {
	handler := &AuthorizeHandler{Config: newTestConfig()}

	t.Run("ShouldGrantTheIssuerForACredentialScope", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("pid_scope")

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.Arguments{"https://as.example.com"}, request.GetGrantedAudience())
		assert.Nil(t, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldGrantTheIssuerForACredentialDetail", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid")})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.Arguments{"https://as.example.com"}, request.GetGrantedAudience())
		assert.Equal(t, oauth2.AuthorizationDetails{newTestAssignedDetail("pid")}, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldNotChangeAnUnrelatedScope", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("read")

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Empty(t, request.GetGrantedAudience())
		assert.Nil(t, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldNotChangeAnUngrantedCredentialScope", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.SetRequestedScopes(oauth2.Arguments{"pid_scope"})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Empty(t, request.GetGrantedAudience())
	})

	t.Run("ShouldDoNothingWithoutTheCredentialIssuer", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("pid_scope")

		disabled := &AuthorizeHandler{Config: &oauth2.Config{Issuer: "https://as.example.com"}}

		require.NoError(t, disabled.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Empty(t, request.GetGrantedAudience())
	})
}

func TestAuthorizeHandlerMixedGrant(t *testing.T) {
	handler := &AuthorizeHandler{Config: newTestConfig()}

	t.Run("ShouldAddADetailForAConfigurationGrantedOnlyByScope", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("mdl_scope")
		request.GrantScope("pid_scope")
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid"), {Type: "payment"}})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.AuthorizationDetails{newTestAssignedDetail("pid"), {Type: "payment"}, newTestDerivedDetail("mdl", "mdl_scope")}, request.GetGrantedAuthorizationDetails())
		assert.Equal(t, []string{"pid", "mdl"}, oauth2.CredentialConfigurationIDs(request.GetGrantedAuthorizationDetails()))
		assert.Equal(t, oauth2.Arguments{"https://as.example.com"}, request.GetGrantedAudience())
	})

	t.Run("ShouldNotMarkAConfigurationGrantedByDetailAndScope", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("pid_scope")
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid")})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.AuthorizationDetails{newTestAssignedDetail("pid")}, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldRemoveAClientSuppliedScopeMarker", func(t *testing.T) {
		detail := newTestDetail("pid")
		detail.Extra[oauth2.CredentialMemberDerivedFromScope] = "mdl_scope"

		request := oauth2.NewAuthorizeRequest()
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{detail})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.AuthorizationDetails{newTestAssignedDetail("pid")}, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldNotAddDetailsForScopeAlone", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("mdl_scope")

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Nil(t, request.GetGrantedAuthorizationDetails())
	})

	t.Run("ShouldNotAddDetailsForScopeWithOtherDetails", func(t *testing.T) {
		request := oauth2.NewAuthorizeRequest()
		request.GrantScope("mdl_scope")
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{{Type: "payment"}})

		require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

		assert.Equal(t, oauth2.AuthorizationDetails{{Type: "payment"}}, request.GetGrantedAuthorizationDetails())
	})
}

func TestAuthorizeHandlerAssignsCredentialIdentifiers(t *testing.T) {
	handler := &AuthorizeHandler{Config: newTestConfig()}

	request := oauth2.NewAuthorizeRequest()
	request.GrantScope("mdl_scope")
	request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{{Type: oauth2.AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{oauth2.CredentialMemberConfigurationID: "pid", oauth2.CredentialMemberIdentifiers: []any{"evil"}}}})

	require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

	details := request.GetGrantedAuthorizationDetails()

	require.Len(t, details, 2)
	assert.Equal(t, []any{"pid"}, details[0].Extra[oauth2.CredentialMemberIdentifiers])
	assert.Equal(t, []any{"mdl"}, details[1].Extra[oauth2.CredentialMemberIdentifiers])
}

func TestAuthorizeHandlerRefusesDuplicateConfigurations(t *testing.T) {
	handler := &AuthorizeHandler{Config: newTestConfig()}

	request := oauth2.NewAuthorizeRequest()
	request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid"), newTestDetail("pid")})

	err := handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse())

	assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
	assert.Empty(t, request.GetGrantedAudience())
}

func TestAuthorizeHandlerWithoutIssuer(t *testing.T) {
	config := newTestConfig()
	config.Issuer = ""

	handler := &AuthorizeHandler{Config: config}

	request := oauth2.NewAuthorizeRequest()
	request.GrantScope("mdl_scope")
	request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid")})

	require.NoError(t, handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()))

	assert.Empty(t, request.GetGrantedAudience())
	assert.Equal(t, oauth2.AuthorizationDetails{newTestDetail("pid")}, request.GetGrantedAuthorizationDetails())
}

func TestNewScopedCredentialDetail(t *testing.T) {
	config := &oauth2.CredentialIssuerConfig{Configurations: []*oauth2.CredentialConfiguration{{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"}, {ID: "plain", VCT: "urn:plain"}}}

	assert.Equal(t, "pid_scope", newScopedCredentialDetail(config, "pid").Extra[oauth2.CredentialMemberDerivedFromScope])
	assert.Equal(t, newTestDetail("plain"), newScopedCredentialDetail(config, "plain"))
	assert.Equal(t, newTestDetail("unknown"), newScopedCredentialDetail(config, "unknown"))
}

func TestWithCredentialIdentifiersScopelessConfiguration(t *testing.T) {
	config := &oauth2.CredentialIssuerConfig{Configurations: []*oauth2.CredentialConfiguration{{ID: "plain", VCT: "urn:plain"}}}

	details := withCredentialIdentifiers(config, nil, nil, []string{"plain"})

	assert.Equal(t, oauth2.AuthorizationDetails{newTestAssignedDetail("plain")}, details)
}

func TestAuthorizeHandlerSupported(t *testing.T) {
	handler := &AuthorizeHandler{Config: newTestConfig()}

	assert.Nil(t, handler.ResponseTypesSupported(t.Context()))
	assert.Nil(t, handler.GrantTypesSupported(t.Context()))
	assert.Nil(t, handler.CodeChallengeMethodsSupported(t.Context()))
	assert.Nil(t, handler.IDTokenSigningAlgValuesSupported(t.Context()))
}

func newTestConfig() *oauth2.Config {
	return &oauth2.Config{
		Issuer: "https://as.example.com",
		CredentialIssuer: &oauth2.CredentialIssuerConfig{
			Configurations: []*oauth2.CredentialConfiguration{
				{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
				{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
			},
		},
	}
}

func newTestDetail(id string) oauth2.AuthorizationDetail {
	return oauth2.AuthorizationDetail{Type: oauth2.AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{oauth2.CredentialMemberConfigurationID: id}}
}

func newTestAssignedDetail(id string) oauth2.AuthorizationDetail {
	detail := newTestDetail(id)
	detail.Extra[oauth2.CredentialMemberIdentifiers] = []any{id}

	return detail
}

func newTestDerivedDetail(id, scope string) oauth2.AuthorizationDetail {
	detail := newTestAssignedDetail(id)
	detail.Extra[oauth2.CredentialMemberDerivedFromScope] = scope

	return detail
}
