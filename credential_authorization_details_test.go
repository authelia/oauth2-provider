// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenIDCredentialValidate(t *testing.T) {
	handler := newTestOpenIDCredentialHandler()

	testCases := []struct {
		name   string
		detail string
		err    string
	}{
		{name: "ShouldFailWithoutConfigurationID", detail: `{"type":"openid_credential"}`, err: "the 'credential_configuration_id' member is required"},
		{name: "ShouldFailWithNumericConfigurationID", detail: `{"type":"openid_credential","credential_configuration_id":1}`, err: "the 'credential_configuration_id' member must be a string"},
		{name: "ShouldFailWithUnknownConfigurationID", detail: `{"type":"openid_credential","credential_configuration_id":"unknown"}`, err: "the credential configuration 'unknown' is not supported"},
		{name: "ShouldFailWithLocationsWithoutTheIssuer", detail: `{"type":"openid_credential","credential_configuration_id":"pid","locations":["https://other.example.com"]}`, err: "the 'locations' member must contain the Credential Issuer Identifier 'https://as.example.com'"},
		{name: "ShouldFailWithEmptyClaims", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[]}`, err: "the 'claims' member must be a non-empty array"},
		{name: "ShouldFailWithClaimsNotAnArray", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":{}}`, err: "the 'claims' member must be a non-empty array"},
		{name: "ShouldFailWithClaimNotAnObject", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":["x"]}`, err: "the 'claims' member element at index 0 must be an object"},
		{name: "ShouldFailWithClaimWithoutPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{}]}`, err: "the 'claims' member element at index 0 has an invalid 'path'"},
		{name: "ShouldFailWithEmptyClaimPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":[]}]}`, err: "the 'claims' member element at index 0 has an invalid 'path'"},
		{name: "ShouldFailWithFractionalClaimPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":[1.5]}]}`, err: "the 'claims' member element at index 0 has an invalid 'path'"},
		{name: "ShouldFailWithRepeatedClaimPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["name"]},{"path":["name"]}]}`, err: "the 'claims' member elements at index 0 and 1 are repeated or contradictory"},
		{name: "ShouldFailWithNullAndIndexClaimPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["a",null]},{"path":["a",0]}]}`, err: "the 'claims' member elements at index 0 and 1 are repeated or contradictory"},
		{name: "ShouldFailWithArrayAndObjectClaimPath", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["a",0]},{"path":["a","b"]}]}`, err: "the 'claims' member elements at index 0 and 1 are repeated or contradictory"},
		{name: "ShouldFailWithStringMandatory", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["name"],"mandatory":"true"}]}`, err: "the 'claims' member element at index 0 has a 'mandatory' member which is not a boolean"},
		{name: "ShouldFailWithNullMandatory", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["name"],"mandatory":null}]}`, err: "the 'claims' member element at index 0 has a 'mandatory' member which is not a boolean"},
		{name: "ShouldFailWithNumericMandatory", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["name"],"mandatory":1}]}`, err: "the 'claims' member element at index 0 has a 'mandatory' member which is not a boolean"},
		{name: "ShouldPassWithBooleanMandatoryAndUnknownClaimMember", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["name"],"mandatory":true,"x":1},{"path":["age"],"mandatory":false}]}`},
		{name: "ShouldPassWithDistinctNestedClaimPaths", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["address"]},{"path":["address","street"]},{"path":["degrees",0]},{"path":["degrees",1]}]}`},
		{name: "ShouldPassWithUnknownMember", detail: `{"type":"openid_credential","credential_configuration_id":"pid","format":"x"}`},
		{name: "ShouldPassWithValidClaims", detail: `{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"path":["address","street"]},{"path":["nationalities",null]},{"path":["degrees",0]}]}`},
		{name: "ShouldPassWithLocationsContainingTheIssuer", detail: `{"type":"openid_credential","credential_configuration_id":"pid","locations":["https://as.example.com"]}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var detail AuthorizationDetail

			require.NoError(t, json.Unmarshal([]byte(tc.detail), &detail))

			err := handler.Validate(t.Context(), NewRequest(), detail)

			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestOpenIDCredentialType(t *testing.T) {
	handler := newTestOpenIDCredentialHandler()

	assert.Equal(t, AuthorizationDetailsTypeOpenIDCredential, handler.Type())

	_, disclosing := any(handler).(AuthorizationDetailsTypeDisclosingHandler)

	assert.False(t, disclosing)
}

func TestOpenIDCredentialAssign(t *testing.T) {
	handler := newTestOpenIDCredentialHandler()

	granted := AuthorizationDetails{
		newTestOpenIDCredentialDetail("pid", map[string]any{"format": "x"}),
		newTestOpenIDCredentialDetail("mdl", nil),
	}

	t.Run("ShouldNarrowToTheRequestedConfiguration", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), NewAccessRequest(nil), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("pid", nil)})

		require.NoError(t, err)
		require.Len(t, assigned, 1)
		assert.Equal(t, "pid", assigned[0].Extra[CredentialMemberConfigurationID])
		assert.Equal(t, "x", assigned[0].Extra["format"])
		assert.Equal(t, []any{"pid"}, assigned[0].Extra[CredentialMemberIdentifiers])
	})

	t.Run("ShouldAssignEveryGrantedConfigurationWhenNoneIsRequested", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), NewAccessRequest(nil), granted, nil)

		require.NoError(t, err)
		require.Len(t, assigned, 2)
		assert.Equal(t, []any{"pid"}, assigned[0].Extra[CredentialMemberIdentifiers])
		assert.Equal(t, []any{"mdl"}, assigned[1].Extra[CredentialMemberIdentifiers])
		assert.Nil(t, granted[0].Extra[CredentialMemberIdentifiers])
	})

	t.Run("ShouldReplaceClientSuppliedIdentifiers", func(t *testing.T) {
		evil := AuthorizationDetails{newTestOpenIDCredentialDetail("pid", map[string]any{CredentialMemberIdentifiers: []any{"evil"}})}

		assigned, err := handler.Assign(t.Context(), NewAccessRequest(nil), evil, AuthorizationDetails{newTestOpenIDCredentialDetail("pid", map[string]any{CredentialMemberIdentifiers: []any{"evil"}})})

		require.NoError(t, err)
		require.Len(t, assigned, 1)
		assert.Equal(t, []any{"pid"}, assigned[0].Extra[CredentialMemberIdentifiers])
	})

	testCases := []struct {
		name      string
		requested AuthorizationDetails
		err       string
	}{
		{"ShouldFailWhenTheRequestedConfigurationIsNotGranted", AuthorizationDetails{newTestOpenIDCredentialDetail("other", nil)}, "the credential configuration 'other' was not granted"},
		{"ShouldFailWhenTheRequestedDetailHasNoConfigurationID", AuthorizationDetails{{Type: AuthorizationDetailsTypeOpenIDCredential}}, "the 'credential_configuration_id' member is required"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assigned, err := handler.Assign(t.Context(), NewAccessRequest(nil), granted, tc.requested)

			assert.Nil(t, assigned)
			assert.EqualError(t, err, tc.err)
		})
	}

	t.Run("ShouldFailWhenAConfigurationIsGrantedTwice", func(t *testing.T) {
		duplicated := AuthorizationDetails{newTestOpenIDCredentialDetail("pid", nil), newTestOpenIDCredentialDetail("mdl", nil), newTestOpenIDCredentialDetail("pid", map[string]any{"format": "x"})}

		assigned, err := handler.Assign(t.Context(), NewAccessRequest(nil), duplicated, nil)

		assert.Nil(t, assigned)
		require.ErrorIs(t, err, ErrInvalidAuthorizationDetails)
		assert.EqualError(t, ErrorToDebugRFC6749Error(err), "The requested authorization details are invalid, unknown, or malformed. The credential configuration 'pid' is granted by more than one authorization details object.")
	})
}

func TestOpenIDCredentialAssignRefresh(t *testing.T) {
	handler := newTestOpenIDCredentialHandler()

	granted := AuthorizationDetails{
		newTestOpenIDCredentialDetail("pid", nil),
		newTestOpenIDCredentialDetail("mdl", map[string]any{CredentialMemberDerivedFromScope: "mdl_scope"}),
	}

	t.Run("ShouldDropADetailDerivedFromAScopeNotGranted", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "pid_scope"), granted, nil)

		require.NoError(t, err)
		require.Len(t, assigned, 1)
		assert.Equal(t, "pid", assigned[0].Extra[CredentialMemberConfigurationID])
		assert.Len(t, granted, 2)
	})

	t.Run("ShouldKeepADetailDerivedFromAGrantedScope", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "mdl_scope"), granted, nil)

		require.NoError(t, err)
		require.Len(t, assigned, 2)
		assert.Equal(t, "mdl_scope", assigned[1].Extra[CredentialMemberDerivedFromScope])
		assert.Equal(t, []any{"mdl"}, assigned[1].Extra[CredentialMemberIdentifiers])
	})

	t.Run("ShouldKeepADetailDerivedFromAScopeOnAnotherGrant", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeAuthorizationCode), granted, nil)

		require.NoError(t, err)
		assert.Len(t, assigned, 2)
	})

	t.Run("ShouldAssignARequestedDetailDerivedFromAGrantedScope", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "mdl_scope"), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("mdl", nil)})

		require.NoError(t, err)
		require.Len(t, assigned, 1)
		assert.Equal(t, "mdl", assigned[0].Extra[CredentialMemberConfigurationID])
		assert.Equal(t, "mdl_scope", assigned[0].Extra[CredentialMemberDerivedFromScope])
		assert.Equal(t, []any{"mdl"}, assigned[0].Extra[CredentialMemberIdentifiers])
	})

	t.Run("ShouldKeepADetailDerivedFromAScopeWhenTheRequestNarrowsToAnother", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeAuthorizationCode), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("pid", nil)})

		require.NoError(t, err)
		require.Len(t, assigned, 2)
		assert.Equal(t, []any{"pid"}, assigned[0].Extra[CredentialMemberIdentifiers])
		assert.Equal(t, []any{"mdl"}, assigned[1].Extra[CredentialMemberIdentifiers])
		assert.Equal(t, "mdl_scope", assigned[1].Extra[CredentialMemberDerivedFromScope])
	})

	t.Run("ShouldKeepADetailDerivedFromAGrantedScopeWhenARefreshNarrowsToAnother", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "mdl_scope"), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("pid", nil)})

		require.NoError(t, err)
		require.Len(t, assigned, 2)
		assert.Equal(t, "pid", assigned[0].Extra[CredentialMemberConfigurationID])
		assert.Equal(t, "mdl", assigned[1].Extra[CredentialMemberConfigurationID])
	})

	t.Run("ShouldDropADetailDerivedFromAScopeNotGrantedWhenARefreshNarrows", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "pid_scope"), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("pid", nil)})

		require.NoError(t, err)
		require.Len(t, assigned, 1)
		assert.Equal(t, "pid", assigned[0].Extra[CredentialMemberConfigurationID])
	})

	t.Run("ShouldFailWhenTheRequestedConfigurationWasDropped", func(t *testing.T) {
		assigned, err := handler.Assign(t.Context(), newTestOpenIDCredentialRefreshRequest(GrantTypeRefreshToken, "pid_scope"), granted, AuthorizationDetails{newTestOpenIDCredentialDetail("mdl", nil)})

		assert.Nil(t, assigned)
		assert.EqualError(t, err, "the credential configuration 'mdl' was not granted")
	})
}

func TestCredentialConfigurationIDs(t *testing.T) {
	details := AuthorizationDetails{
		newTestOpenIDCredentialDetail("pid", nil),
		{Type: "payment", Extra: map[string]any{CredentialMemberConfigurationID: "x"}},
		{Type: AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{CredentialMemberConfigurationID: 1}},
		newTestOpenIDCredentialDetail("mdl", nil),
		newTestOpenIDCredentialDetail("pid", nil),
	}

	assert.Equal(t, []string{"pid", "mdl"}, CredentialConfigurationIDs(details))
	assert.Nil(t, CredentialConfigurationIDs(nil))
}

func newTestOpenIDCredentialHandler() *OpenIDCredentialAuthorizationDetailsTypeHandler {
	return &OpenIDCredentialAuthorizationDetailsTypeHandler{Config: &Config{
		Issuer: "https://as.example.com",
		CredentialIssuer: &CredentialIssuerConfig{
			Configurations: []*CredentialConfiguration{
				{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
				{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
			},
		},
	}}
}

func newTestOpenIDCredentialDetail(id string, extra map[string]any) AuthorizationDetail {
	detail := AuthorizationDetail{Type: AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{CredentialMemberConfigurationID: id}}

	for key, value := range extra {
		detail.Extra[key] = value
	}

	return detail
}

func newTestOpenIDCredentialRefreshRequest(grant GrantType, scopes ...string) *AccessRequest {
	request := NewAccessRequest(nil)
	request.GrantTypes = Arguments{string(grant)}

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	return request
}
