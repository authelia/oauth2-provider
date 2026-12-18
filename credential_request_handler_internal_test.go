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

func TestCredentialRequestConfigurationDerivedDetail(t *testing.T) {
	config := &CredentialIssuerConfig{
		Configurations: []*CredentialConfiguration{
			{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
			{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
		},
	}

	members := map[string]json.RawMessage{vciParameterCredentialIdentifier: json.RawMessage(`"mdl"`)}

	t.Run("ShouldRefuseADerivedDetailWithoutItsScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(true), members)

		rfc := ErrorToRFC6749Error(err)

		assert.Nil(t, configuration)
		assert.Empty(t, identifier)
		assert.Equal(t, ErrInsufficientScope.ErrorField, rfc.ErrorField)
		assert.Equal(t, "mdl_scope", rfc.ScopeField)
		assert.Equal(t, "The request requires higher privileges than provided by the Access Token. The credential used to authenticate the request is not granted the scope of the credential identifier.", rfc.GetDescription())
	})

	t.Run("ShouldAcceptADerivedDetailWithItsScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(true, "mdl_scope"), members)

		require.NoError(t, err)
		assert.Equal(t, "mdl", configuration.ID)
		assert.Equal(t, "mdl", identifier)
	})

	t.Run("ShouldAcceptAnExplicitDetailWithoutTheScope", func(t *testing.T) {
		configuration, identifier, _, err := credentialRequestConfiguration(config, newTestCredentialRequestAccessRequest(false), members)

		require.NoError(t, err)
		assert.Equal(t, "mdl", configuration.ID)
		assert.Equal(t, "mdl", identifier)
	})
}

func newTestCredentialRequestAccessRequest(derived bool, scopes ...string) *AccessRequest {
	detail := AuthorizationDetail{Type: AuthorizationDetailsTypeOpenIDCredential, Extra: map[string]any{
		CredentialMemberConfigurationID: "mdl",
		CredentialMemberIdentifiers:     []any{"mdl"},
	}}

	if derived {
		detail.Extra[CredentialMemberDerivedFromScope] = "mdl_scope"
	}

	request := NewAccessRequest(nil)
	request.SetGrantedAuthorizationDetails(AuthorizationDetails{detail})

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	return request
}
