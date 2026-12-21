// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeferredCredentialAccessDerivedDetail(t *testing.T) {
	config := &CredentialIssuerConfig{
		Configurations: []*CredentialConfiguration{
			{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
			{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
		},
	}

	transaction := &DeferredCredentialTransaction{ConfigurationID: "mdl", CredentialIdentifier: "mdl"}

	t.Run("ShouldRefuseADerivedDetailWithoutItsScope", func(t *testing.T) {
		rfc := ErrorToRFC6749Error(deferredCredentialAccess(config, newTestCredentialRequestAccessRequest(true), transaction))

		assert.Equal(t, ErrInsufficientScope.ErrorField, rfc.ErrorField)
		assert.Equal(t, "mdl_scope", rfc.ScopeField)
	})

	t.Run("ShouldAcceptADerivedDetailWithItsScope", func(t *testing.T) {
		require.NoError(t, deferredCredentialAccess(config, newTestCredentialRequestAccessRequest(true, "mdl_scope"), transaction))
	})

	t.Run("ShouldAcceptAnExplicitDetailWithoutTheScope", func(t *testing.T) {
		assert.NoError(t, deferredCredentialAccess(config, newTestCredentialRequestAccessRequest(false), transaction))
	})
}
