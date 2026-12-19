// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid4vci"
)

// OpenID4VCIFactory creates the OpenID4VCI 1.0 authorize endpoint handler, which grants the Credential Issuer audience
// and the 'openid_credential' authorization details for configurations granted by scope, and validates and consumes
// 'issuer_state' with the storage when it implements oauth2.CredentialOfferStorage. It panics if the config does not
// implement oauth2.CredentialIssuerConfigProvider.
//
// It MUST be registered before OAuth2AuthorizeExplicitFactory, OAuth2AuthorizeImplicitFactory and
// OpenIDConnectHybridFactory.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1
func OpenID4VCIFactory(config oauth2.Configurator, storage any, strategy any) any {
	if _, ok := config.(oauth2.CredentialIssuerConfigProvider); !ok {
		panic("oauth2: OpenID4VCIFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider")
	}

	offers, _ := storage.(oauth2.CredentialOfferStorage)

	return &openid4vci.AuthorizeHandler{Config: config, Storage: offers}
}

// NewOpenID4VCIStrategy creates the default OpenID4VCI 1.0 Credential Issuer strategy, issuing stateless 'c_nonce'
// values under a key derived from the global secret. Set it as oauth2.CredentialIssuerConfig.Strategy. It panics if
// the config does not implement oauth2.CredentialIssuerConfigProvider.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7
func NewOpenID4VCIStrategy(config oauth2.Configurator) oauth2.CredentialIssuerStrategy {
	provider, ok := config.(interface {
		oauth2.Configurator
		oauth2.CredentialIssuerConfigProvider
	})
	if !ok {
		panic("oauth2: NewOpenID4VCIStrategy requires a configuration implementing oauth2.CredentialIssuerConfigProvider")
	}

	return &openid4vci.DefaultStrategy{Config: provider}
}
