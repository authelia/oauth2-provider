// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid4vci"
)

// OpenID4VCIPreAuthorizedCodeFactory creates the OpenID4VCI 1.0 pre-authorized code grant token endpoint handler. The
// handler is inert unless oauth2.CredentialIssuerConfig.PreAuthorizedCode is on, and without the handler the grant is
// answered 'unsupported_grant_type'. It requires a configuration implementing oauth2.CredentialIssuerConfigProvider
// and a storage implementing oauth2.CredentialOfferStorage, and panics without either. The access tokens it issues
// must be stored, not stateless, for the Credential Endpoint to accept the token of an anonymous grant.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.5
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func OpenID4VCIPreAuthorizedCodeFactory(config oauth2.Configurator, storage any, strategy any) any {
	if _, ok := config.(oauth2.CredentialIssuerConfigProvider); !ok {
		panic("oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider")
	}

	offers, ok := storage.(oauth2.CredentialOfferStorage)
	if !ok {
		panic("oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a storage implementing oauth2.CredentialOfferStorage")
	}

	return &openid4vci.PreAuthorizedCodeHandler{
		Storage:                offers,
		TokenRevocationStorage: storage.(hoauth2.TokenRevocationStorage),
		AccessTokenStrategy:    strategy.(hoauth2.AccessTokenStrategy),
		RefreshTokenStrategy:   strategy.(hoauth2.RefreshTokenStrategy),
		CoreStorage:            storage.(hoauth2.CoreStorage),
		Config:                 config,
	}
}
