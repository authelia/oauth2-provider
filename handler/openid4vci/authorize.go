// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"slices"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// AuthorizeHandler grants the Credential Issuer access to the authorization once the end user has consented. When the
// granted scopes or 'openid_credential' authorization details name a credential configuration, it grants the
// Credential Issuer Identifier as an audience, so the access token is accepted at the Credential Endpoint. When an
// 'openid_credential' detail is granted, it also grants a detail for each configuration granted only by its scope, so
// the token response carries a 'credential_identifiers' value for every granted configuration, and records the scope in
// its oauth2.CredentialMemberDerivedFromScope member so a refresh without that scope drops it. Every granted
// 'openid_credential' detail is given its 'credential_identifiers', replacing any value the client supplied. Two granted
// 'openid_credential' details naming the same configuration fail with oauth2.ErrInvalidAuthorizationDetails. It is
// inert unless Config implements oauth2.CredentialIssuerConfigProvider and returns a configuration, and Config returns
// an issuer. A request carrying 'issuer_state' is validated against its Credential Offer, which needs Storage, and the
// 'issuer_state' is consumed once the end user has consented. It must precede the hoauth2.AuthorizeExplicitGrantHandler,
// the hoauth2.AuthorizeImplicitGrantTypeHandler and the openid.OpenIDConnectHybridHandler. The device authorization
// and CIBA grants do not run it.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
type AuthorizeHandler struct {
	Config oauth2.Configurator

	// Storage stores the Credential Offers. A request carrying 'issuer_state' fails with oauth2.ErrServerError when it
	// is nil.
	Storage oauth2.CredentialOfferStorage
}

// HandleAuthorizeEndpointRequest implements oauth2.AuthorizeEndpointHandler.
func (h *AuthorizeHandler) HandleAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, _ oauth2.AuthorizeResponder) (err error) {
	config := h.credentialIssuerConfig(ctx)
	if config == nil {
		return nil
	}

	issuer := h.Config.GetIssuer(ctx)

	offer, err := h.issuerStateOffer(ctx, config, request)
	if err != nil {
		return err
	}

	details := request.GetGrantedAuthorizationDetails().Clone()

	granted, err := grantedCredentialConfigurationIDs(details)
	if err != nil {
		return err
	}

	scoped := scopedCredentialConfigurationIDs(config, request.GetGrantedScopes())

	// OpenID4VCI 1.0 Section 5.1.3: consumed only once nothing else can fail.
	if err = h.consumeIssuerState(ctx, offer, append(slices.Clone(granted), scoped...)); err != nil {
		return err
	}

	if len(granted) == 0 && len(scoped) == 0 {
		return nil
	}

	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, so the Credential Issuer is only an
	// audience when a credential was granted.
	request.GrantAudience(issuer)

	if len(granted) == 0 {
		return nil
	}

	request.SetGrantedAuthorizationDetails(withCredentialIdentifiers(config, details, granted, scoped))

	return nil
}

// withCredentialIdentifiers returns the details with an 'openid_credential' detail added for each scoped configuration
// which none of them grants, recording its scope in the oauth2.CredentialMemberDerivedFromScope member, and with the
// 'credential_identifiers' of every 'openid_credential' detail set to its 'credential_configuration_id'. The member is
// removed from the details given. The details are modified in place.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
func withCredentialIdentifiers(config *oauth2.CredentialIssuerConfig, details oauth2.AuthorizationDetails, granted, scoped []string) oauth2.AuthorizationDetails {
	// OpenID4VCI 1.0 Section 5.1.2: only a detail derived from a scope records the scope.
	// ASVS v5.0.0-15.3.3: only permitted fields may be set, so the member which this server derives from a scope is
	// removed from a client value.
	for _, detail := range details {
		if detail.Type == oauth2.AuthorizationDetailsTypeOpenIDCredential {
			delete(detail.Extra, oauth2.CredentialMemberDerivedFromScope)
		}
	}

	// OpenID4VCI 1.0 Section 8.2: once 'credential_identifiers' are returned only 'credential_identifier' is usable.
	// OpenID4VCI 1.0 Section 5.1.2: the scope is recorded so the detail lapses with it.
	for _, id := range scoped {
		if !slices.Contains(granted, id) {
			details = append(details, newScopedCredentialDetail(config, id))
		}
	}

	// OpenID4VCI 1.0 Section 6.2: the identifiers are assigned by the library, not the client.
	// ASVS v5.0.0-15.3.3: only permitted fields may be set, so the identifiers a client supplied are replaced by those
	// of this server.
	for i, detail := range details {
		if id, ok := detail.Extra[oauth2.CredentialMemberConfigurationID].(string); ok && detail.Type == oauth2.AuthorizationDetailsTypeOpenIDCredential {
			details[i].Extra[oauth2.CredentialMemberIdentifiers] = []any{id}
		}
	}

	return details
}

// newScopedCredentialDetail returns the 'openid_credential' detail granted for a configuration requested only by its
// scope, recording the scope in its oauth2.CredentialMemberDerivedFromScope member when the configuration has one.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
func newScopedCredentialDetail(config *oauth2.CredentialIssuerConfig, id string) (detail oauth2.AuthorizationDetail) {
	detail = oauth2.AuthorizationDetail{
		Type:  oauth2.AuthorizationDetailsTypeOpenIDCredential,
		Extra: map[string]any{oauth2.CredentialMemberConfigurationID: id},
	}

	if configuration := config.Configuration(id); configuration != nil && configuration.Scope != "" {
		detail.Extra[oauth2.CredentialMemberDerivedFromScope] = configuration.Scope
	}

	return detail
}

// scopedCredentialConfigurationIDs returns the distinct configuration identifiers the granted scopes name. Unknown scope
// values are ignored.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
func scopedCredentialConfigurationIDs(config *oauth2.CredentialIssuerConfig, scopes oauth2.Arguments) (ids []string) {
	for _, scope := range scopes {
		if configuration := config.ConfigurationByScope(scope); configuration != nil && !slices.Contains(ids, configuration.ID) {
			ids = append(ids, configuration.ID)
		}
	}

	return ids
}

// grantedCredentialConfigurationIDs returns the 'credential_configuration_id' of each granted 'openid_credential'
// detail, failing when two details name the same configuration.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
func grantedCredentialConfigurationIDs(details oauth2.AuthorizationDetails) (ids []string, err error) {
	for _, detail := range details {
		id, ok := detail.Extra[oauth2.CredentialMemberConfigurationID].(string)
		if !ok || detail.Type != oauth2.AuthorizationDetailsTypeOpenIDCredential {
			continue
		}

		if slices.Contains(ids, id) {
			return nil, errorsx.WithStack(oauth2.ErrInvalidAuthorizationDetails.WithHint("A credential configuration is granted by more than one authorization details object.").WithDebugf("The credential configuration '%s' is granted more than once.", id))
		}

		ids = append(ids, id)
	}

	return ids, nil
}

// ResponseTypesSupported implements oauth2.AuthorizeEndpointHandler.
func (h *AuthorizeHandler) ResponseTypesSupported(_ context.Context) (types []string) {
	return nil
}

// GrantTypesSupported implements oauth2.AuthorizeEndpointHandler.
func (h *AuthorizeHandler) GrantTypesSupported(_ context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported implements oauth2.AuthorizeEndpointHandler.
func (h *AuthorizeHandler) CodeChallengeMethodsSupported(_ context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported implements oauth2.AuthorizeEndpointHandler.
func (h *AuthorizeHandler) IDTokenSigningAlgValuesSupported(_ context.Context) (algs []string) {
	return nil
}
