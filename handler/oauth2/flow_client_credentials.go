// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ClientCredentialsGrantHandler handles the OAuth 2.0 client credentials grant at the token endpoint.
type ClientCredentialsGrantHandler struct {
	*HandleHelper
	Config interface {
		oauth2.ScopeStrategyProvider
		oauth2.AudienceStrategyProvider
		oauth2.ResourceStrategyProvider
		oauth2.AccessTokenLifespanProvider
		oauth2.ClientCredentialsImplicitProvider
	}
}

// HandleTokenEndpointRequest implements RFC 6749 Section 4.4.2.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.4.2
func (c *ClientCredentialsGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client := request.GetClient()

	// The client is already authenticated, as client authentication is never skipped for this grant.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1
	// ASVS v5.0.0-10.4.10: this grant relies on client authentication alone, so a public client is refused.
	if client.IsPublic() {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is marked as public and is thus not allowed to use authorization grant 'client_credentials'."))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the client
	// credentials grant.
	if !client.GetGrantTypes().Has(consts.GrantTypeClientCredentials) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'client_credentials'."))
	}

	scopes := request.GetRequestedScopes()
	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	if len(scopes) == 0 && !request.GetRequestForm().Has(consts.FormParameterScope) {
		if pclient, ok := client.(oauth2.ClientCredentialsFlowRequestedScopeImplicitClient); ok && pclient.GetClientCredentialsFlowRequestedScopeImplicit() {
			request.SetRequestedScopes(client.GetScopes())
		}
	} else {
		// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
		// refused.
		for _, scope := range scopes {
			if !strategy(client.GetScopes(), scope) {
				return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
			}
		}
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only an audience or resource the client is
	// registered for can be requested.
	if err = oauth2.ValidateRequestedAudienceAndResource(ctx, c.Config, request, request.GetRequestedAudience(), request.GetRequestedResource()); err != nil {
		return err
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	// ASVS v5.0.0-8.2.2: access to specific data needs an explicit permission, so the requested authorization details
	// are validated for the client.
	if err = oauth2.ValidateAuthorizationDetails(ctx, c.Config, request, request.GetRequestedAuthorizationDetails()); err != nil {
		return err
	}

	lifespan := oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeClientCredentials, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	clock := oauth2.GetClock(ctx, c.Config)

	request.GetSession().SetExpiresAt(oauth2.AccessToken, clock.NowUTC().Add(lifespan))

	return nil
}

// PopulateTokenEndpointResponse implements RFC 6749 Section 4.4.3.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.4.3
func (c *ClientCredentialsGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the client
	// credentials grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeClientCredentials) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'client_credentials'."))
	}

	if c.Config.GetClientCredentialsFlowImplicitGrantRequested(ctx) {
		if len(request.GetGrantedScopes()) == 0 {
			for _, scope := range request.GetRequestedScopes() {
				request.GrantScope(scope)
			}
		}

		if len(request.GetGrantedAudience()) == 0 {
			for _, audience := range request.GetRequestedAudience() {
				request.GrantAudience(audience)
			}
		}

		if len(request.GetGrantedResource()) == 0 {
			for _, resource := range request.GetRequestedResource() {
				request.GrantResource(resource)
			}
		}

		if len(request.GetGrantedAuthorizationDetails()) == 0 {
			request.SetGrantedAuthorizationDetails(request.GetRequestedAuthorizationDetails())
		}
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	if err = oauth2.ValidateAuthorizationDetailsTypes(ctx, c.Config, request.GetClient(), request.GetGrantedAuthorizationDetails()); err != nil {
		return err
	}

	lifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeClientCredentials, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	_, err = c.IssueAccessToken(ctx, lifespan, request, response)

	return err
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler. The RFC 9396
// 'authorization_details' parameter is accepted. The requested details are granted by the policy of the client: the
// types the client may request and the oauth2.AuthorizationDetailsTypeHandler of each type.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
func (c *ClientCredentialsGrantHandler) CanHandleAuthorizationDetails(_ context.Context, _ oauth2.AccessRequester) (handle bool) {
	return true
}

// CanSkipClientAuth always returns false, client authentication is never skipped for the client credentials grant.
func (c *ClientCredentialsGrantHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) (skip bool) {
	// ASVS v5.0.0-10.4.10: confidential clients must be authenticated for token requests, and this grant never waives
	// it.
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'client_credentials'.
func (c *ClientCredentialsGrantHandler) CanHandleTokenEndpointRequest(_ context.Context, request oauth2.AccessRequester) (handle bool) {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeClientCredentials)
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *ClientCredentialsGrantHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeClientCredentials}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *ClientCredentialsGrantHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *ClientCredentialsGrantHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *ClientCredentialsGrantHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

var (
	_ oauth2.TokenEndpointHandler                     = (*ClientCredentialsGrantHandler)(nil)
	_ oauth2.AuthorizationDetailsTokenEndpointHandler = (*ClientCredentialsGrantHandler)(nil)
)
