// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// AuthorizeImplicitGrantTypeHandler is a response handler for the Authorize Code grant using the implicit grant type
// as defined in RFC 6749 Section 4.2.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.2
type AuthorizeImplicitGrantTypeHandler struct {
	AccessTokenStrategy AccessTokenStrategy
	// AccessTokenStorage is used to persist session data across requests.
	AccessTokenStorage AccessTokenStorage

	Config interface {
		oauth2.AccessTokenLifespanProvider
		oauth2.ScopeStrategyProvider
		oauth2.AudienceStrategyProvider
		oauth2.ResourceStrategyProvider
		oauth2.RedirectURISecurityProvider
	}
}

// ValidateAuthorizeRequest validates that the client may use the 'implicit' grant for an authorize request whose
// 'response_type' is exactly 'token'.
func (c *AuthorizeImplicitGrantTypeHandler) ValidateAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	if !request.GetResponseTypes().ExactOne(consts.ResponseTypeImplicitFlowToken) {
		return nil
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the implicit grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	return nil
}

// HandleAuthorizeEndpointRequest handles an authorize request whose 'response_type' is exactly 'token'. It requires the
// client to be registered for the 'implicit' grant type, validates the requested scopes, audience and resources against
// the client, and then issues the access token.
func (c *AuthorizeImplicitGrantTypeHandler) HandleAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.AuthorizeResponder) (err error) {
	// This let's us define multiple response types, for example open id connect's id_token.
	if !request.GetResponseTypes().ExactOne(consts.ResponseTypeImplicitFlowToken) {
		return nil
	}

	request.SetDefaultResponseMode(oauth2.ResponseModeFragment)

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the implicit grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	client := request.GetClient()

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL protocols may be used and connections must use TLS, so an
	// insecure redirect URI is refused.
	if err = oauth2.ValidateRedirectURISecurity(ctx, c.Config, client, request.GetRedirectURI()); err != nil {
		return err
	}

	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
	// refused.
	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only an audience the client is registered for
	// can be requested.
	if err = oauth2.GetAudienceStrategy(ctx, c.Config, client)(client.GetAudience(), request.GetRequestedAudience()); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only a resource the client is registered for
	// can be requested.
	if err = oauth2.GetResourceStrategy(ctx, c.Config, client)(client.GetResource(), request.GetRequestedResource()); err != nil {
		return err
	}

	return c.IssueImplicitAccessToken(ctx, request, response)
}

// IssueImplicitAccessToken validates the granted authorization details, generates and persists an access token, and
// adds the 'access_token', 'expires_in', 'token_type', 'state' and 'scope' parameters to the response.
func (c *AuthorizeImplicitGrantTypeHandler) IssueImplicitAccessToken(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.AuthorizeResponder) (err error) {
	clock := oauth2.GetClock(ctx, c.Config)

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
	if err = oauth2.ValidateAuthorizationDetailsTypes(ctx, c.Config, request.GetClient(), request.GetGrantedAuthorizationDetails()); err != nil {
		return err
	}

	// Only override expiry if none is set.
	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeImplicit, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	if request.GetSession().GetExpiresAt(oauth2.AccessToken).IsZero() {
		request.GetSession().SetExpiresAt(oauth2.AccessToken, clock.NowUTC().Add(atLifespan).Truncate(jwt.TimePrecision))
	}

	// Generate the code.
	// MISS ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the 'token' response type (implicit flow) must no longer be used, and
	// this issues an access token from the authorization endpoint. It exists for compatibility and only works when its
	// factory is composed explicitly.
	token, signature, err := c.AccessTokenStrategy.GenerateAccessToken(ctx, request)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = c.AccessTokenStorage.CreateAccessTokenSession(ctx, signature, request.Sanitize([]string{})); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	response.AddParameter(consts.AccessResponseAccessToken, token)
	response.AddParameter(consts.AccessResponseExpiresIn, strconv.FormatInt(int64(getExpiresIn(request, oauth2.AccessToken, atLifespan, clock.NowUTC())/time.Second), 10))
	response.AddParameter(consts.AccessResponseTokenType, oauth2.BearerAccessToken)

	if state := request.GetState(); len(state) != 0 {
		response.AddParameter(consts.FormParameterState, state)
	}

	response.AddParameter(consts.AccessResponseScope, strings.Join(request.GetGrantedScopes(), " "))

	request.SetResponseTypeHandled(consts.ResponseTypeImplicitFlowToken)

	return nil
}

// ResponseTypesSupported returns the response types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *AuthorizeImplicitGrantTypeHandler) ResponseTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.ResponseTypeImplicitFlowToken}
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *AuthorizeImplicitGrantTypeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeImplicit}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *AuthorizeImplicitGrantTypeHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *AuthorizeImplicitGrantTypeHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

var (
	_ oauth2.AuthorizeEndpointHandler  = (*AuthorizeImplicitGrantTypeHandler)(nil)
	_ oauth2.AuthorizeRequestValidator = (*AuthorizeImplicitGrantTypeHandler)(nil)
)
