// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// OpenIDConnectHybridHandler handles the OpenID Connect hybrid flow.
type OpenIDConnectHybridHandler struct {
	AuthorizeImplicitGrantTypeHandler *hoauth2.AuthorizeImplicitGrantTypeHandler
	AuthorizeExplicitGrantHandler     *hoauth2.AuthorizeExplicitGrantHandler
	IDTokenHandleHelper               *IDTokenHandleHelper
	OpenIDConnectRequestValidator     *OpenIDConnectRequestValidator
	OpenIDConnectRequestStorage       OpenIDConnectRequestStorage

	Enigma *jwt.DefaultStrategy

	Config interface {
		oauth2.IDTokenLifespanProvider
		oauth2.MinParameterEntropyProvider
		oauth2.ScopeStrategyProvider
	}
}

// HandleAuthorizeEndpointRequest implements oauth2.AuthorizeEndpointHandler.
//
//nolint:gocyclo
func (c *OpenIDConnectHybridHandler) HandleAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.AuthorizeResponder) (err error) {
	clock := oauth2.GetClock(ctx, c.Config)

	if len(request.GetResponseTypes()) < 2 {
		return nil
	}

	if !request.GetResponseTypes().Matches(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow) && !request.GetResponseTypes().Matches(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeAuthorizationCodeFlow) && !request.GetResponseTypes().Matches(consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow) {
		return nil
	}

	request.SetDefaultResponseMode(oauth2.ResponseModeFragment)

	// The client must be registered for the 'implicit' grant to receive an ID Token or Access Token from the
	// authorization endpoint.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so a token from the authorization endpoint needs
	// the implicit grant.
	if request.GetResponseTypes().HasOneOf(consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeImplicitFlowToken) && !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	// OpenID Connect Core 1.0 Section 3.3.2.1: the 'id_token' response type issues an ID Token, which needs the
	// 'openid' scope; checked before any code or token is issued.
	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so no ID Token is issued unless the 'openid' scope was
	// granted.
	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowIDToken) && !request.GetGrantedScopes().Has(consts.ScopeOpenID) {
		if request.GetRequestedScopes().Has(consts.ScopeOpenID) {
			return errorsx.WithStack(oauth2.ErrAccessDenied.WithHint("The 'id_token' response type requires the 'openid' scope, which was not granted."))
		}

		return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The 'id_token' response type requires the 'openid' scope."))
	}

	// There is no requirement to check response types here as they are validated in the AuthorizeRequestHandler.

	if err = c.OpenIDConnectRequestValidator.ValidateRedirectURIs(ctx, request); err != nil {
		return err
	}

	var session Session

	if session, err = c.OpenIDConnectRequestValidator.ValidatePrompt(ctx, request); err != nil {
		return err
	}

	if err = c.OpenIDConnectRequestValidator.ValidateClaims(ctx, request); err != nil {
		return err
	}

	// The nonce is actually not required for hybrid flows. It fails the OpenID Connect Conformity
	// Test Module "oidcc-ensure-request-without-nonce-succeeds-for-code-flow" if enabled.
	//
	nonce := request.GetRequestForm().Get(consts.FormParameterNonce)

	// ASVS v5.0.0-10.1.2: a response must be tied to the transaction of the client, so a 'nonce' is required when an ID
	// Token is returned from the authorization endpoint.
	if len(nonce) == 0 && request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowIDToken) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Parameter 'nonce' must be set when requesting an ID Token using the OpenID Connect Hybrid Flow."))
	}

	// ASVS v5.0.0-10.1.2: the 'nonce' must not be guessable, so one which is too short is refused. Only its length can
	// be checked here.
	if len(nonce) > 0 && len(nonce) < c.Config.GetMinParameterEntropy(ctx) {
		return errorsx.WithStack(oauth2.ErrInsufficientEntropy.WithHintf("Parameter 'nonce' is set but does not satisfy the minimum entropy of %d characters.", c.Config.GetMinParameterEntropy(ctx)))
	}

	client := request.GetClient()
	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
	// refused.
	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowToken) {
		if err = oauth2.ValidateAuthorizationDetailsTypes(ctx, c.Config, client, request.GetGrantedAuthorizationDetails()); err != nil {
			return err
		}
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL protocols may be used and connections must use TLS, so an
	// insecure redirect URI is refused.
	if err = oauth2.ValidateRedirectURISecurity(ctx, c.AuthorizeExplicitGrantHandler.Config, client, request.GetRedirectURI()); err != nil {
		return err
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so a code needs the authorization code grant.
	if request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) && !client.GetGrantTypes().Has(consts.GrantTypeAuthorizationCode) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'authorization_code'."))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so a token from the authorization endpoint needs
	// the implicit grant.
	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowToken) && !client.GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	// Hybrid flow uses implicit flow config for the ID Token's lifespan.
	lifespan := oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeImplicit, oauth2.IDToken, c.Config.GetIDTokenLifespan(ctx))

	idTokenExpiresAt := getIDTokenExpiresAt(session, lifespan, clock.NowUTC())

	if err = setNonceUsed(ctx, c.OpenIDConnectRequestStorage, request, c.getNonceExpiresAt(ctx, request, idTokenExpiresAt)); err != nil {
		return err
	}

	claims := session.IDTokenClaims()

	var hash string

	// FAPI 1.0 Advanced. This fulfills the ID Token as a detached signature requirement. It should be noted that in
	// the FAPI 2.0 profile this is replaced by PKCE and PAR.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#id-token-as-detached-signature-1
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.5
	if request.GetResponseTypes().Matches(consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken) {
		if state := request.GetState(); len(state) != 0 && claims != nil {
			if hash, err = c.IDTokenHandleHelper.ComputeHash(ctx, request.GetClient(), request.GetState()); err != nil {
				return err
			}

			claims.StateHash = hash
		}
	}

	if request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) {
		var (
			code, signature string
		)

		if code, signature, err = c.AuthorizeExplicitGrantHandler.AuthorizeCodeStrategy.GenerateAuthorizeCode(ctx, request); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}

		// This is required because we must limit the authorize code lifespan.
		// ASVS v5.0.0-10.4.3: an authorization code may last at most 10 minutes for Levels 1 and 2, so each has a
		// configured expiry.
		request.GetSession().SetExpiresAt(oauth2.AuthorizeCode, clock.NowUTC().Add(c.AuthorizeExplicitGrantHandler.Config.GetAuthorizeCodeLifespan(ctx)).Truncate(jwt.TimePrecision))

		if err = c.AuthorizeExplicitGrantHandler.CoreStorage.CreateAuthorizeCodeSession(ctx, signature, request.Sanitize(c.AuthorizeExplicitGrantHandler.GetAuthorizeCodeSessionParameters(ctx))); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}

		response.AddParameter(consts.FormParameterAuthorizationCode, code)
		request.SetResponseTypeHandled(consts.ResponseTypeAuthorizationCodeFlow)

		if hash, err = c.IDTokenHandleHelper.ComputeHash(ctx, request.GetClient(), response.GetParameters().Get(consts.FormParameterAuthorizationCode)); err != nil {
			return err
		}

		claims.CodeHash = hash

		if request.GetGrantedScopes().Has(consts.ScopeOpenID) {
			if err = c.OpenIDConnectRequestStorage.CreateOpenIDConnectSession(ctx, signature, request.Sanitize(oidcParameters)); err != nil {
				return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
			}
		}
	}

	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowToken) {
		// MISS ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the 'token' response type must not be used, and 'code token' and
		// 'code id_token token' issue an access token from the authorization endpoint. They only work when the hybrid
		// factory is composed explicitly.
		if err = c.AuthorizeImplicitGrantTypeHandler.IssueImplicitAccessToken(ctx, request, response); err != nil {
			return errorsx.WithStack(err)
		}

		request.SetResponseTypeHandled(consts.ResponseTypeImplicitFlowToken)

		if hash, err = c.IDTokenHandleHelper.ComputeHash(ctx, request.GetClient(), response.GetParameters().Get(consts.AccessResponseAccessToken)); err != nil {
			return err
		}

		claims.AccessTokenHash = hash
	}

	if _, ok := response.GetParameters()[consts.FormParameterState]; !ok && len(request.GetState()) != 0 {
		response.AddParameter(consts.FormParameterState, request.GetState())
	}

	if !request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowIDToken) {
		return nil
	}

	setIDTokenExpiresAt(session, idTokenExpiresAt)

	if err = c.IDTokenHandleHelper.IssueImplicitIDToken(ctx, lifespan, request, response); err != nil {
		return errorsx.WithStack(err)
	}

	request.SetResponseTypeHandled(consts.ResponseTypeImplicitFlowIDToken)

	return nil
}

func (c *OpenIDConnectHybridHandler) getNonceExpiresAt(ctx context.Context, request oauth2.AuthorizeRequester, idTokenExpiresAt time.Time) (expiresAt time.Time) {
	clock := oauth2.GetClock(ctx, c.Config)

	now := clock.NowUTC()

	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowIDToken) {
		expiresAt = idTokenExpiresAt
	}

	if request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) {
		if code := now.Add(c.AuthorizeExplicitGrantHandler.Config.GetAuthorizeCodeLifespan(ctx)); code.After(expiresAt) {
			expiresAt = code
		}
	}

	return expiresAt
}

// ValidateAuthorizeRequest validates the client's grant types, the requested scopes, and the 'redirect_uri', 'prompt',
// 'max_age', and 'nonce' parameters of an OpenID Connect 1.0 Hybrid Flow authorize request.
func (c *OpenIDConnectHybridHandler) ValidateAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	types := request.GetResponseTypes()

	if len(types) < 2 || (!types.Matches(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow) && !types.Matches(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeAuthorizationCodeFlow) && !types.Matches(consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeAuthorizationCodeFlow)) {
		return nil
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so a token from the authorization endpoint needs
	// the implicit grant.
	if types.HasOneOf(consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeImplicitFlowToken) && !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so an ID Token needs the 'openid' scope.
	if types.Has(consts.ResponseTypeImplicitFlowIDToken) && !request.GetRequestedScopes().Has(consts.ScopeOpenID) {
		return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The 'id_token' response type requires the 'openid' scope."))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so a code needs the authorization code grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeAuthorizationCode) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'authorization_code'."))
	}

	if err = c.OpenIDConnectRequestValidator.ValidateRedirectURIs(ctx, request); err != nil {
		return err
	}

	if err = c.OpenIDConnectRequestValidator.validatePromptParameters(ctx, request); err != nil {
		return err
	}

	// ASVS v5.0.0-10.1.2: a response must be tied to the transaction of the client, so a 'nonce' is required when an ID
	// Token is returned from the authorization endpoint.
	if types.Has(consts.ResponseTypeImplicitFlowIDToken) && len(request.GetRequestForm().Get(consts.FormParameterNonce)) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Parameter 'nonce' must be set when requesting an ID Token using the OpenID Connect Hybrid Flow."))
	}

	return nil
}

// ResponseTypesSupported returns the response types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *OpenIDConnectHybridHandler) ResponseTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.ResponseTypeHybridFlowIDToken, consts.ResponseTypeHybridFlowToken, consts.ResponseTypeHybridFlowBoth}
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *OpenIDConnectHybridHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeImplicit}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *OpenIDConnectHybridHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns the JWS algorithms this handler can sign an ID Token with.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *OpenIDConnectHybridHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return c.IDTokenHandleHelper.IDTokenSigningAlgValuesSupported(ctx)
}

var (
	_ oauth2.AuthorizeEndpointHandler  = (*OpenIDConnectHybridHandler)(nil)
	_ oauth2.AuthorizeRequestValidator = (*OpenIDConnectHybridHandler)(nil)
)
