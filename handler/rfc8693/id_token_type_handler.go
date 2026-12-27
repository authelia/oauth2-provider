// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// IDTokenTypeHandler is a response handler for the ID Token grant using the implicit grant type
// as defined in RFC8693.
//
// An ID Token represents an authentication rather than an authorization and grants no scope, so a token exchange
// with an ID Token as the 'subject_token' cannot request a scope. For the same reason an ID Token is only issued for
// an ID Token or refresh token 'subject_token'.
//
// An ID Token 'subject_token' is only accepted from the client it was issued to, and other than for an Identity
// Assertion JWT Authorization Grant or a JWT authorization grant only when that client opts in with
// GetAllowOwnIDTokenExchange, as RFC 8693 Section 2.2.2 refuses a token that is unacceptable based on policy.
//
// OpenID Connect defines no 'typ' value for an ID Token, so openid.DefaultIDTokenValidationStrategy only rejects a token
// whose 'typ' identifies another type. A deployment that signs other JWTs for the client with the ID Token key and issuer
// MUST positively identify an ID Token with its own openid.TokenValidationStrategy, for example by a claim or a reserved
// key.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.3.3
type IDTokenTypeHandler struct {
	Config oauth2.Configurator

	Strategy           jwt.Strategy
	IssueStrategy      openid.OpenIDConnectTokenStrategy
	ValidationStrategy openid.TokenValidationStrategy

	Storage
}

// HandleTokenEndpointRequest implements RFC 8693 Section 2.1 and the oauth2.TokenEndpointHandler.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
func (c *IDTokenTypeHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var session Session

	if session, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()

	if err = c.validateIssuable(ctx, request); err != nil {
		return err
	}

	if form.Get(consts.FormParameterSubjectTokenType) != consts.TokenTypeRFC8693IDToken && form.Get(consts.FormParameterActorTokenType) != consts.TokenTypeRFC8693IDToken {
		return nil
	}

	if form.Get(consts.FormParameterActorTokenType) == consts.TokenTypeRFC8693IDToken {
		var unpacked map[string]any

		token := form.Get(consts.FormParameterActorToken)

		prior := bindingOf(request.GetSession())

		if unpacked, err = c.validate(ctx, request, token); err != nil {
			return err
		}

		if err = c.inherit(ctx, request, unpacked, tokenRoleActor, prior); err != nil {
			return err
		}

		session.SetActorToken(unpacked)
	}

	if form.Get(consts.FormParameterSubjectTokenType) == consts.TokenTypeRFC8693IDToken {
		var unpacked map[string]any

		token := form.Get(consts.FormParameterSubjectToken)

		prior := bindingOf(request.GetSession())

		if unpacked, err = c.validate(ctx, request, token); err != nil {
			return err
		}

		if err = c.validateSubjectPolicy(ctx, request); err != nil {
			return err
		}

		if err = c.inherit(ctx, request, unpacked, tokenRoleSubject, prior); err != nil {
			return err
		}

		// Get the subject and populate session.
		session.SetSubject(unpacked[consts.ClaimSubject].(string))
		session.SetSubjectToken(unpacked)

		login := &jwt.IDTokenClaims{}
		login.FromMap(unpacked)

		carryAuthenticationContext(session, login, nil)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 8693 Section 2.2 and the oauth2.TokenEndpointHandler.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2
func (c *IDTokenTypeHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	if _, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()

	requestedTokenType := form.Get(consts.FormParameterRequestedTokenType)

	if requestedTokenType == "" {
		requestedTokenType = c.Config.GetDefaultRFC8693RequestedTokenType(ctx)
	}

	if !c.issues(requestedTokenType) {
		return nil
	}

	if err = c.issue(ctx, request, response); err != nil {
		return err
	}

	return nil
}

// CanSkipClientAuth indicates if client auth can be skipped, which is not possible for RFC8693.
func (c *IDTokenTypeHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A token exchange is never made without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest indicates if the token endpoint request can be handled which is true only if the
// 'grant_type' is exactly and only 'urn:ietf:params:oauth:grant-type:token-exchange'.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
func (c *IDTokenTypeHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) bool {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
}

func (c *IDTokenTypeHandler) validate(ctx context.Context, request oauth2.AccessRequester, token string) (claims map[string]any, err error) {
	if claims, err = c.ValidationStrategy.ValidateIDToken(ctx, request, token, oauth2.IDTokenValidationClientOpts(ctx, c.Config, request.GetClient())...); err != nil {
		if failure, ok := oauth2.IssuerKeySourceFailure(err); ok {
			return nil, errorsx.WithStack(failure)
		}

		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Unable to parse the id_token").WithWrap(err).WithDebugError(err))
	}

	// OpenID Connect Core 1.0 Section 3.1.3.7 requires the 'iss' claim to exactly match the Issuer Identifier of the
	// OpenID Provider, which is the issuer every ID Token from this server is generated with.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
	expectedIssuer := c.Config.GetIssuer(ctx)

	iss, _ := claims[consts.ClaimIssuer].(string)

	var ok bool

	if _, ok = ValidateIssuer(iss, expectedIssuer, nil); !ok {
		if expectedIssuer == "" {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'iss' from token is not a trusted issuer.").WithDebug("The issuer of this server is not configured, so no issuer is trusted."))
		}

		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'iss' from token must match the '%s'.", expectedIssuer))
	}

	if _, ok = claims[consts.ClaimSubject].(string); !ok {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'sub' is missing."))
	}

	// The ID Token 'aud', and 'azp' when present, must be the requesting client. This is the inverse of
	// validateExchangeTokenPolicy, which forbids a client exchanging a token issued to itself.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#IDToken
	mapped, clientID := jwt.MapClaims(claims), request.GetClient().GetID()

	// ASVS v5.0.0-9.2.3: A token must be intended for the service. The 'aud' claim must have the client which presents
	// it.
	if !mapped.VerifyAudience(clientID, true) {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'aud' from the id_token must include the OAuth 2.0 Client '%s'.", clientID))
	}

	// ASVS v5.0.0-9.2.3: A token must be intended for the service. The 'azp' claim must be the client which presents
	// it, when it is present.
	if !mapped.VerifyAuthorizedParty(clientID, false) {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'azp' from the id_token must be the OAuth 2.0 Client '%s' when it is present.", clientID))
	}

	return claims, nil
}

func (c *IDTokenTypeHandler) validateSubjectPolicy(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if IsIDJAGRequest(ctx, request, c.Config) {
		return nil
	}

	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.2
	// ASVS v5.0.0-8.2.1, v5.0.0-9.2.2: A token must be meant for the purpose it is used for. An ID Token can not be
	// exchanged for access unless the client is configured to permit it.
	if authorizationGrantType(ctx, request, c.Config) == nil && !allowsOwnIDTokenExchange(request.GetClient()) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Clients are not allowed to perform a token exchange on their own ID Tokens."))
	}

	if isTxnTokenRequest(ctx, request, c.Config) {
		return nil
	}

	return validateSubjectTokenScope(request, nil)
}

func (c *IDTokenTypeHandler) inherit(ctx context.Context, request oauth2.AccessRequester, claims map[string]any, role tokenRole, prior tokenBinding) (err error) {
	var incoming tokenBinding

	if incoming, err = bindingOfConfirmation(claims); err != nil {
		return err
	}

	return inheritTokenBinding(ctx, c.Config, request, incoming, role, prior)
}

func (c *IDTokenTypeHandler) validateIssuable(ctx context.Context, request oauth2.AccessRequester) error {
	form := request.GetRequestForm()

	requestedTokenType := form.Get(consts.FormParameterRequestedTokenType)
	if requestedTokenType == "" {
		requestedTokenType = c.Config.GetDefaultRFC8693RequestedTokenType(ctx)
	}

	// OpenID Connect Core 1.0 Section 2 makes an ID Token a statement about the authentication of the End-User, so one
	// is only issued from a 'subject_token' that carries such an authentication. Any other subject would assert a
	// login the client never received.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#IDToken
	if requestedTokenType == consts.TokenTypeRFC8693IDToken {
		// ASVS v5.0.0-9.2.2: A token must be meant for the purpose it is used for. An ID Token is only issued from a
		// token which records an authentication.
		switch form.Get(consts.FormParameterSubjectTokenType) {
		case consts.TokenTypeRFC8693IDToken, consts.TokenTypeRFC8693RefreshToken:
		default:
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("An ID Token can only be issued by a token exchange whose '%s' is an ID Token or a refresh token.", consts.FormParameterSubjectTokenType))
		}
	}

	return nil
}

func (c *IDTokenTypeHandler) issue(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if err = requireSubjectToken(request); err != nil {
		return err
	}

	if err = requireActorToken(request); err != nil {
		return err
	}

	var (
		session openid.Session
		ok      bool
	)

	if session, ok = request.GetSession().(openid.Session); !ok || session == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because session must be of type 'openid.Session'."))
	}

	subject := session.GetSubject()

	if subject == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because subject is an empty string."))
	}

	session.IDTokenClaims().Subject = subject

	claims := session.IDTokenClaims()

	clock := oauth2.GetClock(ctx, c.Config)
	lifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeTokenExchange, oauth2.IDToken, c.Config.GetIDTokenLifespan(ctx))

	if claims.ExpirationTime == nil || claims.ExpirationTime.IsZero() {
		claims.ExpirationTime = jwt.NewNumericDate(clock.NowUTC().Add(lifespan))
	}

	claims.ExpirationTime = jwt.NewNumericDate(capToSubjectTokenExpiry(ctx, c.Config, request, claims.ExpirationTime.Time))

	var token string

	if token, err = c.IssueStrategy.GenerateIDToken(ctx, lifespan, request); err != nil {
		return err
	}

	if err = consumeTokenJTIs(ctx, c.Config, c.Storage, request); err != nil {
		return err
	}

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.RFC8693NAToken)
	response.SetExpiresIn(claims.ExpirationTime.Sub(clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	response.SetExtra(consts.FormParameterIssuedTokenType, consts.TokenTypeRFC8693IDToken)

	return nil
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *IDTokenTypeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *IDTokenTypeHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *IDTokenTypeHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns the configured ID Token type identifier when it is issuable.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *IDTokenTypeHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return IssuableTokenTypes(ctx, c.Config, func(identifier string, _ oauth2.RFC8693TokenType) bool {
		return c.issues(identifier)
	})
}

func (c *IDTokenTypeHandler) issues(identifier string) bool {
	return identifier == consts.TokenTypeRFC8693IDToken
}

var (
	_ oauth2.TokenEndpointHandler = (*IDTokenTypeHandler)(nil)
)
