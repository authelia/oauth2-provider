// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CustomJWTTypeHandler handles the token types configured as a *JWTType.
//
// A custom JWT is only accepted as a 'subject_token' or 'actor_token' when its JWTType sets Validate, and only issued
// when its JWTType sets Issue. An accepted JWT must have an 'iss' claim the client's permitted issuer list or
// JWTValidationConfig.Issuer trusts, and an 'aud' claim which includes the requesting client or a value of
// JWTValidationConfig.ExpectedAudience. An issued JWT always has the 'iss' claim JWTIssueConfig.Issuer. RFC 8693
// Section 2.1 requires the validation procedures appropriate for the indicated token type.
//
// A token exchange with a custom JWT as the 'subject_token' may only request the scopes in the token's 'scope' claim,
// either the space-delimited list RFC 8693 Section 4.2 defines or an array of strings, and cannot request a scope
// when the token has no such claim. When the 'requested_token_type' is an Identity Assertion JWT Authorization Grant,
// the 'subject_token' must instead be an assertion whose 'aud' claim includes the requesting client and whose 'typ' is
// not an access token type, and its 'scope' claim does not limit the requested scopes.
//
// An issued custom JWT carries the granted scopes in its 'scope' claim, unless the session already sets that claim.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-4.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.3.3
type CustomJWTTypeHandler struct {
	Config oauth2.RFC8693ConfigProvider

	jwt.Strategy
	Storage
}

// HandleTokenEndpointRequest implements RFC 8693 Section 2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.1
func (c *CustomJWTTypeHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var session Session

	if session, err = exchangeSession(request); err != nil {
		return err
	}

	form := request.GetRequestForm()
	tokenTypes := c.Config.GetRFC8693TokenTypes(ctx)
	actorTokenType := tokenTypes[form.Get(consts.FormParameterActorTokenType)]
	subjectTokenType := tokenTypes[form.Get(consts.FormParameterSubjectTokenType)]

	if actorTokenType != nil && actorTokenType.GetType(ctx) == consts.TokenTypeRFC8693JWT {
		var unpacked map[string]any

		token := form.Get(consts.FormParameterActorToken)

		if unpacked, err = c.validate(ctx, request, actorTokenType, token, tokenRoleActor); err != nil {
			return err
		}

		if err = c.inherit(ctx, request, unpacked, tokenRoleActor); err != nil {
			return err
		}

		session.SetActorToken(unpacked)
	}

	if subjectTokenType != nil && subjectTokenType.GetType(ctx) == consts.TokenTypeRFC8693JWT {
		var unpacked map[string]any

		token := form.Get(consts.FormParameterSubjectToken)

		if unpacked, err = c.validate(ctx, request, subjectTokenType, token, tokenRoleSubject); err != nil {
			return err
		}

		if err = c.inherit(ctx, request, unpacked, tokenRoleSubject); err != nil {
			return err
		}

		var subject string

		// Get the subject and populate session.
		if subject, err = c.GetSubjectForTokenExchange(ctx, request, unpacked); err != nil {
			return errExchangeSubjectLookup(err)
		}

		session.SetSubjectToken(unpacked)
		session.SetSubject(subject)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 8693 Section 2.2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1
func (c *CustomJWTTypeHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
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

	tokenTypes := c.Config.GetRFC8693TokenTypes(ctx)
	tokenType := tokenTypes[requestedTokenType]

	if !c.issues(ctx, requestedTokenType, tokenType) {
		return nil
	}

	if err = c.issue(ctx, request, tokenType, response); err != nil {
		return err
	}

	return nil
}

// CanSkipClientAuth indicates if client auth can be skipped.
func (c *CustomJWTTypeHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A token exchange is never made without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest indicates if the token endpoint request can be handled.
func (c *CustomJWTTypeHandler) CanHandleTokenEndpointRequest(_ context.Context, request oauth2.AccessRequester) bool {
	// The parameter 'grant_type' is REQUIRED. Value MUST be set to "urn:ietf:params:oauth:grant-type:token-exchange".
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
}

func (c *CustomJWTTypeHandler) parse(ctx context.Context, client oauth2.Client, validation *JWTValidationConfig, value string) (token *jwt.Token, err error) {
	if validation.ValidateFunc == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The JSON Web Token type has no ValidateFunc."))
	}

	var config oauth2.JWTClockSkewProvider = noJWTClockSkew{config: c.Config}

	if p, ok := c.Config.(oauth2.JWTClockSkewProvider); ok {
		config = p
	}

	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	if token, err = jwt.ParseCustomWithClaimsOptions(value, jwt.MapClaims{}, validation.ValidateFunc, customJWTAlgorithms(ctx, c.Config, client, validation), jwt.ValidateTimeFunc(oauth2.GetClock(ctx, c.Config).NowUTC), jwt.ValidateClockSkew(oauth2.GetJWTClockSkew(ctx, config, client))); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Unable to parse the JSON web token").WithWrap(err).WithDebugError(err))
	}

	return token, nil
}

func optInSignatureAlgorithms(ctx context.Context, config any) (algs []jose.SignatureAlgorithm) {
	if provider, ok := config.(oauth2.JWTStrategyProvider); ok {
		return jwt.OptInSignatureAlgorithms(ctx, provider.GetJWTStrategy(ctx))
	}

	return nil
}

func customJWTAlgorithms(ctx context.Context, config any, client oauth2.Client, validation *JWTValidationConfig) (algs []jose.SignatureAlgorithm) {
	if len(validation.SigningAlgValues) == 0 {
		// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used. RSASSA-PKCS1-v1_5 is not
		// approved by ASVS but is accepted for interoperability. Set JWTValidationConfig.SigningAlgValues to leave it
		// out.
		algs = slices.Concat([]jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.Ed25519}, optInSignatureAlgorithms(ctx, config))
	} else {
		for _, alg := range validation.SigningAlgValues {
			// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. The algorithm 'none' is removed even
			// when configured.
			if alg != jwt.JSONWebTokenAlgNone {
				algs = append(algs, jose.SignatureAlgorithm(alg))
			}
		}
	}

	permitted := oauth2.SecurityProfileSigningAlgValues(ctx, config, client)
	if permitted == nil {
		return algs
	}

	return slices.DeleteFunc(algs, func(alg jose.SignatureAlgorithm) bool {
		return !slices.Contains(permitted, string(alg))
	})
}

type noJWTClockSkew struct {
	config any
}

func (noJWTClockSkew) GetJWTClockSkew(context.Context) time.Duration {
	return 0
}

func (n noJWTClockSkew) GetFAPI2SecurityProfile(ctx context.Context) bool {
	return oauth2.IsFAPI2SecurityProfile(ctx, n.config)
}

func (n noJWTClockSkew) GetFAPI1SecurityProfile(ctx context.Context) oauth2.FAPI1SecurityProfile {
	return oauth2.GetFAPI1SecurityProfile(ctx, n.config, nil)
}

func (c *CustomJWTTypeHandler) inherit(ctx context.Context, request oauth2.AccessRequester, claims map[string]any, role tokenRole) (err error) {
	var incoming tokenBinding

	if incoming, err = bindingOfConfirmation(claims); err != nil {
		return err
	}

	return inheritTokenBinding(ctx, c.Config, request, incoming, role, bindingOf(request.GetSession()))
}

//nolint:gocyclo
func (c *CustomJWTTypeHandler) validate(ctx context.Context, request oauth2.AccessRequester, tokenType oauth2.RFC8693TokenType, token string, role tokenRole) (map[string]any, error) {
	jwtType, ok := tokenType.(*JWTType)
	if !ok || jwtType == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("Token type '%s' is supposed to be of type JWT but is not castable to 'JWTType'", tokenType.GetName(ctx)))
	}

	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.12
	// ASVS v5.0.0-9.2.2: A token must be meant for the purpose it is used for. A JWT authorization grant can not be
	// exchanged for another token.
	if jwtType.Issue != nil && jwtType.Issue.AuthorizationGrant {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("A JWT authorization grant of the type '%s' cannot be exchanged.", jwtType.GetName(ctx)))
	}

	validation := jwtType.Validate

	if validation == nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The '%s' token type is not accepted as %s.", jwtType.GetName(ctx), role.hint()))
	}

	ftoken, err := c.parse(ctx, request.GetClient(), validation, token)
	if err != nil {
		return nil, err
	}

	if err = validateCustomJWTType(ctx, jwtType, ftoken); err != nil {
		return nil, err
	}

	clock := oauth2.GetClock(ctx, c.Config)

	window := validation.JWTLifetimeToleranceWindow
	if window == 0 {
		window = 1 * time.Hour
	}

	claims := ftoken.Claims.ToMapClaims()

	if issued, exists := claims[consts.ClaimIssuedAt]; exists {
		// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span. One issued longer ago than the
		// window is refused.
		if iat, _ := claimvalue.Number[int64](issued); time.Unix(iat, 0).Add(window).Before(clock.NowUTC()) {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'iat' from token is too far in the past."))
		}
	}

	// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span. The 'exp' claim is required.
	if _, exists := claims[consts.ClaimExpirationTime]; !exists {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'exp' from token is missing."))
	}

	// RFC 7519 Section 4.1.4 defines 'exp' as a NumericDate. The claims validation treats a value which truncates to 0 as
	// absent, and comparing it as a float keeps a value too large for an int64 from wrapping around.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4
	expiry, ok := numericDate(claims[consts.ClaimExpirationTime])

	// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span. An 'exp' which is not valid, or which
	// is too far in the future, is refused.
	switch {
	case !ok || expiry < 1:
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'exp' from token is not a valid expiration time."))
	case expiry > float64(clock.NowUTC().Add(window).Unix()):
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'exp' from token is too far in the future."))
	}

	iss, _ := claims[consts.ClaimIssuer].(string)

	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.12
	// ASVS v5.0.0-9.2.2: A token must be meant for the purpose it is used for. A JWT authorization grant which this
	// server issued can not be exchanged as another type.
	if oauth2.IsAuthorizationGrantIssuer(ctx, c.Config.GetRFC8693TokenTypes(ctx), iss) {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("A JWT authorization grant issued by this authorization server cannot be used as %s.", role.hint()))
	}

	if err = c.validateIssuerIsNotIDTokenIssuer(ctx, iss); err != nil {
		return nil, err
	}

	allowed := clientAllowedIssuers(request.GetClient(), role)

	if _, ok = ValidateIssuer(iss, validation.Issuer, allowed); !ok {
		if len(allowed) > 0 {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'iss' from token is not in the OAuth 2.0 Client's permitted issuer list."))
		}

		if validation.Issuer == "" {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'iss' from token is not a trusted issuer.").WithDebugf("The JSON Web Token type '%s' has no validation 'Issuer' and the OAuth 2.0 Client has no permitted issuer list, so no issuer is trusted.", jwtType.GetName(ctx)))
		}

		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'iss' from token must match the '%s'.", validation.Issuer))
	}

	if err = validateCustomJWTAudience(request, validation, claims); err != nil {
		return nil, err
	}

	if err = c.validateCustomJWTOwner(ctx, request, role, token, claims); err != nil {
		return nil, err
	}

	if err = validateCustomJWTScope(ctx, request, c.Config, role, claims); err != nil {
		return nil, err
	}

	// The JTI is marked as used by the token type handler which issues the token.
	if validation.ValidateJTI {
		if jti, _ := claims[consts.ClaimJWTID].(string); jti == "" {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Claim 'jti' from token is missing."))
		}
	}

	return claims, nil
}

// validateCustomJWTOwner applies the exchange permission of the client a custom JWT this authorization server issued
// was requested by, which its 'client_id' claim identifies, when another client presents it. A 'client_id' claim
// identifies a client of the issuer, so the claim of a token which is not signed with a key of this authorization
// server is not a client of this authorization server.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-4.3
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
func (c *CustomJWTTypeHandler) validateCustomJWTOwner(ctx context.Context, request oauth2.AccessRequester, role tokenRole, token string, claims jwt.MapClaims) (err error) {
	client := request.GetClient()

	id, _ := claims[consts.ClaimClientIdentifier].(string)

	if id == "" || id == client.GetID() || c.Strategy == nil {
		return nil
	}

	if _, err = c.Decode(ctx, token); err != nil {
		if failure, ok := oauth2.IssuerKeySourceFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return nil
	}

	var owner oauth2.Client

	if owner, err = oauth2.GetClient(ctx, c.Config, c.Storage, id); err != nil {
		if failure, ok := oauth2.IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The OAuth 2.0 client %s the token was issued to could not be resolved.", id).WithWrap(err).WithDebugError(err))
	}

	if !permitsExchange(owner, client, resolveRequestedTokenType(ctx, request, c.Config), role) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The OAuth 2.0 client is not permitted to exchange %s issued to client %s", role.hint(), id))
	}

	return nil
}

func validateCustomJWTType(ctx context.Context, jwtType *JWTType, token *jwt.Token) error {
	typ, _ := token.Header[jwt.JSONWebTokenHeaderType].(string)

	// ASVS v5.0.0-9.2.2: A token must be the correct type. An Identity Assertion JWT Authorization Grant is refused.
	if oauth2.IsIDJAGTokenType(typ) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("A '%s' cannot be exchanged.", consts.TokenTypeRFC8693IDJAG))
	}

	// ASVS v5.0.0-9.2.2: A token must be the correct type. A Transaction Token is refused.
	if oauth2.IsTxnTokenType(typ) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("A '%s' cannot be exchanged.", consts.TokenTypeRFC8693TxnToken))
	}

	// RFC 8725 Section 3.11 explicit typing keeps another kind of JWT signed by a trusted key, such as an RFC 9068
	// access token or a Logout Token, from being accepted as this type.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.11
	// ASVS v5.0.0-9.2.2: A token must be the correct type. A 'typ' which is not permitted for the token type, such as
	// that of an access token, is refused.
	if err := token.Valid(jwt.ValidateTypes(jwtType.GetTypes()...), jwt.ValidateAllowEmptyType(true)); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The 'typ' header '%s' is not permitted for the token type '%s'.", typ, jwtType.GetName(ctx)).WithWrap(err).WithDebugError(err))
	}

	return nil
}

func (c *CustomJWTTypeHandler) validateIssuerIsNotIDTokenIssuer(ctx context.Context, iss string) error {
	// An ID Token is validated by the ID Token type, which binds it to the client it was issued to. RFC 8725 Section
	// 3.12 requires mutually exclusive validation rules for JWTs from one issuer.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.12
	if provider, ok := c.Config.(oauth2.IssuerProvider); ok {
		// ASVS v5.0.0-9.2.2: A token must be the correct type. A JWT with the issuer of this server must be exchanged
		// as an ID Token.
		if issuer := provider.GetIssuer(ctx); issuer != "" && iss == issuer {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'iss' from token is the issuer of this server, so the token must be exchanged as '%s'.", consts.TokenTypeRFC8693IDToken))
		}
	}

	return nil
}

//nolint:gocyclo
func (c *CustomJWTTypeHandler) issue(ctx context.Context, request oauth2.AccessRequester, tokenType oauth2.RFC8693TokenType, response oauth2.AccessResponder) (err error) {
	if err = requireSubjectToken(request); err != nil {
		return err
	}

	if err = requireActorToken(request); err != nil {
		return err
	}

	jwtType, _ := tokenType.(*JWTType)
	if jwtType == nil {
		return errorsx.WithStack(
			oauth2.ErrServerError.WithDebugf("Token type '%s' is supposed to be of type JWT but is not castable to 'JWTType'", tokenType.GetName(ctx)))
	}

	if jwtType.Issue == nil {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The '%s' token type is not supported as a '%s'.", jwtType.GetName(ctx), consts.FormParameterRequestedTokenType))
	}

	if jwtType.Issue.Issuer == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The JSON Web Token type '%s' has no issuer.", jwtType.GetName(ctx)))
	}

	if jwtType.Issue.AuthorizationGrant {
		return c.issueAuthorizationGrant(ctx, request, jwtType, response)
	}

	session, ok := request.GetSession().(openid.Session)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate JWT because session must be of type 'openid.Session'."))
	}

	clock := oauth2.GetClock(ctx, c.Config)
	claims := session.IDTokenClaims()

	if claims.Subject = session.GetSubject(); claims.Subject == "" {
		return errorsx.WithStack(oauth2.ErrServerError.
			WithDebug("Failed to generate the JSON Web Token because the session subject is empty. The token exchange handler chain must populate the subject from the subject_token before the custom JWT handler runs."))
	}

	if claims.ExpirationTime == nil || claims.ExpirationTime.IsZero() {
		claims.ExpirationTime = jwt.NewNumericDate(clock.NowUTC().Add(c.expiry(ctx, request.GetClient(), jwtType)))
	}

	claims.ExpirationTime = jwt.NewNumericDate(capToSubjectTokenExpiry(ctx, c.Config, request, claims.ExpirationTime.Time))

	claims.Issuer = jwtType.Issue.Issuer

	// The token is signed with the ID Token key and typed 'JWT', so an ID Token issuer would make it valid as an ID
	// Token. RFC 8725 Section 3.12 requires mutually exclusive validation rules for JWTs from one issuer.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.12
	if err = c.validateIssuedIssuer(ctx, jwtType, claims.Issuer); err != nil {
		return err
	}

	// The issued JWT's audience MUST reflect THIS exchange's audience/resource parameters per RFC 8693 Section 2.1, not
	// any audience that happened to be on the session from a prior OIDC flow. Replace rather than append.
	switch {
	case len(request.GetGrantedAudience()) > 0 || len(request.GetGrantedResource()) > 0:
		// ASVS v5.0.0-9.2.4: A key which signs tokens for different audiences needs each to name its own. The audience
		// is that of this exchange.
		claims.Audience = oauth2.JoinGrantedAudienceAndResource(request.GetGrantedAudience(), request.GetGrantedResource())
	case len(jwtType.Issue.Audience) > 0:
		claims.Audience = append([]string(nil), jwtType.Issue.Audience...)
	default:
		// ASVS v5.0.0-9.2.4, v5.0.0-16.5.3: A token must name its audience. One is not issued when the audience can not
		// be determined.
		return errorsx.WithStack(oauth2.ErrInvalidTarget.
			WithHint("Unable to determine the audience for the issued JSON Web Token.").
			WithDebugf("The token exchange request did not include an 'audience' or 'resource' parameter and the JSON Web Token type '%s' has no default audience configured.", jwtType.GetName(ctx)))
	}

	if claims.JTI == "" {
		claims.JTI = uuid.New().String()
	}

	claims.IssuedAt = jwt.NewNumericDate(clock.NowUTC())

	// OpenID Connect Key Binding 1.0 Section 4 pairs the 'cnf' claim with a 'typ' of 'dpop+id_token', and Section 9.3
	// has the Relying Party read that pair as the marker of a key-bound ID Token. The exchanged token is not an ID
	// Token and no proof of possession is confirmed for it, so neither may be carried over from the ID Token state
	// oauth2.ApplyIDTokenConfirmation leaves on the session.
	mapped := claims.ToMapClaims()

	delete(mapped, consts.ClaimConfirmation)

	// RFC 8693 Section 5 suggests the 'scope' claim to restrict the contexts in which delegated rights can be exercised,
	// and Section 4.2 defines it as a space-separated list. A value the session already carries is kept.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-4.2
	if _, exists := mapped[consts.ClaimScope]; !exists && len(request.GetGrantedScopes()) > 0 {
		mapped[consts.ClaimScope] = strings.Join(request.GetGrantedScopes(), " ")
	}

	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-4.3
	mapped[consts.ClaimClientIdentifier] = request.GetClient().GetID()

	headers := stripIDTokenConfirmationHeader(session.IDTokenHeaders())

	var token string

	if token, _, err = c.Encode(ctx, mapped, slices.Concat(oauth2.SecurityProfileEncodeOptions(ctx, c.Config, request.GetClient()), oauth2.ResponseEncryptionEncodeOptions(ctx, c.Config, oauth2.ResponseEncryptionTargetIDToken), []jwt.StrategyOpt{jwt.WithHeaders(headers), jwt.WithIDTokenClient(request.GetClient())})...); err != nil {
		return oauth2.ClientKeySetEncodeError(err)
	}

	if err = consumeTokenJTIs(ctx, c.Config, c.Storage, request); err != nil {
		return err
	}

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.RFC8693NAToken)
	response.SetExpiresIn(time.Duration(claims.GetExpirationTimeSafe().UnixNano() - clock.NowUTC().UnixNano()))
	response.SetScopes(request.GetGrantedScopes())
	response.SetExtra(consts.FormParameterIssuedTokenType, requestedTokenTypeIdentifier(ctx, request, c.Config))

	return nil
}

// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-2.3.3
//
//nolint:gocyclo
func (c *CustomJWTTypeHandler) issueAuthorizationGrant(ctx context.Context, request oauth2.AccessRequester, jwtType *JWTType, response oauth2.AccessResponder) (err error) {
	session, err := exchangeSession(request)
	if err != nil {
		return err
	}

	targets := oauth2.JoinGrantedAudienceAndResource(request.GetGrantedAudience(), request.GetGrantedResource())
	// ASVS v5.0.0-9.2.4: A token must name its audience. A JWT authorization grant is only for a single authorization
	// server.
	if len(targets) != 1 {
		return errorsx.WithStack(oauth2.ErrInvalidTarget.WithHint("A JWT authorization grant must identify a single authorization server."))
	}

	if err = c.validateIssuedIssuer(ctx, jwtType, jwtType.Issue.Issuer); err != nil {
		return err
	}

	if err = c.validateIDTokenIssuerConfigured(ctx, jwtType); err != nil {
		return err
	}

	clock := oauth2.GetClock(ctx, c.Config)
	now := clock.NowUTC()
	expires := capToSubjectTokenExpiry(ctx, c.Config, request, now.Add(c.grantExpiry(request.GetClient(), jwtType)))

	if expires.Unix() <= now.Unix() {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The '%s' expires too soon to issue a JWT authorization grant.", consts.FormParameterSubjectToken))
	}

	protected := map[string]any{
		consts.ClaimIssuer:         jwtType.Issue.Issuer,
		consts.ClaimAudience:       slices.Clone([]string(targets)),
		consts.ClaimExpirationTime: expires.Unix(),
		consts.ClaimIssuedAt:       now.Unix(),
		consts.ClaimJWTID:          uuid.New().String(),
	}

	subject := request.GetSession().GetSubject()

	claims := map[string]any{consts.ClaimSubject: subject}

	if scopes := request.GetGrantedScopes(); len(scopes) > 0 {
		claims[consts.ClaimScope] = strings.Join(scopes, " ")
	}

	var act map[string]any

	if act, err = buildActClaim(session); err != nil {
		return err
	}

	if act == nil {
		if prior, ok := session.GetSubjectToken()[consts.ClaimActor].(map[string]any); ok {
			act = copyClaimMap(prior)
		}
	}

	if len(act) > 0 {
		claims[consts.ClaimActor] = act
	}

	maps.Copy(claims, protected)

	if jwtType.Issue.TranscribeClaims != nil {
		claims[consts.ClaimAudience] = slices.Clone([]string(targets))

		if err = jwtType.Issue.TranscribeClaims(ctx, request, claims); err != nil {
			return errorsx.WithStack(err)
		}

		maps.Copy(claims, protected)
	}

	if transcribed, _ := claims[consts.ClaimSubject].(string); transcribed == "" {
		// RFC 8693 Section 2.2.2: a subject token that is unacceptable is an 'invalid_request'.
		if subject == "" {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The '%s' does not identify a subject.", consts.FormParameterSubjectToken))
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate the JWT authorization grant because its 'sub' claim is not a non-empty string."))
	}

	var token string

	if token, _, err = c.Encode(ctx, jwt.MapClaims(claims), append(oauth2.SecurityProfileEncodeOptions(ctx, c.Config, request.GetClient()), jwt.WithIssuerSigningAlg(jwtType.Issue.SigningAlg))...); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = consumeTokenJTIs(ctx, c.Config, c.Storage, request); err != nil {
		return err
	}

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.RFC8693NAToken)
	response.SetExpiresIn(expires.Sub(clock.NowUTC()))

	if scopes := scopeClaim(claims); len(scopes) > 0 {
		response.SetScopes(scopes)
	}

	response.SetExtra(consts.FormParameterIssuedTokenType, requestedTokenTypeIdentifier(ctx, request, c.Config))

	return nil
}

// validateIDTokenIssuerConfigured refuses to issue while the ID Token token type is registered with no issuer, as it
// would then accept a grant whose 'aud' claim names a client as an ID Token.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.12
func (c *CustomJWTTypeHandler) validateIDTokenIssuerConfigured(ctx context.Context, jwtType *JWTType) error {
	if c.Config.GetRFC8693TokenTypes(ctx)[consts.TokenTypeRFC8693IDToken] == nil {
		return nil
	}

	if provider, ok := c.Config.(oauth2.IssuerProvider); ok && provider.GetIssuer(ctx) != "" {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrServerError.
		WithDebugf("The JSON Web Token type '%s' issues JWT authorization grants but the ID Token token type is registered without the issuer of this server, so a grant would be accepted as an ID Token.", jwtType.GetName(ctx)))
}

func (c *CustomJWTTypeHandler) validateIssuedIssuer(ctx context.Context, jwtType *JWTType, iss string) error {
	if provider, ok := c.Config.(oauth2.IssuerProvider); ok {
		// ASVS v5.0.0-9.2.2: The type of a token must be identifiable. The issuer of this server is refused, as the JWT
		// would be valid as an ID Token.
		if issuer := provider.GetIssuer(ctx); issuer != "" && iss == issuer {
			return errorsx.WithStack(oauth2.ErrServerError.
				WithDebugf("The JSON Web Token type '%s' has the issuer '%s' which is the issuer of this server, so the issued token would be accepted as an ID Token.", jwtType.GetName(ctx), iss))
		}
	}

	return nil
}

func (c *CustomJWTTypeHandler) expiry(ctx context.Context, client oauth2.Client, jwtType *JWTType) time.Duration {
	if jwtType.Issue != nil && jwtType.Issue.Expiry > 0 {
		return jwtType.Issue.Expiry
	}

	fallback := time.Hour

	if provider, ok := c.Config.(oauth2.AccessTokenLifespanProvider); ok {
		if lifespan := provider.GetAccessTokenLifespan(ctx); lifespan > 0 {
			fallback = lifespan
		}
	}

	return oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeTokenExchange, oauth2.AccessToken, fallback)
}

func (c *CustomJWTTypeHandler) grantExpiry(client oauth2.Client, jwtType *JWTType) time.Duration {
	if jwtType.Issue != nil && jwtType.Issue.Expiry > 0 {
		return jwtType.Issue.Expiry
	}

	return oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeTokenExchange, oauth2.AccessToken, defaultAuthorizationGrantLifespan)
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *CustomJWTTypeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *CustomJWTTypeHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *CustomJWTTypeHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns the identifiers of the configured issuable JWT token types, excluding the
// Identity Assertion JWT Authorization Grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *CustomJWTTypeHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return IssuableTokenTypes(ctx, c.Config, func(identifier string, tokenType oauth2.RFC8693TokenType) bool {
		return c.issues(ctx, identifier, tokenType)
	})
}

// IdentityChainingRequestedTokenTypesSupported returns the identifiers of the configured issuable JWT token types which
// issue a JWT authorization grant.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-3
func (c *CustomJWTTypeHandler) IdentityChainingRequestedTokenTypesSupported(ctx context.Context) (types []string) {
	return IssuableTokenTypes(ctx, c.Config, func(identifier string, tokenType oauth2.RFC8693TokenType) bool {
		jwtType, ok := tokenType.(*JWTType)

		return ok && jwtType != nil && jwtType.Issue != nil && jwtType.Issue.AuthorizationGrant && c.issues(ctx, identifier, tokenType)
	})
}

func (c *CustomJWTTypeHandler) issues(ctx context.Context, identifier string, tokenType oauth2.RFC8693TokenType) bool {
	if IsIDJAGRequestedTokenType(identifier) {
		return false
	}

	jwtType, ok := tokenType.(*JWTType)

	return ok && jwtType != nil && jwtType.GetType(ctx) == consts.TokenTypeRFC8693JWT
}

func stripIDTokenConfirmationHeader(headers *jwt.Headers) (stripped *jwt.Headers) {
	if headers == nil {
		return nil
	}

	if typ, ok := headers.Get(consts.JSONWebTokenHeaderType).(string); !ok || typ != consts.JSONWebTokenTypeDPoPIDToken {
		return headers
	}

	stripped = &jwt.Headers{Extra: make(map[string]any, len(headers.Extra))}

	for key, value := range headers.Extra {
		if key == consts.JSONWebTokenHeaderType {
			continue
		}

		stripped.Extra[key] = value
	}

	return stripped
}

func numericDate(claim any) (date float64, ok bool) {
	if date, ok = claimvalue.Number[float64](claim); !ok {
		return 0, false
	}

	return date, !math.IsNaN(date) && !math.IsInf(date, 0)
}

func validateCustomJWTAudience(request oauth2.AccessRequester, validation *JWTValidationConfig, claims jwt.MapClaims) error {
	clientID := request.GetClient().GetID()

	// ASVS v5.0.0-9.2.3: A token must be intended for the service. The 'aud' claim must have the client which presents
	// it.
	if claims.VerifyAudience(clientID, true) {
		return nil
	}

	// ASVS v5.0.0-9.2.3: A token must be intended for the service. Otherwise the 'aud' claim must have an audience the
	// token type is configured with.
	if slices.ContainsFunc(validation.ExpectedAudience, func(audience string) bool { return claims.VerifyAudience(audience, true) }) {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("Claim 'aud' from token must include the OAuth 2.0 Client '%s' or an expected audience of the token type.", clientID))
}

// A token with no 'scope' member takes the ceiling of a Txn-Token request from TxnTokenTypeHandler, and a member that is
// present is always the ceiling.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens-11#section-13.14
func validateCustomJWTScope(ctx context.Context, request oauth2.AccessRequester, config oauth2.RFC8693ConfigProvider, role tokenRole, claims map[string]any) (err error) {
	if role != tokenRoleSubject {
		return nil
	}

	if _, present := claims[consts.ClaimScope]; !present && isTxnTokenRequest(ctx, request, config) {
		return nil
	}

	return validateSubjectTokenScope(request, scopeClaim(claims))
}

var (
	_ oauth2.IdentityChainingHandler = (*CustomJWTTypeHandler)(nil)
	_ oauth2.TokenEndpointHandler    = (*CustomJWTTypeHandler)(nil)
)
