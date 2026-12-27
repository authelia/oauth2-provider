// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// StatelessJWTStrategy is a strategy that can validate JWT access tokens and refresh tokens.
type StatelessJWTStrategy interface {
	jwt.Strategy
	AccessTokenStrategy
	RefreshTokenStrategy
}

// StatelessJWTValidator introspects JWT access tokens without consulting storage, so it cannot tell whether one was
// revoked. As the FAPI 2.0 Security Profile requires the revocation status to be verified, it defers to the next
// introspector, as for a token it does not handle, when the authorization server is held to the profile, and when
// Clients is set and the client the token was issued to is a FAPI2SecurityProfileClient held to it, or cannot be
// resolved for a reason other than not being registered. A storage-backed introspector such as CoreValidator must then
// be registered after it. A failure of the server to resolve the client is carried by the deferral with
// oauth2.NewDeferredIntrospectionFailure, and is reported when no other introspector accepts or rejects the token. A
// token that is not encrypted, when the client it was issued to registered for encrypted access tokens, is rejected as
// RFC 9068 Section 4 asks, as is a token without an 'exp' claim and, when Config is an oauth2.IssuerProvider returning
// an issuer, one whose 'iss' claim is not exactly that issuer. When Clients is set and resolves the client the token
// was issued to, the returned request carries its current registration rather than a client with only the 'client_id'
// claim, so per-client policy such as the scope strategy applies. A token of a client Clients does not resolve, such as
// one resolved from a Client ID Metadata Document, carries a client with only the 'client_id' claim.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.4
// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
type StatelessJWTValidator struct {
	StatelessJWTStrategy
	Config interface {
		oauth2.ScopeStrategyProvider
	}

	// Clients resolves the registration of the client a token was issued to. When nil, a client held to the FAPI 2.0
	// Security Profile is not recognized, and the returned request carries a client with only the 'client_id' claim.
	//
	// The store of the authorization server has no client of OpenID Federation. A ClientGetter which calls
	// oauth2.GetClient resolves those as well, and can send requests for it. The token of one which is refused, such as
	// after its registration ended, is then left to the next introspector, and is inactive without one. When the lookup
	// fails for a temporary reason the introspection fails with that error, unless another introspector accepts or rejects
	// the token. An identifier without evidence that it is a Federation Entity, which publishes nothing, is as one which
	// is not registered: the token is accepted.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Clients oauth2.ClientGetter
}

// IntrospectToken validates the token as an RFC 9068 JWT Profile access token without consulting storage, checks the
// granted scopes against the required scopes, and merges the request reconstructed from the claims into the given
// request. It returns oauth2.ErrUnknownRequest for a token which does not have the format of a compact serialized JWT,
// so that other introspectors may resolve it as required by RFC 7662 Section 2.1, for an opaque access or refresh token,
// for an encrypted token it cannot decrypt, such as one encrypted to a key of the client which storage resolves by its
// digest, and when the context carries ContextKeySkipStatelessIntrospection.
//
// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.1
func (v *StatelessJWTValidator) IntrospectToken(ctx context.Context, tokenString string, tokenUse oauth2.TokenUse, request oauth2.AccessRequester, scopes []string) (use oauth2.TokenUse, err error) {
	// This context value allows skipping the StatelessJWTValidator and continuing to the next.
	if val := ctx.Value(ContextKeySkipStatelessIntrospection); val != nil {
		if skip, ok := val.(bool); ok && skip {
			return "", oauth2.ErrUnknownRequest
		}
	}

	// ASVS v5.0.0-7.4.1: an ended session must not be usable, so stateless validation is not used where a security
	// profile requires revocation to be checked.
	if oauth2.IsSecurityProfileHeld(ctx, v.Config) || v.IsOpaqueAccessToken(ctx, tokenString) || v.IsOpaqueRefreshToken(ctx, tokenString) {
		return "", oauth2.ErrUnknownRequest
	}

	if !jwt.IsSignedJWT(tokenString) && !jwt.IsEncryptedJWT(tokenString) {
		return "", oauth2.ErrUnknownRequest
	}

	var token *jwt.Token

	if token, err = v.decode(ctx, request, tokenString); err != nil {
		return "", err
	}

	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the 'at+jwt' type is accepted as an
	// access token.
	if err = token.Valid(jwt.ValidateTypes(jwt.JSONWebTokenTypeAccessToken)); err != nil {
		return "", errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebug("The provided token is not a valid RFC9068 JWT Profile Access Token as it is missing the header 'typ' value of 'at+jwt'."))
	}

	if err = v.validateIssuerAndExpiry(ctx, token); err != nil {
		return "", err
	}

	// MISS ASVS v5.0.0-7.4.1, v5.0.0-8.3.2: an ended session must not be usable and changes must apply at once, but
	// this validator only reads the token and cannot see that it was revoked. It is opt-in; the default introspector
	// reads the storage.
	r := AccessTokenJWTToRequest(token)

	if err = v.validateRegistration(ctx, r, tokenString); err != nil {
		return "", err
	}

	// The claim is recovered as both requested and granted, and only while RFC 9396 is enabled. Numeric Extra values
	// are recovered with JSON number precision and may not round-trip exactly.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.1
	if oauth2.IsAuthorizationDetailsEnabled(ctx, v.Config) {
		details := authorizationDetailsFromClaim(token.Claims.ToMapClaims()[consts.ClaimAuthorizationDetails])

		r.SetRequestedAuthorizationDetails(details)
		r.SetGrantedAuthorizationDetails(details)
	}

	// ASVS v5.0.0-10.3.2: access decisions must follow the claims of the token, so its scopes must cover the required
	// ones.
	if err = matchScopes(oauth2.GetScopeStrategy(ctx, v.Config, r.GetClient()), r.GetGrantedScopes(), scopes); err != nil {
		return oauth2.AccessToken, err
	}

	request.Merge(r)

	return oauth2.AccessToken, nil
}

func (v *StatelessJWTValidator) decode(ctx context.Context, request oauth2.AccessRequester, tokenString string) (token *jwt.Token, err error) {
	client := jwt.NewStatelessJWTProfileIntrospectionClient(request.GetClient())

	if jwt.IsEncryptedJWT(tokenString) {
		if _, _, _, err = v.Decrypt(ctx, tokenString, jwt.WithClient(client)); err != nil {
			if failure, ok := oauth2.IssuerKeySourceFailure(err); ok {
				return nil, oauth2.NewDeferredIntrospectionFailure(failure)
			}

			return nil, errorsx.WithStack(oauth2.ErrUnknownRequest.WithWrap(err).WithDebugError(err))
		}
	}

	return validateJWT(ctx, oauth2.GetClock(ctx, v.Config), v.StatelessJWTStrategy, client, tokenString)
}

// validateIssuerAndExpiry requires the 'exp' claim to be after the current time, which the claims validation does not
// check when it is absent or zero, and when the configuration provides an issuer, an 'iss' claim exactly matching it.
//
// See: https://www.rfc-editor.org/rfc/rfc9068#section-2.2
// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
func (v *StatelessJWTValidator) validateIssuerAndExpiry(ctx context.Context, token *jwt.Token) (err error) {
	claims := token.Claims.ToMapClaims()

	exp, err := claims.GetExpirationTime()

	clock := oauth2.GetClock(ctx, v.Config)

	// ASVS v5.0.0-9.2.1: a token is only valid within its validity period, so 'exp' must be present and in the future.
	switch {
	case err != nil || exp == nil:
		return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebug("The provided token is not a valid RFC9068 JWT Profile Access Token as it is missing the 'exp' claim."))
	case !clock.NowUTC().Before(exp.Time):
		return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebug("The provided token is not a valid RFC9068 JWT Profile Access Token as its 'exp' claim is not after the current time."))
	}

	p, ok := v.Config.(oauth2.IssuerProvider)
	if !ok {
		return nil
	}

	if issuer := p.GetIssuer(ctx); issuer != "" {
		// ASVS v5.0.0-9.1.3: a token must come from a trusted issuer, so 'iss' must exactly match the configured one.
		if iss, _ := claims[consts.ClaimIssuer].(string); iss != issuer {
			return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebugf("The provided token is not a valid RFC9068 JWT Profile Access Token as its 'iss' claim '%s' is not the issuer '%s'.", iss, issuer))
		}
	}

	return nil
}

// validateRegistration validates the token against the current registration of the client it was issued to, and sets
// that registration on the request reconstructed from the token.
func (v *StatelessJWTValidator) validateRegistration(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	registered, deferral := v.registration(ctx, request.GetClient())

	switch {
	case deferral != nil:
		return deferral
	case !jwt.IsEncryptedJWT(tokenString) && requiresEncryptedAccessToken(registered):
		return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebug("The provided token is not encrypted, but the client it was issued to registered for encrypted Access Tokens."))
	}

	if r, ok := request.(*oauth2.Request); ok && registered != nil {
		r.Client = registered
	}

	return nil
}

func (v *StatelessJWTValidator) registration(ctx context.Context, client oauth2.Client) (registered oauth2.Client, deferral error) {
	if v.Clients == nil || client == nil || client.GetID() == "" {
		return nil, nil
	}

	registered, err := v.Clients.GetClient(ctx, client.GetID())

	switch {
	case err == nil:
		if oauth2.IsSecurityProfileHeld(ctx, nil, registered) {
			return registered, oauth2.ErrUnknownRequest
		}

		return registered, nil
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return nil, nil
	default:
		if failure, ok := oauth2.IntrospectionServerFailure(err); ok {
			return nil, oauth2.NewDeferredIntrospectionFailure(failure)
		}

		return nil, oauth2.ErrUnknownRequest
	}
}

// AccessTokenJWTToRequest tries to reconstruct oauth2.Request from a JWT. It does not recover the
// 'authorization_details' claim, which StatelessJWTValidator recovers only while RFC 9396 is enabled.
func AccessTokenJWTToRequest(token *jwt.Token) oauth2.Requester {
	mapClaims := token.Claims.ToMapClaims()
	claims := jwt.JWTClaims{}
	claims.FromMapClaims(mapClaims)

	requestedAt := claims.IssuedAt

	requestedAtClaim, ok := mapClaims[consts.ClaimRequestedAt]
	if ok {
		switch rat := requestedAtClaim.(type) {
		case float64:
			requestedAt = time.Unix(int64(rat), 0).UTC()
		case int64:
			requestedAt = time.Unix(rat, 0).UTC()
		}
	}

	clientId := ""

	clientIdClaim, ok := mapClaims[consts.ClaimClientIdentifier]
	if ok {
		if id, ok := clientIdClaim.(string); ok {
			clientId = id
		}
	}

	session := &JWTSession{
		JWTClaims: &claims,
		JWTHeader: &jwt.Headers{
			Extra: token.Header,
		},
		ExpiresAt: map[oauth2.TokenType]time.Time{
			oauth2.AccessToken: claims.ExpiresAt,
		},
		Subject: claims.Subject,
	}

	// Recover the confirmation bindings from the claims, the only record of them for a stateless token, so
	// introspection reports 'cnf'.
	oauth2.RestoreConfirmation(mapClaims, session)

	return &oauth2.Request{
		RequestedAt: requestedAt,
		Client: &oauth2.DefaultClient{
			ID: clientId,
		},
		// We do not really know which scopes were requested, so we set them to granted.
		RequestedScope: claims.Scope,
		GrantedScope:   claims.Scope,
		Session:        session,
		// We do not really know which audiences were requested, so we set them to granted.
		RequestedAudience: claims.Audience,
		GrantedAudience:   claims.Audience,
	}
}

func authorizationDetailsFromClaim(value any) oauth2.AuthorizationDetails {
	if value == nil {
		return nil
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}

	details, err := oauth2.ParseAuthorizationDetails(string(raw))
	if err != nil {
		return nil
	}

	return details
}

// SetSkipStatelessIntrospection sets the ContextKeySkipStatelessIntrospection to true.
func SetSkipStatelessIntrospection(ctx context.Context) context.Context {
	return context.WithValue(ctx, ContextKeySkipStatelessIntrospection, true)
}
