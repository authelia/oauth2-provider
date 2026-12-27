// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/slicesx"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// The Session represents the structure that a valid OpenID Connect 1.0 session has.
type Session interface {
	// IDTokenClaims returns a pointer to claims which will be modified in-place by handlers.
	// Session should store this pointer and return always the same pointer.
	IDTokenClaims() *jwt.IDTokenClaims

	// IDTokenHeaders returns a pointer to header values which will be modified in-place by handlers.
	// Session should store this pointer and return always the same pointer.
	IDTokenHeaders() *jwt.Headers

	// SetRequestedAt sets when this request was originally requested.
	SetRequestedAt(rat time.Time)

	// GetRequestedAt returns when this request was originally requested.
	GetRequestedAt() (rat time.Time)

	oauth2.Session
}

// ApprovalSession is implemented by a Session which records the identifier of the approval it was created by, so the
// OpenID Connect 1.0 session stored for a device code can be matched with the approval the decision was recorded for.
// A store which restores a session by merging the stored values into the given session must clear the approval
// identifier when the stored session has none, or an OpenID Connect 1.0 session stored without one matches any
// decision.
type ApprovalSession interface {
	// SetApprovalID sets the identifier of the approval.
	SetApprovalID(id string)

	// GetApprovalID returns the identifier of the approval, or an empty string when none is set.
	GetApprovalID() (id string)
}

// DefaultSession is a session container for the id token.
type DefaultSession struct {
	Claims                               *jwt.IDTokenClaims             `json:"id_token_claims,omitempty"`
	Headers                              *jwt.Headers                   `json:"headers,omitempty"`
	ExpiresAt                            map[oauth2.TokenType]time.Time `json:"expires_at,omitempty"`
	Username                             string                         `json:"username,omitempty"`
	Subject                              string                         `json:"subject,omitempty"`
	JWKThumbprint                        string                         `json:"jwk_thumbprint,omitempty"`
	ClientCertificateThumbprint          string                         `json:"client_certificate_thumbprint,omitempty"`
	ClientAttestationJWKThumbprint       string                         `json:"client_attestation_jwk_thumbprint,omitempty"`
	PublicKeyJWK                         []byte                         `json:"public_key_jwk,omitempty"`
	RequestedJWKThumbprint               string                         `json:"requested_jwk_thumbprint,omitempty"`
	KeyBindingGranted                    bool                           `json:"key_binding_granted,omitempty"`
	RequestedAt                          time.Time                      `json:"requested_at"`
	ExpiryDeadline                       time.Time                      `json:"expiry_deadline,omitzero"`
	RequestedAuthenticationContextClaims []string                       `json:"requested_authentication_context_claims,omitempty"`
	RefreshTokenMode                     oauth2.RefreshTokenMode        `json:"refresh_token_mode,omitempty"`
	AccessTokenDigest                    string                         `json:"access_token_digest,omitempty"`
	ApprovalID                           string                         `json:"approval_id,omitempty"`
	UserCodeBindingSubject               string                         `json:"user_code_binding_subject,omitempty"`
	GrantID                              string                         `json:"grant_id,omitempty"`
	GrantManagementAction                oauth2.GrantManagementAction   `json:"grant_management_action,omitempty"`
	GrantPermissions                     *oauth2.GrantPermissions       `json:"grant_permissions,omitempty"`
	GrantGeneration                      uint64                         `json:"grant_generation,omitempty"`
	GrantApprovedAt                      time.Time                      `json:"grant_approved_at,omitzero"`
}

// NewDefaultSession returns a DefaultSession with empty claims and headers, requested at the current time.
func NewDefaultSession() *DefaultSession {
	return &DefaultSession{
		Claims:      &jwt.IDTokenClaims{},
		Headers:     &jwt.Headers{},
		RequestedAt: time.Now().UTC(),
	}
}

// Clone returns a copy of the session with its claims, headers, expiration times and public key copied, or nil if the
// receiver is nil.
func (s *DefaultSession) Clone() oauth2.Session {
	if s == nil {
		return nil
	}

	cloned := *s

	cloned.Claims = s.Claims.Clone()
	cloned.Headers = s.Headers.Clone()
	cloned.ExpiresAt = maps.Clone(s.ExpiresAt)
	cloned.PublicKeyJWK = slices.Clone(s.PublicKeyJWK)
	cloned.RequestedAuthenticationContextClaims = slices.Clone(s.RequestedAuthenticationContextClaims)
	cloned.GrantPermissions = s.GrantPermissions.Clone()

	return &cloned
}

// SetExpiresAt sets the expiration time of the given token type, converted to UTC.
func (s *DefaultSession) SetExpiresAt(key oauth2.TokenType, exp time.Time) {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[oauth2.TokenType]time.Time)
	}

	s.ExpiresAt[key] = exp.UTC()
}

// GetExpiresAt returns the expiration time of the given token type, or the zero time when none is set.
func (s *DefaultSession) GetExpiresAt(key oauth2.TokenType) time.Time {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[oauth2.TokenType]time.Time)
	}

	if _, ok := s.ExpiresAt[key]; !ok {
		return time.Time{}
	}

	return s.ExpiresAt[key]
}

// SetExpiryDeadline implements oauth2.ExpiryDeadlineSetterSession for DefaultSession.
func (s *DefaultSession) SetExpiryDeadline(deadline time.Time) {
	s.ExpiryDeadline = deadline.UTC()
}

// SetRefreshTokenMode implements oauth2.RefreshTokenModeSession for DefaultSession.
func (s *DefaultSession) SetRefreshTokenMode(mode oauth2.RefreshTokenMode) {
	s.RefreshTokenMode = mode
}

// GetRefreshTokenMode implements oauth2.RefreshTokenModeSession for DefaultSession.
func (s *DefaultSession) GetRefreshTokenMode() oauth2.RefreshTokenMode {
	if s == nil {
		return oauth2.RefreshTokenModeNone
	}

	return s.RefreshTokenMode
}

// GetExpiryDeadline implements oauth2.ExpiryDeadlineSession for DefaultSession.
func (s *DefaultSession) GetExpiryDeadline() time.Time {
	if s == nil {
		return time.Time{}
	}

	return s.ExpiryDeadline
}

// SetRequestedAt sets when this request was originally requested, converted to UTC.
func (s *DefaultSession) SetRequestedAt(rat time.Time) {
	s.RequestedAt = rat.UTC()
}

// GetRequestedAt returns when this request was originally requested, in UTC.
func (s *DefaultSession) GetRequestedAt() (rat time.Time) {
	return s.RequestedAt.UTC()
}

// GetUsername returns the username, or an empty string if the receiver is nil.
func (s *DefaultSession) GetUsername() string {
	if s == nil {
		return ""
	}

	return s.Username
}

// SetSubject sets the subject.
func (s *DefaultSession) SetSubject(subject string) {
	s.Subject = subject
}

// GetSubject returns the subject, or an empty string if the receiver is nil.
func (s *DefaultSession) GetSubject() string {
	if s == nil {
		return ""
	}

	return s.Subject
}

// SetDPoPJWKThumbprint sets the JWK SHA-256 thumbprint of the DPoP key the session is bound to.
func (s *DefaultSession) SetDPoPJWKThumbprint(jkt string) {
	s.JWKThumbprint = jkt
}

// GetDPoPJWKThumbprint returns the JWK SHA-256 thumbprint of the DPoP key the session is bound to, or an empty string
// if the receiver is nil.
func (s *DefaultSession) GetDPoPJWKThumbprint() string {
	if s == nil {
		return ""
	}

	return s.JWKThumbprint
}

// SetClientCertificateSHA256Thumbprint implements oauth2.MTLSBoundSession for DefaultSession.
func (s *DefaultSession) SetClientCertificateSHA256Thumbprint(x5t string) {
	s.ClientCertificateThumbprint = x5t
}

// GetClientCertificateSHA256Thumbprint implements oauth2.MTLSBoundSession for DefaultSession.
func (s *DefaultSession) GetClientCertificateSHA256Thumbprint() string {
	if s == nil {
		return ""
	}

	return s.ClientCertificateThumbprint
}

// SetClientAttestationJWKThumbprint implements oauth2.ClientAttestationBoundSession for DefaultSession.
func (s *DefaultSession) SetClientAttestationJWKThumbprint(jkt string) {
	s.ClientAttestationJWKThumbprint = jkt
}

// GetClientAttestationJWKThumbprint implements oauth2.ClientAttestationBoundSession for DefaultSession.
func (s *DefaultSession) GetClientAttestationJWKThumbprint() (jkt string) {
	if s == nil {
		return ""
	}

	return s.ClientAttestationJWKThumbprint
}

// SetDPoPPublicKeyJWK implements oauth2.DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetDPoPPublicKeyJWK(jwk []byte) {
	s.PublicKeyJWK = jwk
}

// GetDPoPPublicKeyJWK implements oauth2.DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetDPoPPublicKeyJWK() (jwk []byte) {
	if s == nil {
		return nil
	}

	return s.PublicKeyJWK
}

// SetRequestedDPoPJWKThumbprint implements oauth2.DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetRequestedDPoPJWKThumbprint(jkt string) {
	s.RequestedJWKThumbprint = jkt
}

// GetRequestedDPoPJWKThumbprint implements oauth2.DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetRequestedDPoPJWKThumbprint() (jkt string) {
	if s == nil {
		return ""
	}

	return s.RequestedJWKThumbprint
}

// SetRequestedAuthenticationContextClaims implements oauth2.AuthenticationContextSession for DefaultSession.
func (s *DefaultSession) SetRequestedAuthenticationContextClaims(claims []string) {
	s.RequestedAuthenticationContextClaims = slices.Clone(claims)
}

// GetRequestedAuthenticationContextClaims implements oauth2.AuthenticationContextSession for DefaultSession.
func (s *DefaultSession) GetRequestedAuthenticationContextClaims() (claims []string) {
	if s == nil {
		return nil
	}

	return s.RequestedAuthenticationContextClaims
}

// IDTokenHeaders returns the ID Token headers, initializing them when unset.
func (s *DefaultSession) IDTokenHeaders() *jwt.Headers {
	if s.Headers == nil {
		s.Headers = &jwt.Headers{}
	}

	return s.Headers
}

// IDTokenClaims returns the ID Token claims, initializing them when unset.
func (s *DefaultSession) IDTokenClaims() *jwt.IDTokenClaims {
	if s.Claims == nil {
		s.Claims = &jwt.IDTokenClaims{}
	}

	return s.Claims
}

// DefaultStrategy generates ID Tokens as signed JWTs.
type DefaultStrategy struct {
	jwt.Strategy

	Config interface {
		oauth2.IssuerProvider
		oauth2.IDTokenLifespanProvider
		oauth2.MinParameterEntropyProvider
		oauth2.IDTokenConfirmationConfigProvider
	}
}

func isRefreshTokenGrant(request oauth2.Requester) bool {
	if requester, ok := request.(oauth2.AccessRequester); ok {
		return requester.GetGrantTypes().ExactOne(consts.GrantTypeRefreshToken)
	}

	return false
}

func isTokenExchangeGrant(request oauth2.Requester) bool {
	if requester, ok := request.(oauth2.AccessRequester); ok {
		return requester.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
	}

	return false
}

// SigningAlgValues returns the JWS algorithms the underlying jwt.Strategy can sign with, or nil when it is not set.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (h DefaultStrategy) SigningAlgValues(ctx context.Context) (algs []string) {
	if h.Strategy == nil {
		return nil
	}

	return h.Strategy.SigningAlgValues(ctx)
}

// GenerateIDToken returns a JWT string.
//
// lifespan is ignored if requester.GetSession().IDTokenClaims().ExpirationTime is not zero.
//
// A claim whose value is null is removed, unless the Config is an oauth2.IDTokenNullClaimsProvider which preserves it.
//
// A failure to retrieve the JSON Web Key Set of a client the ID Token is encrypted to is returned with its own error
// name and status, and a hint which names neither the location nor the reason; see oauth2.ClientKeySetEncodeError.
//
//nolint:gocyclo
func (h DefaultStrategy) GenerateIDToken(ctx context.Context, lifespan time.Duration, request oauth2.Requester) (token string, err error) {
	clock := oauth2.GetClock(ctx, h.Config)

	if lifespan == 0 {
		lifespan = defaultExpiryTime
	}

	session, ok := request.GetSession().(Session)
	if !ok {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because the session is not of type 'openid.Session' which is required"))
	}

	claims := session.IDTokenClaims()
	if claims.Subject == "" {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because subject is an empty string."))
	}

	jwtClient := jwt.NewIDTokenClient(request.GetClient())

	// OpenID Connect Dynamic Client Registration 1.0 Section 2: the 'auth_time' Claim is REQUIRED in every ID Token
	// issued to a client which registered 'require_auth_time'.
	// ASVS v5.0.0-7.6.1: re-authentication must happen when required, so no ID Token is issued without the login time
	// when the client requires it.
	if isAuthTimeRequired(request.GetClient()) && (claims.AuthTime == nil || claims.AuthTime.IsZero()) {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because authentication time claim is required when the client registered require_auth_time."))
	}

	// OpenID Connect Core 1.0 Section 2: the 'auth_time' Claim is REQUIRED when the 'claims' parameter requested it as
	// an Essential Claim.
	// ASVS v5.0.0-7.6.1: re-authentication must happen when required, so no ID Token is issued without the login time
	// when it was requested as essential and EnforceClaimsParameter is set, which is not the default.
	if isClaimsParameterEnforced(ctx, h.Config) && isAuthTimeEssential(request) && isAuthTimeUnknown(claims) {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because authentication time claim is required when the 'claims' parameter requests it as an Essential Claim."))
	}

	var acr string

	// OpenID Connect Core 1.0 Section 12.2: an ID Token issued for a refresh carries the auth_time of the original
	// authentication, so the authentication request parameters are not evaluated again. The grant type is read from
	// the token request itself, as the request form of a stored authorization or device request is supplied by the
	// user agent and may carry any parameter.
	if !isRefreshTokenGrant(request) {
		var (
			maxAge    int64
			hasMaxAge bool
		)

		// The 'default_max_age' applies to an Authentication Request, which a token exchange is not.
		if !isTokenExchangeGrant(request) || request.GetRequestForm().Has(consts.FormParameterMaximumAge) {
			if maxAge, hasMaxAge, err = oauth2.GetRequestedMaxAge(request); err != nil {
				return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Parameter 'max_age' must be a non-negative integer.").WithWrap(err).WithDebugError(err))
			}
		}

		// Adds a bit of wiggle room for timing issues.
		// ASVS v5.0.0-7.6.1: the time of the login must be reliable, so one in the future is refused.
		if claims.GetAuthTimeSafe().After(clock.NowUTC().Add(time.Second * 5)) {
			return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to validate OpenID Connect request because authentication time is in the future."))
		}

		// The auth_time claim has jwt.TimePrecision, so the request time is compared at the same precision.
		rat := session.GetRequestedAt().Truncate(jwt.TimePrecision)

		if hasMaxAge {
			// ASVS v5.0.0-7.6.1: re-authentication must happen when the maximum time since the last login is reached,
			// so 'max_age' is enforced.
			switch {
			case claims.AuthTime == nil, claims.AuthTime.IsZero():
				return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because authentication time claim is required when max_age is set."))
			case rat.IsZero():
				return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because requested at value is required when max_age is set."))
			case !oauth2.IsAuthenticationWithinMaxAge(claims.AuthTime.Time, rat, maxAge):
				return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because authentication time does not satisfy max_age time."))
			}
		}

		prompts := oauth2.RemoveEmpty(strings.Split(request.GetRequestForm().Get(consts.FormParameterPrompt), " "))

		if slices.Contains(prompts, consts.PromptTypeNone) || slices.Contains(prompts, consts.PromptTypeLogin) {
			if claims.AuthTime == nil || claims.AuthTime.IsZero() {
				return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Unable to determine validity of prompt parameter because auth_time is missing in ID Token claims."))
			}
		}

		// ASVS v5.0.0-7.6.1: session behavior must be as documented, so 'prompt=none' is refused when the user logged
		// in during the request.
		if slices.Contains(prompts, consts.PromptTypeNone) && !claims.GetAuthTimeSafe().Equal(rat) && claims.GetAuthTimeSafe().After(rat) {
			return "", errorsx.WithStack(oauth2.ErrServerError.
				WithDebugf("Failed to generate ID Token because prompt was set to 'none' but auth_time ('%s') happened after the authorization request ('%s') was registered, indicating that the user was logged in during this request which is not allowed.", claims.GetAuthTimeSafe(), rat))
		}

		// ASVS v5.0.0-7.6.1: re-authentication must happen when requested, so 'prompt=login' is refused when the login
		// is older than the request.
		if slices.Contains(prompts, consts.PromptTypeLogin) && !claims.GetAuthTimeSafe().Equal(rat) && claims.GetAuthTimeSafe().Before(rat) {
			return "", errorsx.WithStack(oauth2.ErrServerError.
				WithDebugf("Failed to generate ID Token because prompt was set to 'login' but auth_time ('%s') happened before the authorization request ('%s') was registered, indicating that the user was not re-authenticated which is forbidden.", claims.GetAuthTimeSafe(), rat))
		}

		// OpenID Connect Core 1.0 Section 2: an ID Token for an authentication which was requested Authentication Context
		// Class References but recorded none carries the 'acr' value of the least confidence. It is set on the issued
		// token only, so the session does not record an authentication context the End-User did not perform.
		// ASVS v5.0.0-6.8.4: authentication strength must be reported to the relying party and assumed to be minimal
		// when unknown, so 'acr' is the lowest value when none was recorded.
		if claims.AuthenticationContextClassReference == "" && len(oauth2.GetRequestedACRValues(request)) != 0 {
			acr = oauth2.ACRMinimum
		}

		if tokenHintString := request.GetRequestForm().Get(consts.FormParameterIDTokenHint); tokenHintString != "" {
			var subHint string

			// ASVS v5.0.0-9.1.1: a token must be verified before its contents are accepted, so the 'id_token_hint' must
			// be one this server signed.
			if subHint, err = validateIDTokenHint(ctx, h.Strategy, h.Config, h.Config.GetIssuer(ctx), request.GetClient(), tokenHintString); err != nil {
				return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("Unable to validate the ID Token from the 'id_token_hint' parameter because %s.", err.Error()))
			} else if subHint != claims.Subject {
				// ASVS v5.0.0-2.2.3: related values must be consistent, so the user of the 'id_token_hint' must be the
				// current one.
				return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Subject from authorization mismatches ID Token subject from 'id_token_hint'."))
			}
		}
	}

	if claims.ExpirationTime == nil || claims.ExpirationTime.IsZero() {
		claims.ExpirationTime = jwt.NewNumericDate(clock.NowUTC().Add(lifespan))
	}

	// ASVS v5.0.0-9.2.1: a token needs a valid time span, so no ID Token is issued which has already expired.
	if claims.ExpirationTime.Before(clock.NowUTC()) {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because expiry claim can not be in the past."))
	}

	if claims.AuthTime != nil && claims.AuthTime.IsZero() {
		claims.AuthTime = nil
	}

	if claims.Issuer == "" {
		claims.Issuer = h.Config.GetIssuer(ctx)
	}

	// OPTIONAL. String value used to associate a Client session with an ID Token, and to mitigate replay attacks. The
	// nonce is an authentication request parameter, so a token request for a refresh never sets it, and OpenID Connect
	// Core 1.0 Section 12.2 says a refreshed ID Token SHOULD NOT carry the nonce of the original authentication.
	if isRefreshTokenGrant(request) {
		claims.Nonce = ""
	} else if nonce := request.GetRequestForm().Get(consts.FormParameterNonce); len(nonce) == 0 {
	} else if len(nonce) > 0 && len(nonce) < h.Config.GetMinParameterEntropy(ctx) {
		// ASVS v5.0.0-10.1.2: the 'nonce' must not be guessable, so one which is too short is refused. Only its length
		// can be checked here.
		// We're assuming that using less then, by default, 8 characters for the state can not be considered "unguessable".
		return "", errorsx.WithStack(oauth2.ErrInsufficientEntropy.WithHintf("Parameter 'nonce' is set but does not satisfy the minimum entropy of %d characters.", h.Config.GetMinParameterEntropy(ctx)))
	} else if len(nonce) > 0 {
		claims.Nonce = nonce
	}

	// ASVS v5.0.0-9.2.4: a token must identify its audience, so the client is always in 'aud'.
	claims.Audience = slicesx.Unique(append(claims.Audience, request.GetClient().GetID()))
	claims.IssuedAt = jwt.NewNumericDate(clock.NowUTC())

	// OpenID Connect Key Binding 1.0 Section 4. Applied last so the confirmation reflects the final claim set, and
	// before the headers are read by Encode.
	if err = oauth2.ApplyIDTokenConfirmation(ctx, h.Config, claims, session.IDTokenHeaders()); err != nil {
		return "", err
	}

	mapClaims := claims.ToMapClaims()

	if acr != "" {
		mapClaims[consts.ClaimAuthenticationContextClassReference] = acr
	}

	// A claim that is not returned is omitted and is not present with a null value.
	if !isNullClaimsPreserved(ctx, h.Config) {
		oauth2.RemoveNullClaims(mapClaims)
	}

	token, _, err = h.Encode(ctx, mapClaims, slices.Concat(oauth2.SecurityProfileEncodeOptions(ctx, h.Config, request.GetClient()), oauth2.ResponseEncryptionEncodeOptions(ctx, h.Config, oauth2.ResponseEncryptionTargetIDToken), []jwt.StrategyOpt{jwt.WithHeaders(session.IDTokenHeaders()), jwt.WithClient(jwtClient)})...)

	return token, oauth2.ClientKeySetEncodeError(err)
}

// GenerateBackChannelLogoutToken generates a signed Logout Token for the client with the given subject, session ID,
// audience and extra claims. The 'iss' claim defaults to the ID Token issuer and the lifespan to 2 minutes when zero.
func (h DefaultStrategy) GenerateBackChannelLogoutToken(ctx context.Context, client oauth2.Client, lifespan time.Duration, subject, sid string, audience []string, extra map[string]any) (token string, err error) {
	clock := oauth2.GetClock(ctx, h.Config)

	if lifespan == 0 {
		// ASVS v5.0.0-10.5.5: a logout token should expire within about 2 minutes to limit forced logout, which is the
		// default used here.
		lifespan = defaultBackChannelLogoutExpiryTime
	}

	claims := jwt.NewLogoutTokenClaims(subject, audience, sid, extra)
	claims.IssuedAt = jwt.NewNumericDate(clock.NowUTC())

	// REQUIRED. The 'iss' claim. LogoutTokenClaims.ToMap deletes 'iss' when empty and the JWT strategy injects
	// no claims of its own, so the issuer must be set here as it is for ID Tokens.
	if len(claims.Issuer) == 0 {
		claims.Issuer = h.Config.GetIssuer(ctx)
	}

	if claims.ExpirationTime == nil || claims.ExpirationTime.IsZero() {
		claims.ExpirationTime = jwt.NewNumericDate(clock.NowUTC().Add(lifespan))
	}

	if claims.ExpirationTime.Before(clock.NowUTC()) {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate Logout Token because expiry claim can not be in the past."))
	}

	// An encrypted Logout Token SHOULD replicate 'iss' in its JWE header.
	//
	// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken
	// See: https://datatracker.ietf.org/doc/html/rfc7519#section-5.3
	token, _, err = h.Encode(
		ctx,
		claims.ToMapClaims(),
		append(
			oauth2.SecurityProfileEncodeOptions(ctx, h.Config, client),
			// ASVS v5.0.0-9.2.2: a token must be identifiable as the correct type, so a logout token is issued with the
			// 'logout+jwt' type.
			jwt.WithHeaders(&jwt.Headers{Extra: map[string]any{jwt.JSONWebTokenHeaderType: jwt.JSONWebTokenTypeLogoutToken}}),
			jwt.WithHeadersJWE(&jwt.Headers{Extra: map[string]any{consts.ClaimIssuer: claims.Issuer}}),
			jwt.WithClient(jwt.NewIDTokenClient(client)),
		)...,
	)

	return token, err
}

// SetAccessTokenDigest implements hoauth2.EncryptedAccessTokenSession for DefaultSession.
func (s *DefaultSession) SetAccessTokenDigest(digest string) {
	s.AccessTokenDigest = digest
}

// GetAccessTokenDigest implements hoauth2.EncryptedAccessTokenSession for DefaultSession.
func (s *DefaultSession) GetAccessTokenDigest() (digest string) {
	if s == nil {
		return ""
	}

	return s.AccessTokenDigest
}

// SetOIDCKeyBindingGranted implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetOIDCKeyBindingGranted(granted bool) {
	s.KeyBindingGranted = granted
}

// GetOIDCKeyBindingGranted implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetOIDCKeyBindingGranted() (granted bool) {
	if s == nil {
		return false
	}

	return s.KeyBindingGranted
}

// SetApprovalID implements ApprovalSession for DefaultSession.
func (s *DefaultSession) SetApprovalID(id string) {
	s.ApprovalID = id
}

// GetRFC8628UserCodeBindingSubject implements oauth2.RFC8628UserCodeBindingSession for DefaultSession.
func (s *DefaultSession) GetRFC8628UserCodeBindingSubject() (subject string) {
	if s == nil {
		return ""
	}

	return s.UserCodeBindingSubject
}

// GetApprovalID implements ApprovalSession for DefaultSession.
func (s *DefaultSession) GetApprovalID() (id string) {
	if s == nil {
		return ""
	}

	return s.ApprovalID
}

// SetGrantID implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantID(id string) {
	s.GrantID = id
}

// GetGrantID implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantID() (id string) {
	if s == nil {
		return ""
	}

	return s.GrantID
}

// SetGrantManagementAction implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantManagementAction(action oauth2.GrantManagementAction) {
	s.GrantManagementAction = action
}

// GetGrantManagementAction implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantManagementAction() (action oauth2.GrantManagementAction) {
	if s == nil {
		return ""
	}

	return s.GrantManagementAction
}

// SetGrantPermissions implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantPermissions(permissions *oauth2.GrantPermissions) {
	s.GrantPermissions = permissions
}

// GetGrantPermissions implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantPermissions() (permissions *oauth2.GrantPermissions) {
	if s == nil {
		return nil
	}

	return s.GrantPermissions
}

// SetGrantGeneration implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantGeneration(generation uint64) {
	s.GrantGeneration = generation
}

// GetGrantGeneration implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantGeneration() (generation uint64) {
	if s == nil {
		return 0
	}

	return s.GrantGeneration
}

// SetGrantApprovedAt implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantApprovedAt(at time.Time) {
	s.GrantApprovedAt = at
}

// GetGrantApprovedAt implements oauth2.GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantApprovedAt() (at time.Time) {
	if s == nil {
		return time.Time{}
	}

	return s.GrantApprovedAt
}

var (
	_ oauth2.DPoPBoundSession              = (*DefaultSession)(nil)
	_ oauth2.MTLSBoundSession              = (*DefaultSession)(nil)
	_ oauth2.ClientAttestationBoundSession = (*DefaultSession)(nil)
	_ oauth2.RFC8628UserCodeBindingSession = (*DefaultSession)(nil)
	_ oauth2.GrantManagementSession        = (*DefaultSession)(nil)
	_ hoauth2.EncryptedAccessTokenSession  = (*DefaultSession)(nil)
	_ ApprovalSession                      = (*DefaultSession)(nil)
)
