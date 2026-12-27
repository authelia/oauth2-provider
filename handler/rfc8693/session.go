// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"maps"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/clone"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// Session is implemented by sessions that support RFC 8693 OAuth 2.0 Token Exchange. It exposes the subject and actor
// tokens involved in the exchange and the claims derived from them.
type Session interface {
	// SetSubject sets the session's subject.
	SetSubject(subject string)

	// SetActorToken stores the claims of the actor token, i.e. the token representing the party acting on behalf of
	// the subject in a delegation flow.
	SetActorToken(token map[string]any)

	// GetActorToken returns the previously stored actor token claims, or nil if none were set.
	GetActorToken() map[string]any

	// SetSubjectToken stores the claims of the subject token, i.e. the token representing the party on whose behalf
	// the request is being made.
	SetSubjectToken(token map[string]any)

	// GetSubjectToken returns the previously stored subject token claims, or nil if none were set.
	GetSubjectToken() map[string]any

	// SetSubjectRequester stores the request the subject token was issued for, when the subject token is an access
	// token or refresh token this server issued. It is held only for the exchange and is never persisted.
	SetSubjectRequester(requester oauth2.Requester)

	// GetSubjectRequester returns the request the subject token was issued for, or nil when the subject token is not
	// a token this server issued and stored, such as an ID Token or a custom JWT. It carries the grant of the subject
	// token, including its identifier, client, scopes and RFC 9396 authorization details.
	GetSubjectRequester() oauth2.Requester

	// SetClaimActor records the RFC 8693 Section 4.1 'act' claim describing the actor in a delegation flow. A nil act
	// removes the claim.
	SetClaimActor(act map[string]any)

	// AccessTokenClaimsMap returns the claims to include in the exchanged access token.
	AccessTokenClaimsMap() map[string]any
}

// DefaultSession is the default session of an RFC 8693 token exchange request.
type DefaultSession struct {
	*openid.DefaultSession

	ActorToken     map[string]any `json:"-"`
	SubjectToken   map[string]any `json:"-"`
	Extra          map[string]any `json:"extra,omitempty"`
	ExpiryDeadline time.Time      `json:"expiry_deadline,omitzero"`

	subjectRequester oauth2.Requester
}

// NewDefaultSession returns a *DefaultSession with the embedded OpenID Connect session and the Extra map SetClaimActor
// writes to already initialized.
func NewDefaultSession() *DefaultSession {
	return &DefaultSession{
		DefaultSession: openid.NewDefaultSession(),
		Extra:          map[string]any{},
	}
}

// Clone returns a deep copy of the session, or nil if the receiver is nil. The copy keeps this type, so the actor and
// subject tokens and the Extra claims such as 'act' and 'may_act' survive a refresh.
func (s *DefaultSession) Clone() oauth2.Session {
	if s == nil {
		return nil
	}

	cloned := &DefaultSession{
		ActorToken:     clone.Map(s.ActorToken),
		SubjectToken:   clone.Map(s.SubjectToken),
		Extra:          clone.Map(s.Extra),
		ExpiryDeadline: s.ExpiryDeadline,
	}

	if s.DefaultSession != nil {
		cloned.DefaultSession, _ = s.DefaultSession.Clone().(*openid.DefaultSession)
	}

	return cloned
}

// SetExpiryDeadline sets the latest time a token issued for the session may expire, which a refresh of the session
// keeps.
func (s *DefaultSession) SetExpiryDeadline(deadline time.Time) {
	s.ExpiryDeadline = deadline
}

// GetExpiryDeadline implements oauth2.ExpiryDeadlineSession.
func (s *DefaultSession) GetExpiryDeadline() time.Time {
	if s == nil {
		return time.Time{}
	}

	return s.ExpiryDeadline
}

// SetActorToken sets the claims of the 'actor_token'.
func (s *DefaultSession) SetActorToken(token map[string]any) {
	s.ActorToken = token
}

// GetActorToken returns the claims of the 'actor_token'.
func (s *DefaultSession) GetActorToken() map[string]any {
	return s.ActorToken
}

// SetSubjectToken sets the claims of the 'subject_token'.
func (s *DefaultSession) SetSubjectToken(token map[string]any) {
	s.SubjectToken = token
}

// GetSubjectToken returns the claims of the 'subject_token'.
func (s *DefaultSession) GetSubjectToken() map[string]any {
	return s.SubjectToken
}

// SetSubjectRequester sets the request the 'subject_token' was issued for.
func (s *DefaultSession) SetSubjectRequester(requester oauth2.Requester) {
	s.subjectRequester = requester
}

// GetSubjectRequester returns the request the 'subject_token' was issued for.
func (s *DefaultSession) GetSubjectRequester() oauth2.Requester {
	return s.subjectRequester
}

// SetClaimActor records the RFC 8693 Section 4.1 'act' claim describing the actor in a delegation flow.
//
// The claim is written to two places so it propagates through both opaque and JWT token issuance paths:
//
//   - s.Extra surfaces in DefaultSession.AccessTokenClaimsMap and therefore in introspection responses for
//     opaque access tokens stored verbatim.
//   - s.DefaultSession.Claims.Extra flattened into the JWT body by jwt.IDTokenClaims.ToMap, so the 'act' claim
//     is included in issued ID tokens and custom JWTs.
//
// A nil act removes the claim from both places.
func (s *DefaultSession) SetClaimActor(act map[string]any) {
	if act == nil {
		delete(s.Extra, consts.ClaimActor)

		if s.DefaultSession != nil && s.Claims != nil {
			delete(s.Claims.Extra, consts.ClaimActor)
		}

		return
	}

	if s.Extra == nil {
		s.Extra = map[string]any{}
	}

	s.Extra[consts.ClaimActor] = act

	if s.DefaultSession == nil {
		return
	}

	if s.Claims == nil {
		s.Claims = &jwt.IDTokenClaims{}
	}

	if s.Claims.Extra == nil {
		s.Claims.Extra = map[string]any{}
	}

	s.Claims.Extra[consts.ClaimActor] = act
}

// GetJWTClaims implements oauth2.JWTSessionContainer. The claims of an RFC 9068 JWT access token issued for the session
// are its subject and its Extra claims, which include the RFC 8693 Section 4.1 'act' claim. The 'auth_time', 'acr' and
// 'amr' claims of the authentication carried from the subject token are added by oauth2.ApplyAuthenticationContext.
//
// See: https://datatracker.ietf.org/doc/html/rfc9068#section-2.2
func (s *DefaultSession) GetJWTClaims() jwt.JWTClaimsContainer {
	extra := map[string]any{}

	maps.Copy(extra, clone.Map(s.Extra))

	return &jwt.JWTClaims{
		Subject: s.GetSubject(),
		Extra:   extra,
	}
}

// GetJWTHeader implements oauth2.JWTSessionContainer. The header of an RFC 9068 JWT access token has a 'typ' of
// 'at+jwt'.
//
// See: https://datatracker.ietf.org/doc/html/rfc9068#section-2.1
func (s *DefaultSession) GetJWTHeader() *jwt.Headers {
	return &jwt.Headers{
		Extra: map[string]any{
			// ASVS v5.0.0-9.2.2: The type of a token must be identifiable. An access token has the 'typ' header
			// 'at+jwt', so it is not mistaken for an ID Token.
			consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken,
		},
	}
}

// AccessTokenClaimsMap returns the Extra claims together with the 'sub' and 'username' claims of the session. An Extra
// claim of the same name takes precedence.
func (s *DefaultSession) AccessTokenClaimsMap() map[string]any {
	tokenObject := map[string]any{
		consts.ClaimSubject:  s.GetSubject(),
		consts.ClaimUsername: s.GetUsername(),
	}

	maps.Copy(tokenObject, s.Extra)

	return tokenObject
}

var (
	_ hoauth2.JWTSessionContainer = (*DefaultSession)(nil)
)
