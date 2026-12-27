// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"maps"
	"slices"
	"time"

	"authelia.com/provider/oauth2/internal/clone"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Session is an interface that is used to store session data between OAuth2 requests. It can be used to look up
// when a session expires or what the subject's name was.
type Session interface {
	// SetExpiresAt sets the expiration time of a token.
	//
	//  session.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(time.Hour))
	SetExpiresAt(key TokenType, exp time.Time)

	// GetExpiresAt returns the expiration time of a token if set, or time.IsZero() if not.
	//
	//  session.GetExpiresTimeX(oauth2.AccessToken)
	GetExpiresAt(key TokenType) time.Time

	// GetUsername returns the username, if set. This is optional and only used during token introspection.
	GetUsername() string

	// GetSubject returns the subject, if set. This is optional and only used during token introspection.
	GetSubject() string

	// Clone clones the session.
	Clone() Session
}

// DefaultSession is a default implementation of the Session interface.
type DefaultSession struct {
	// ExpiresAt maps each token type to its expiration time.
	ExpiresAt map[TokenType]time.Time `json:"expires_at"`

	// Username is the subject's username. It is optional and only used during token introspection.
	Username string `json:"username"`

	// Subject is the subject's identifier. It is optional and only used during token introspection.
	Subject string `json:"subject"`

	// Extra holds arbitrary additional claims associated with the session.
	Extra map[string]any `json:"extra"`

	// JWKThumbprint is the RFC 7638 JWK Thumbprint (jkt) this session's tokens are DPoP bound to, if any.
	JWKThumbprint string `json:"jwk_thumbprint,omitempty"`

	// ClientCertificateThumbprint is the RFC 8705 X.509 SHA-256 certificate thumbprint (x5t#S256) this session's
	// tokens are bound to, if any.
	ClientCertificateThumbprint string `json:"client_certificate_thumbprint,omitempty"`

	// ClientAttestationJWKThumbprint is the RFC 7638 JWK Thumbprint of the Client Instance Key this session's refresh
	// tokens are bound to, if any.
	ClientAttestationJWKThumbprint string `json:"client_attestation_jwk_thumbprint,omitempty"`

	// UserCodeBindingSubject is the identifier of the authenticated End-User an RFC 8628 user code is bound to.
	UserCodeBindingSubject string `json:"user_code_binding_subject,omitempty"`

	// PublicKeyJWK is the raw JWK JSON of the DPoP proof-of-possession public key this session's ID Tokens are
	// bound to, if any.
	PublicKeyJWK []byte `json:"public_key_jwk,omitempty"`

	// RequestedJWKThumbprint is the RFC 9449 Section 10 'dpop_jkt' the authentication request carried, if any.
	RequestedJWKThumbprint string `json:"requested_jwk_thumbprint,omitempty"`

	// KeyBindingGranted records that the 'bound_key' scope was granted, so this grant's ID Tokens are key bound.
	KeyBindingGranted bool `json:"key_binding_granted,omitempty"`

	// ExpiryDeadline is the latest time a token issued for the session may expire, if any.
	ExpiryDeadline time.Time `json:"expiry_deadline,omitzero"`

	// RefreshTokenMode is the kind of refresh token the grant carries.
	RefreshTokenMode RefreshTokenMode `json:"refresh_token_mode,omitempty"`

	// GrantID is the 'grant_id' of the grant this session's tokens are issued under, if any.
	GrantID string `json:"grant_id,omitempty"`

	// GrantManagementAction is the 'grant_management_action' the grant was authorized with, if any.
	GrantManagementAction GrantManagementAction `json:"grant_management_action,omitempty"`

	// GrantPermissions is the permission set of the grant resulting from the authorization, if any.
	GrantPermissions *GrantPermissions `json:"grant_permissions,omitempty"`

	// GrantGeneration is the generation of the grant the authorization was merged with, if any.
	GrantGeneration uint64 `json:"grant_generation,omitempty"`

	// GrantApprovedAt is when the resource owner approved the authorization, if it applies to a grant.
	GrantApprovedAt time.Time `json:"grant_approved_at,omitzero"`
}

// SetExpiresAt sets the expiration time of the token identified by key.
func (s *DefaultSession) SetExpiresAt(key TokenType, exp time.Time) {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[TokenType]time.Time)
	}

	s.ExpiresAt[key] = exp
}

// GetExpiresAt returns the expiration time of the token identified by key, or the zero time if it is not set.
func (s *DefaultSession) GetExpiresAt(key TokenType) time.Time {
	if s.ExpiresAt == nil {
		s.ExpiresAt = make(map[TokenType]time.Time)
	}

	return s.ExpiresAt[key]
}

// SetExpiryDeadline implements ExpiryDeadlineSetterSession for DefaultSession.
func (s *DefaultSession) SetExpiryDeadline(deadline time.Time) {
	s.ExpiryDeadline = deadline.UTC()
}

// GetExpiryDeadline implements ExpiryDeadlineSession for DefaultSession.
func (s *DefaultSession) GetExpiryDeadline() time.Time {
	if s == nil {
		return time.Time{}
	}

	return s.ExpiryDeadline
}

// SetRefreshTokenMode implements RefreshTokenModeSession for DefaultSession.
func (s *DefaultSession) SetRefreshTokenMode(mode RefreshTokenMode) {
	s.RefreshTokenMode = mode
}

// GetRefreshTokenMode implements RefreshTokenModeSession for DefaultSession.
func (s *DefaultSession) GetRefreshTokenMode() RefreshTokenMode {
	if s == nil {
		return RefreshTokenModeNone
	}

	return s.RefreshTokenMode
}

// GetUsername returns the username, or an empty string if it is not set.
func (s *DefaultSession) GetUsername() string {
	if s == nil {
		return ""
	}

	return s.Username
}

// SetSubject sets the subject's identifier.
func (s *DefaultSession) SetSubject(subject string) {
	s.Subject = subject
}

// GetSubject returns the subject, or an empty string if it is not set.
func (s *DefaultSession) GetSubject() string {
	if s == nil {
		return ""
	}

	return s.Subject
}

// Clone returns a deep copy of the session, or nil if the receiver is nil.
func (s *DefaultSession) Clone() Session {
	if s == nil {
		return nil
	}

	cloned := *s

	cloned.ExpiresAt = maps.Clone(s.ExpiresAt)
	cloned.Extra = clone.Map(s.Extra)
	cloned.PublicKeyJWK = slices.Clone(s.PublicKeyJWK)
	cloned.GrantPermissions = s.GrantPermissions.Clone()

	return &cloned
}

// ExtraClaimsSession provides an interface for session to store any extra claims.
type ExtraClaimsSession interface {
	// GetExtraClaims returns a map to store extra claims.
	// The returned value can be modified in-place.
	GetExtraClaims() map[string]any
}

// RFC8628UserCodeBindingSession is implemented by a Session which identifies the authenticated End-User a user code is
// bound to while user code subject binding is enabled. The identifier is compared as an opaque string, and is
// independent of the subject of the issued tokens, so it is known before the user code resolves the client, which a
// pairwise or sector subject depends on. The same End-User must be given the same identifier at every client.
//
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.3
type RFC8628UserCodeBindingSession interface {
	// GetRFC8628UserCodeBindingSubject returns the identifier of the authenticated End-User, or an empty string when
	// none is set.
	GetRFC8628UserCodeBindingSubject() (subject string)
}

// GetRFC8628UserCodeBindingSubject returns the identifier of the End-User a user code is bound to from a session
// implementing RFC8628UserCodeBindingSession, and otherwise an empty string.
func GetRFC8628UserCodeBindingSubject(session Session) (subject string) {
	if s, ok := session.(RFC8628UserCodeBindingSession); ok && !reflection.IsNil(s) {
		return s.GetRFC8628UserCodeBindingSubject()
	}

	return ""
}

// ExpiryDeadlineSession is implemented by a Session whose tokens must not expire after a fixed time, such as the
// session of a token exchange bounded by the expiry of its subject token.
type ExpiryDeadlineSession interface {
	// GetExpiryDeadline returns the latest time a token issued for the session may expire, or the zero time when the
	// session has no deadline.
	GetExpiryDeadline() time.Time
}

// ExpiryDeadlineSetterSession is an ExpiryDeadlineSession whose deadline can be set, which a refresh token maximum
// lifespan requires; see RecordRefreshTokenExpiryDeadline.
type ExpiryDeadlineSetterSession interface {
	// SetExpiryDeadline sets the latest time a token issued for the session may expire.
	SetExpiryDeadline(deadline time.Time)

	ExpiryDeadlineSession
}

// GetRefreshTokenMaximumLifespan returns the maximum lifespan of the refresh tokens of the client's grants: the
// client's own when it is a RefreshTokenMaximumLifespanClient returning a non-zero duration, otherwise that of the
// config. A duration of 0 seconds or less applies no limit.
//
// See: https://datatracker.ietf.org/doc/html/rfc10017#section-6.3.2.3
func GetRefreshTokenMaximumLifespan(ctx context.Context, config RefreshTokenMaximumLifespanProvider, client Client) (lifespan time.Duration) {
	if c, ok := client.(RefreshTokenMaximumLifespanClient); ok {
		if lifespan = c.GetRefreshTokenMaximumLifespan(); lifespan != 0 {
			return lifespan
		}
	}

	if config == nil {
		return 0
	}

	return config.GetRefreshTokenMaximumLifespan(ctx)
}

// RecordRefreshTokenExpiryDeadline sets the deadline of the session to now plus the maximum lifespan
// GetRefreshTokenMaximumLifespan returns, unless the session already has an earlier deadline. It does nothing when no
// maximum lifespan applies, and returns a server_error when one applies and the session is not an
// ExpiryDeadlineSetterSession.
//
// See: https://datatracker.ietf.org/doc/html/rfc10017#section-6.3.2.3
func RecordRefreshTokenExpiryDeadline(ctx context.Context, config RefreshTokenMaximumLifespanProvider, client Client, session Session, now time.Time) (err error) {
	lifespan := GetRefreshTokenMaximumLifespan(ctx, config, client)
	if lifespan <= 0 {
		return nil
	}

	// ASVS v5.0.0-16.5.3: fail securely; a session that cannot hold the refresh token deadline is an error rather than
	// an unlimited grant.
	bounded, ok := session.(ExpiryDeadlineSetterSession)
	if !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The session does not implement ExpiryDeadlineSetterSession, which a refresh token maximum lifespan requires."))
	}

	deadline := now.UTC().Add(lifespan).Truncate(jwt.TimePrecision)

	// ASVS v5.0.0-10.4.8: refresh tokens must have an absolute expiration; the deadline is recorded once and never
	// extended when RefreshTokenMaximumLifespan is set, which is not the default.
	if current := bounded.GetExpiryDeadline(); current.IsZero() || deadline.Before(current) {
		bounded.SetExpiryDeadline(deadline)
	}

	return nil
}

// RefreshTokenExpiry returns the expiry of a refresh token issued at now with the given lifespan, capped to the
// deadline of the session. A negative lifespan expires the refresh token at the deadline, or never when the session
// has none, in which case the zero time is returned.
func RefreshTokenExpiry(session Session, lifespan time.Duration, now time.Time) (expires time.Time) {
	if lifespan > -1 {
		// ASVS v5.0.0-10.4.8: refresh tokens must have an absolute expiration; the expiry of a rotated token is capped
		// to the deadline of the session when it has one.
		return CapToExpiryDeadline(session, now.UTC().Add(lifespan).Truncate(jwt.TimePrecision))
	}

	if bounded, ok := session.(ExpiryDeadlineSession); ok {
		return bounded.GetExpiryDeadline()
	}

	return time.Time{}
}

// CapToExpiryDeadline returns expires, or the deadline of the session when it is an ExpiryDeadlineSession with an
// earlier deadline.
func CapToExpiryDeadline(session Session, expires time.Time) time.Time {
	bounded, ok := session.(ExpiryDeadlineSession)
	if !ok {
		return expires
	}

	// ASVS v5.0.0-10.4.8: refresh tokens must have an absolute expiration; an expiry later than the deadline is
	// replaced by it.
	if deadline := bounded.GetExpiryDeadline(); !deadline.IsZero() && deadline.Before(expires) {
		return deadline
	}

	return expires
}

// GetExtraClaims implements ExtraClaimsSession for DefaultSession.
// The returned value can be modified in-place.
func (s *DefaultSession) GetExtraClaims() map[string]any {
	if s == nil {
		return nil
	}

	if s.Extra == nil {
		s.Extra = make(map[string]any)
	}

	return s.Extra
}

// SetDPoPJWKThumbprint implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetDPoPJWKThumbprint(jkt string) {
	s.JWKThumbprint = jkt
}

// GetDPoPJWKThumbprint implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetDPoPJWKThumbprint() string {
	if s == nil {
		return ""
	}

	return s.JWKThumbprint
}

// SetClientCertificateSHA256Thumbprint implements MTLSBoundSession for DefaultSession.
func (s *DefaultSession) SetClientCertificateSHA256Thumbprint(x5t string) {
	s.ClientCertificateThumbprint = x5t
}

// GetClientCertificateSHA256Thumbprint implements MTLSBoundSession for DefaultSession.
func (s *DefaultSession) GetClientCertificateSHA256Thumbprint() string {
	if s == nil {
		return ""
	}

	return s.ClientCertificateThumbprint
}

// SetClientAttestationJWKThumbprint implements ClientAttestationBoundSession for DefaultSession.
func (s *DefaultSession) SetClientAttestationJWKThumbprint(jkt string) {
	s.ClientAttestationJWKThumbprint = jkt
}

// GetClientAttestationJWKThumbprint implements ClientAttestationBoundSession for DefaultSession.
func (s *DefaultSession) GetClientAttestationJWKThumbprint() (jkt string) {
	if s == nil {
		return ""
	}

	return s.ClientAttestationJWKThumbprint
}

// SetDPoPPublicKeyJWK implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetDPoPPublicKeyJWK(jwk []byte) {
	s.PublicKeyJWK = jwk
}

// GetDPoPPublicKeyJWK implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetDPoPPublicKeyJWK() (jwk []byte) {
	if s == nil {
		return nil
	}

	return s.PublicKeyJWK
}

// SetRequestedDPoPJWKThumbprint implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) SetRequestedDPoPJWKThumbprint(jkt string) {
	s.RequestedJWKThumbprint = jkt
}

// GetRequestedDPoPJWKThumbprint implements DPoPBoundSession for DefaultSession.
func (s *DefaultSession) GetRequestedDPoPJWKThumbprint() (jkt string) {
	if s == nil {
		return ""
	}

	return s.RequestedJWKThumbprint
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

// GetRFC8628UserCodeBindingSubject implements RFC8628UserCodeBindingSession for DefaultSession.
func (s *DefaultSession) GetRFC8628UserCodeBindingSubject() (subject string) {
	if s == nil {
		return ""
	}

	return s.UserCodeBindingSubject
}

// SetGrantID implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantID(id string) {
	s.GrantID = id
}

// GetGrantID implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantID() (id string) {
	if s == nil {
		return ""
	}

	return s.GrantID
}

// SetGrantManagementAction implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantManagementAction(action GrantManagementAction) {
	s.GrantManagementAction = action
}

// GetGrantManagementAction implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantManagementAction() (action GrantManagementAction) {
	if s == nil {
		return ""
	}

	return s.GrantManagementAction
}

// SetGrantPermissions implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantPermissions(permissions *GrantPermissions) {
	s.GrantPermissions = permissions
}

// GetGrantPermissions implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantPermissions() (permissions *GrantPermissions) {
	if s == nil {
		return nil
	}

	return s.GrantPermissions
}

// SetGrantGeneration implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantGeneration(generation uint64) {
	s.GrantGeneration = generation
}

// GetGrantGeneration implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantGeneration() (generation uint64) {
	if s == nil {
		return 0
	}

	return s.GrantGeneration
}

// SetGrantApprovedAt implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) SetGrantApprovedAt(at time.Time) {
	s.GrantApprovedAt = at
}

// GetGrantApprovedAt implements GrantManagementSession for DefaultSession.
func (s *DefaultSession) GetGrantApprovedAt() (at time.Time) {
	if s == nil {
		return time.Time{}
	}

	return s.GrantApprovedAt
}

var (
	_ DPoPBoundSession              = (*DefaultSession)(nil)
	_ MTLSBoundSession              = (*DefaultSession)(nil)
	_ ClientAttestationBoundSession = (*DefaultSession)(nil)
	_ RFC8628UserCodeBindingSession = (*DefaultSession)(nil)
	_ GrantManagementSession        = (*DefaultSession)(nil)
)
