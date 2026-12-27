// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"maps"
	"slices"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
)

// JWTSessionContainer is a session that carries the JWT claims and headers of a token.
type JWTSessionContainer interface {
	// GetJWTClaims returns the claims.
	GetJWTClaims() jwt.JWTClaimsContainer

	// GetJWTHeader returns the header.
	GetJWTHeader() *jwt.Headers

	oauth2.Session
}

// JWTSession Container for the JWT session.
type JWTSession struct {
	JWTClaims                      *jwt.JWTClaims
	JWTHeader                      *jwt.Headers
	ExpiresAt                      map[oauth2.TokenType]time.Time
	Username                       string
	Subject                        string
	JWKThumbprint                  string                  `json:",omitempty"`
	ClientCertificateThumbprint    string                  `json:",omitempty"`
	ClientAttestationJWKThumbprint string                  `json:",omitempty"`
	RequestedJWKThumbprint         string                  `json:",omitempty"`
	PublicKeyJWK                   []byte                  `json:",omitempty"`
	KeyBindingGranted              bool                    `json:",omitempty"`
	ExpiryDeadline                 time.Time               `json:",omitzero"`
	RefreshTokenMode               oauth2.RefreshTokenMode `json:",omitempty"`
	AccessTokenDigest              string                  `json:",omitempty"`
	UserCodeBindingSubject         string                  `json:",omitempty"`

	GrantID               string                       `json:"grant_id,omitempty"`
	GrantManagementAction oauth2.GrantManagementAction `json:"grant_management_action,omitempty"`
	GrantPermissions      *oauth2.GrantPermissions     `json:"grant_permissions,omitempty"`
	GrantGeneration       uint64                       `json:"grant_generation,omitempty"`
	GrantApprovedAt       time.Time                    `json:"grant_approved_at,omitzero"`
}

// EncryptedAccessTokenSession is a session recording the digest of the encrypted JWT profile access token issued with
// it, which JWTProfileCoreStrategy compares with a presented encrypted access token to verify its integrity, as the
// token cannot always be decrypted.
type EncryptedAccessTokenSession interface {
	// GetAccessTokenDigest returns the digest of the encrypted access token issued with the session.
	GetAccessTokenDigest() (digest string)

	// SetAccessTokenDigest records the digest of the encrypted access token issued with the session.
	SetAccessTokenDigest(digest string)
}

// GetAccessTokenDigest implements EncryptedAccessTokenSession for JWTSession.
func (s *JWTSession) GetAccessTokenDigest() (digest string) {
	return s.AccessTokenDigest
}

// SetAccessTokenDigest implements EncryptedAccessTokenSession for JWTSession.
func (s *JWTSession) SetAccessTokenDigest(digest string) {
	s.AccessTokenDigest = digest
}

// SetRequestedDPoPJWKThumbprint implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) SetRequestedDPoPJWKThumbprint(jkt string) {
	s.RequestedJWKThumbprint = jkt
}

// GetRequestedDPoPJWKThumbprint implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) GetRequestedDPoPJWKThumbprint() (jkt string) {
	if s == nil {
		return ""
	}

	return s.RequestedJWKThumbprint
}

// SetDPoPPublicKeyJWK implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) SetDPoPPublicKeyJWK(jwk []byte) {
	s.PublicKeyJWK = jwk
}

// GetDPoPPublicKeyJWK implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) GetDPoPPublicKeyJWK() (jwk []byte) {
	if s == nil {
		return nil
	}

	return s.PublicKeyJWK
}

// SetOIDCKeyBindingGranted implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) SetOIDCKeyBindingGranted(granted bool) {
	s.KeyBindingGranted = granted
}

// GetOIDCKeyBindingGranted implements oauth2.DPoPBoundSession for JWTSession.
func (s *JWTSession) GetOIDCKeyBindingGranted() (granted bool) {
	if s == nil {
		return false
	}

	return s.KeyBindingGranted
}

// GetJWTClaims returns the JWT claims container, initializing it when unset.
func (j *JWTSession) GetJWTClaims() jwt.JWTClaimsContainer {
	if j.JWTClaims == nil {
		j.JWTClaims = &jwt.JWTClaims{}
	}

	return j.JWTClaims
}

// GetJWTHeader returns the JWT headers, initializing them when unset and setting the 'typ' header to 'at+jwt' when it
// is absent.
func (j *JWTSession) GetJWTHeader() *jwt.Headers {
	if j.JWTHeader == nil {
		j.JWTHeader = &jwt.Headers{
			Extra: map[string]any{
				// ASVS v5.0.0-9.2.2: a token must be identifiable as the correct type, so an access token is issued
				// with the 'at+jwt' type.
				jwt.JSONWebTokenHeaderType: jwt.JSONWebTokenTypeAccessToken,
			},
		}
	} else if j.JWTHeader.Get(jwt.JSONWebTokenHeaderType) == nil {
		// ASVS v5.0.0-9.2.2: a token must be identifiable as the correct type, so an access token is issued with the
		// 'at+jwt' type.
		j.JWTHeader.Add(jwt.JSONWebTokenHeaderType, jwt.JSONWebTokenTypeAccessToken)
	}

	return j.JWTHeader
}

// SetExpiresAt sets the expiration time of the given token type.
func (j *JWTSession) SetExpiresAt(key oauth2.TokenType, exp time.Time) {
	if j.ExpiresAt == nil {
		j.ExpiresAt = make(map[oauth2.TokenType]time.Time)
	}

	j.ExpiresAt[key] = exp
}

// GetExpiresAt returns the expiration time of the given token type, or the zero time when none is set.
func (j *JWTSession) GetExpiresAt(key oauth2.TokenType) time.Time {
	if j.ExpiresAt == nil {
		j.ExpiresAt = make(map[oauth2.TokenType]time.Time)
	}

	if _, ok := j.ExpiresAt[key]; !ok {
		return time.Time{}
	}

	return j.ExpiresAt[key]
}

// GetUsername returns the username, or an empty string if the receiver is nil.
func (j *JWTSession) GetUsername() string {
	if j == nil {
		return ""
	}

	return j.Username
}

// SetSubject sets the subject.
func (j *JWTSession) SetSubject(subject string) {
	j.Subject = subject
}

// GetSubject returns the subject, or an empty string if the receiver is nil.
func (j *JWTSession) GetSubject() string {
	if j == nil {
		return ""
	}

	return j.Subject
}

// SetDPoPJWKThumbprint sets the JWK SHA-256 thumbprint of the DPoP key the session is bound to.
func (j *JWTSession) SetDPoPJWKThumbprint(jkt string) {
	j.JWKThumbprint = jkt
}

// GetDPoPJWKThumbprint returns the JWK SHA-256 thumbprint of the DPoP key the session is bound to, or an empty string
// if the receiver is nil.
func (j *JWTSession) GetDPoPJWKThumbprint() string {
	if j == nil {
		return ""
	}

	return j.JWKThumbprint
}

// SetClientCertificateSHA256Thumbprint sets the SHA-256 thumbprint of the client certificate the session is bound to.
func (j *JWTSession) SetClientCertificateSHA256Thumbprint(x5t string) {
	j.ClientCertificateThumbprint = x5t
}

// GetClientCertificateSHA256Thumbprint returns the SHA-256 thumbprint of the client certificate the session is bound
// to, or an empty string if the receiver is nil.
func (j *JWTSession) GetClientCertificateSHA256Thumbprint() string {
	if j == nil {
		return ""
	}

	return j.ClientCertificateThumbprint
}

// SetClientAttestationJWKThumbprint implements oauth2.ClientAttestationBoundSession for JWTSession.
func (j *JWTSession) SetClientAttestationJWKThumbprint(jkt string) {
	j.ClientAttestationJWKThumbprint = jkt
}

// GetClientAttestationJWKThumbprint implements oauth2.ClientAttestationBoundSession for JWTSession.
func (j *JWTSession) GetClientAttestationJWKThumbprint() (jkt string) {
	if j == nil {
		return ""
	}

	return j.ClientAttestationJWKThumbprint
}

// Clone returns a copy of the session with its claims, headers, expiration times and public key copied, or nil if the
// receiver is nil.
func (j *JWTSession) Clone() oauth2.Session {
	if j == nil {
		return nil
	}

	cloned := *j

	cloned.JWTClaims = j.JWTClaims.Clone()
	cloned.JWTHeader = j.JWTHeader.Clone()
	cloned.ExpiresAt = maps.Clone(j.ExpiresAt)
	cloned.PublicKeyJWK = slices.Clone(j.PublicKeyJWK)
	cloned.GrantPermissions = j.GrantPermissions.Clone()

	return &cloned
}

// SetExpiryDeadline implements oauth2.ExpiryDeadlineSetterSession for JWTSession.
func (j *JWTSession) SetExpiryDeadline(deadline time.Time) {
	j.ExpiryDeadline = deadline.UTC()
}

// SetRefreshTokenMode implements oauth2.RefreshTokenModeSession for JWTSession.
func (j *JWTSession) SetRefreshTokenMode(mode oauth2.RefreshTokenMode) {
	j.RefreshTokenMode = mode
}

// GetRefreshTokenMode implements oauth2.RefreshTokenModeSession for JWTSession.
func (j *JWTSession) GetRefreshTokenMode() oauth2.RefreshTokenMode {
	if j == nil {
		return oauth2.RefreshTokenModeNone
	}

	return j.RefreshTokenMode
}

// GetExpiryDeadline implements oauth2.ExpiryDeadlineSession for JWTSession.
func (j *JWTSession) GetExpiryDeadline() time.Time {
	if j == nil {
		return time.Time{}
	}

	return j.ExpiryDeadline
}

// GetExtraClaims implements ExtraClaimsSession for JWTSession.
// The returned value is a copy of JWTSession claims.
func (j *JWTSession) GetExtraClaims() map[string]any {
	if j == nil {
		return nil
	}

	// We make a clone so that WithScopeField does not change the original value.
	return j.Clone().(*JWTSession).GetJWTClaims().WithScopeField(jwt.JWTScopeFieldString).ToMapClaims()
}

// GetRFC8628UserCodeBindingSubject implements oauth2.RFC8628UserCodeBindingSession for JWTSession.
func (j *JWTSession) GetRFC8628UserCodeBindingSubject() (subject string) {
	if j == nil {
		return ""
	}

	return j.UserCodeBindingSubject
}

// SetGrantID implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) SetGrantID(id string) {
	j.GrantID = id
}

// GetGrantID implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) GetGrantID() (id string) {
	if j == nil {
		return ""
	}

	return j.GrantID
}

// SetGrantManagementAction implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) SetGrantManagementAction(action oauth2.GrantManagementAction) {
	j.GrantManagementAction = action
}

// GetGrantManagementAction implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) GetGrantManagementAction() (action oauth2.GrantManagementAction) {
	if j == nil {
		return ""
	}

	return j.GrantManagementAction
}

// SetGrantPermissions implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) SetGrantPermissions(permissions *oauth2.GrantPermissions) {
	j.GrantPermissions = permissions
}

// GetGrantPermissions implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) GetGrantPermissions() (permissions *oauth2.GrantPermissions) {
	if j == nil {
		return nil
	}

	return j.GrantPermissions
}

// SetGrantGeneration implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) SetGrantGeneration(generation uint64) {
	j.GrantGeneration = generation
}

// GetGrantGeneration implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) GetGrantGeneration() (generation uint64) {
	if j == nil {
		return 0
	}

	return j.GrantGeneration
}

// SetGrantApprovedAt implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) SetGrantApprovedAt(at time.Time) {
	j.GrantApprovedAt = at
}

// GetGrantApprovedAt implements oauth2.GrantManagementSession for JWTSession.
func (j *JWTSession) GetGrantApprovedAt() (at time.Time) {
	if j == nil {
		return time.Time{}
	}

	return j.GrantApprovedAt
}

var (
	_ oauth2.DPoPBoundSession              = (*JWTSession)(nil)
	_ oauth2.MTLSBoundSession              = (*JWTSession)(nil)
	_ oauth2.ClientAttestationBoundSession = (*JWTSession)(nil)
	_ oauth2.RFC8628UserCodeBindingSession = (*JWTSession)(nil)
	_ oauth2.GrantManagementSession        = (*JWTSession)(nil)
)
