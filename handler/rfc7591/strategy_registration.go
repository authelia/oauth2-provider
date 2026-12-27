// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultClientRegistrationStrategy is the default oauth2.ClientRegistrationStrategy implementation. It produces and
// patches oauth2.DefaultRegisteredClient values, mapping every oauth2.ClientRegistrationMetadata field to its
// corresponding oauth2.DefaultRegisteredClient field one-for-one. It is zero-value usable.
type DefaultClientRegistrationStrategy struct{}

// NewDefaultClientRegistrationStrategy returns a new *DefaultClientRegistrationStrategy.
func NewDefaultClientRegistrationStrategy() (strategy *DefaultClientRegistrationStrategy) {
	return &DefaultClientRegistrationStrategy{}
}

// NewClient constructs a new *oauth2.DefaultRegisteredClient from the given id, secret, and metadata. The
// ClientIDIssuedAt is left unset for the registration endpoint to record.
func (s *DefaultClientRegistrationStrategy) NewClient(ctx context.Context, id string, secret oauth2.ClientSecret, metadata *oauth2.ClientRegistrationMetadata) (client oauth2.Client, err error) {
	registered := &oauth2.DefaultRegisteredClient{
		DefaultClient: &oauth2.DefaultClient{},
	}

	s.apply(registered, metadata)

	registered.ID = id
	registered.ClientSecret = secret

	return registered, nil
}

// PatchClient applies the complete metadata set onto an existing *oauth2.DefaultRegisteredClient, implementing the
// full replacement semantics of RFC 7592 Section 2.2: client metadata absent from the update is removed, not
// merged. Registration bookkeeping and locally administered server policy, which have no ClientRegistrationMetadata
// source, are preserved. Public is not preserved: apply derives it from TokenEndpointAuthMethod on every call. A nil
// secret leaves the existing client secret untouched, unless the 'token_endpoint_auth_method' of the metadata is
// 'none': the client secret, the rotated client secrets and the client secret expiry are then removed, as a public
// client has no client secret.
//
// The patched client is a new value and client is never written to, as a oauth2.ClientStorage implementation may
// return a pointer into its own state from GetClient.
func (s *DefaultClientRegistrationStrategy) PatchClient(ctx context.Context, client oauth2.Client, secret oauth2.ClientSecret, metadata *oauth2.ClientRegistrationMetadata) (patched oauth2.Client, err error) {
	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The default client registration strategy can only patch a '*oauth2.DefaultRegisteredClient' but the client with id '%s' is a '%T'.", client.GetID(), client))
	}

	replacement := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}}

	s.apply(replacement, metadata)

	// Registration bookkeeping and server-administered policy have no ClientRegistrationMetadata source and are
	// carried across from the existing client.
	// ASVS v5.0.0-15.3.3: Mass assignment is prevented. Settings which only the operator may change are kept from the
	// existing client, as the metadata can not set them.
	replacement.ID = registered.ID
	replacement.ClientIDIssuedAt = registered.ClientIDIssuedAt
	replacement.RotatedClientSecrets = registered.RotatedClientSecrets
	replacement.ClientSecretExpiresAt = registered.ClientSecretExpiresAt
	replacement.EnforcePKCE = registered.EnforcePKCE
	replacement.EnforcePKCEChallengeMethod = registered.EnforcePKCEChallengeMethod
	replacement.PKCEChallengeMethod = registered.PKCEChallengeMethod
	replacement.EnableJWTProfileOAuthAccessTokens = registered.EnableJWTProfileOAuthAccessTokens
	replacement.PushedAuthorizeContextLifespan = registered.PushedAuthorizeContextLifespan
	replacement.RequireRedirectURIPushedAuthorizationRequests = registered.RequireRedirectURIPushedAuthorizationRequests
	replacement.RequireRequestObjectAudienceAndLifetime = registered.RequireRequestObjectAudienceAndLifetime
	replacement.RequestObjectMaximumLifetime = registered.RequestObjectMaximumLifetime
	replacement.DisableRefreshTokenRotation = registered.DisableRefreshTokenRotation
	replacement.RefreshTokenGracePeriod = registered.RefreshTokenGracePeriod
	replacement.RefreshTokenMaximumLifespan = registered.RefreshTokenMaximumLifespan
	replacement.EnforceSenderConstrainedAccessTokens = registered.EnforceSenderConstrainedAccessTokens
	replacement.RFC8628VerificationURIComplete = registered.RFC8628VerificationURIComplete
	replacement.CIBARequireBindingMessage = registered.CIBARequireBindingMessage
	replacement.RFC8628EnforceSenderConstrainedAccessTokens = registered.RFC8628EnforceSenderConstrainedAccessTokens
	replacement.CIBAEnforceSenderConstrainedAccessTokens = registered.CIBAEnforceSenderConstrainedAccessTokens
	replacement.FAPI1SecurityProfile = registered.FAPI1SecurityProfile
	replacement.FAPI2SecurityProfile = registered.FAPI2SecurityProfile
	replacement.TokenExchangeOwnAccessTokenRestrictTargets = registered.TokenExchangeOwnAccessTokenRestrictTargets
	replacement.TokenExchangeOwnAccessToken = registered.TokenExchangeOwnAccessToken
	replacement.TokenExchangeOwnRefreshToken = registered.TokenExchangeOwnRefreshToken
	replacement.TokenExchangeOwnIDToken = registered.TokenExchangeOwnIDToken
	replacement.TokenExchangeRefreshToken = registered.TokenExchangeRefreshToken
	replacement.TokenExchangeAuthorizationGrant = registered.TokenExchangeAuthorizationGrant
	replacement.TokenExchangeRefreshTokenRotationOverride = registered.TokenExchangeRefreshTokenRotationOverride
	replacement.TokenExchangeRefreshTokenRotation = registered.TokenExchangeRefreshTokenRotation
	replacement.TokenExchangeSubjectTokenExpiryCapOverride = registered.TokenExchangeSubjectTokenExpiryCapOverride
	replacement.TokenExchangeSubjectTokenExpiryCap = registered.TokenExchangeSubjectTokenExpiryCap

	switch {
	case secret != nil:
		replacement.ClientSecret = secret
	case replacement.Public:
		replacement.RotatedClientSecrets = nil
		replacement.ClientSecretExpiresAt = time.Time{}
	default:
		replacement.ClientSecret = registered.ClientSecret
	}

	return replacement, nil
}

// MetadataFromClient converts a *oauth2.DefaultRegisteredClient back into its oauth2.ClientRegistrationMetadata
// representation, as returned by the client registration and client configuration endpoints.
func (s *DefaultClientRegistrationStrategy) MetadataFromClient(ctx context.Context, client oauth2.Client) (metadata *oauth2.ClientRegistrationMetadata, err error) {
	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The default client registration strategy can only convert a '*oauth2.DefaultRegisteredClient' but the client with id '%s' is a '%T'.", client.GetID(), client))
	}

	responseModes := make([]string, len(registered.ResponseModes))
	for i, mode := range registered.ResponseModes {
		responseModes[i] = string(mode)
	}

	return &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            registered.RedirectURIs,
		TokenEndpointAuthMethod: registered.TokenEndpointAuthMethod,
		GrantTypes:              registered.GrantTypes,
		ResponseTypes:           registered.ResponseTypes,
		ClientName:              registered.ClientName,
		ClientURI:               registered.ClientURI,
		LogoURI:                 registered.LogoURI,
		Scope:                   strings.Join(registered.Scopes, " "),
		Contacts:                registered.Contacts,
		TOSURI:                  registered.TOSURI,
		PolicyURI:               registered.PolicyURI,
		JSONWebKeysURI:          registered.JSONWebKeysURI,
		JSONWebKeys:             registered.JSONWebKeys,
		SoftwareID:              registered.SoftwareID,
		SoftwareStatement:       registered.SoftwareStatement,
		SoftwareVersion:         registered.SoftwareVersion,

		SoftwareStatementMembers: registered.SoftwareStatementMembers,

		ApplicationType:              registered.ApplicationType,
		SectorIdentifierURI:          registered.SectorIdentifierURI,
		SubjectType:                  registered.SubjectType,
		IDTokenSignedResponseAlg:     registered.IDTokenSignedResponseAlg,
		IDTokenEncryptedResponseAlg:  registered.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc:  registered.IDTokenEncryptedResponseEnc,
		UserinfoSignedResponseAlg:    registered.UserinfoSignedResponseAlg,
		UserinfoEncryptedResponseAlg: registered.UserinfoEncryptedResponseAlg,
		UserinfoEncryptedResponseEnc: registered.UserinfoEncryptedResponseEnc,
		RequestObjectSigningAlg:      registered.RequestObjectSigningAlg,
		RequestObjectEncryptionAlg:   registered.RequestObjectEncryptionAlg,
		RequestObjectEncryptionEnc:   registered.RequestObjectEncryptionEnc,
		TokenEndpointAuthSigningAlg:  registered.TokenEndpointAuthSigningAlg,
		DefaultMaxAge:                copyInt64(registered.DefaultMaxAge),
		RequireAuthTime:              registered.RequireAuthTime,
		DefaultACRValues:             registered.DefaultACRValues,
		InitiateLoginURI:             registered.InitiateLoginURI,
		RequestURIs:                  registered.RequestURIs,

		RequireSignedRequestObject: registered.RequireSignedRequestObject,
		AuthorizationDetailsTypes:  registered.AuthorizationDetailsTypes,

		PostLogoutRedirectURIs:           registered.PostLogoutRedirectURIs,
		BackChannelLogoutURI:             registered.BackChannelLogoutURI,
		BackChannelLogoutSessionRequired: registered.BackChannelLogoutSessionRequired,

		FrontChannelLogoutURI:             registered.FrontChannelLogoutURI,
		FrontChannelLogoutSessionRequired: registered.FrontChannelLogoutSessionRequired,

		BackChannelTokenDeliveryMode:               registered.BackChannelTokenDeliveryMode,
		BackChannelClientNotificationEndpoint:      registered.BackChannelClientNotificationEndpoint,
		BackChannelAuthenticationRequestSigningAlg: registered.BackChannelAuthenticationRequestSigningAlg,
		BackChannelUserCodeParameter:               registered.BackChannelUserCodeParameter,
		BackChannelEndpointLoginHintTokenTypes:     registered.BackChannelEndpointLoginHintTokenTypes,

		TokenExchangeSubjectTokenTypes:  registered.TokenExchangeSubjectTokenTypes,
		TokenExchangeActorTokenTypes:    registered.TokenExchangeActorTokenTypes,
		TokenExchangeRequestTokenTypes:  registered.TokenExchangeRequestTokenTypes,
		TokenExchangePermittedClientIDs: registered.TokenExchangePermittedClientIDs,

		TLSClientAuthSubjectDN:                registered.TLSClientAuthSubjectDN,
		TLSClientAuthSANDNS:                   registered.TLSClientAuthSANDNS,
		TLSClientAuthSANURI:                   registered.TLSClientAuthSANURI,
		TLSClientAuthSANIP:                    registered.TLSClientAuthSANIP,
		TLSClientAuthSANEmail:                 registered.TLSClientAuthSANEmail,
		TLSClientCertificateBoundAccessTokens: registered.TLSClientCertificateBoundAccessTokens,

		IDTokenSignedResponseKeyID:          registered.IDTokenSignedResponseKeyID,
		IDTokenEncryptedResponseKeyID:       registered.IDTokenEncryptedResponseKeyID,
		UserinfoSignedResponseKeyID:         registered.UserinfoSignedResponseKeyID,
		UserinfoEncryptedResponseKeyID:      registered.UserinfoEncryptedResponseKeyID,
		RequestObjectSigningKeyID:           registered.RequestObjectSigningKeyID,
		RequestObjectEncryptionKeyID:        registered.RequestObjectEncryptionKeyID,
		AuthorizationSignedResponseKeyID:    registered.AuthorizationSignedResponseKeyID,
		AuthorizationSignedResponseAlg:      registered.AuthorizationSignedResponseAlg,
		AuthorizationEncryptedResponseKeyID: registered.AuthorizationEncryptedResponseKeyID,
		AuthorizationEncryptedResponseAlg:   registered.AuthorizationEncryptedResponseAlg,
		AuthorizationEncryptedResponseEnc:   registered.AuthorizationEncryptedResponseEnc,
		IntrospectionSignedResponseKeyID:    registered.IntrospectionSignedResponseKeyID,
		IntrospectionSignedResponseAlg:      registered.IntrospectionSignedResponseAlg,
		IntrospectionEncryptedResponseKeyID: registered.IntrospectionEncryptedResponseKeyID,
		IntrospectionEncryptedResponseAlg:   registered.IntrospectionEncryptedResponseAlg,
		IntrospectionEncryptedResponseEnc:   registered.IntrospectionEncryptedResponseEnc,
		AccessTokenSignedResponseKeyID:      registered.AccessTokenSignedResponseKeyID,
		AccessTokenSignedResponseAlg:        registered.AccessTokenSignedResponseAlg,
		AccessTokenEncryptedResponseKeyID:   registered.AccessTokenEncryptedResponseKeyID,
		AccessTokenEncryptedResponseAlg:     registered.AccessTokenEncryptedResponseAlg,
		AccessTokenEncryptedResponseEnc:     registered.AccessTokenEncryptedResponseEnc,
		IntrospectionEndpointAuthMethod:     registered.IntrospectionEndpointAuthMethod,
		IntrospectionEndpointAuthSigningAlg: registered.IntrospectionEndpointAuthSigningAlg,
		RevocationEndpointAuthMethod:        registered.RevocationEndpointAuthMethod,
		RevocationEndpointAuthSigningAlg:    registered.RevocationEndpointAuthSigningAlg,
		RequirePushedAuthorizationRequests:  registered.RequirePushedAuthorizationRequests,
		DPoPBoundAccessTokens:               registered.DPoPBoundAccessTokens,
		ResponseModes:                       responseModes,

		AuthorizationGrantProfilesSupported: registered.AuthorizationGrantProfilesSupported,
		Audience:                            registered.Audience,
		Resource:                            registered.Resource,

		Extra: registered.Extra,
	}, nil
}

// apply assigns every oauth2.ClientRegistrationMetadata field to its corresponding oauth2.DefaultRegisteredClient
// field. It is shared by NewClient and PatchClient so their replacement semantics cannot diverge.
func (s *DefaultClientRegistrationStrategy) apply(registered *oauth2.DefaultRegisteredClient, metadata *oauth2.ClientRegistrationMetadata) {
	registered.RedirectURIs = metadata.RedirectURIs
	registered.TokenEndpointAuthMethod = metadata.TokenEndpointAuthMethod

	// Public is derived from the token endpoint authentication method rather than preserved: it is a function of
	// registered metadata, not independent server policy, so a client registering (or later patching) with
	// "none" must be recognized as public.
	registered.Public = metadata.TokenEndpointAuthMethod == consts.ClientAuthMethodNone
	registered.GrantTypes = metadata.GrantTypes
	registered.ResponseTypes = metadata.ResponseTypes
	registered.ClientName = metadata.ClientName
	registered.ClientURI = metadata.ClientURI
	registered.LogoURI = metadata.LogoURI
	registered.Scopes = metadata.GetScopes()
	registered.Contacts = metadata.Contacts
	registered.TOSURI = metadata.TOSURI
	registered.PolicyURI = metadata.PolicyURI
	registered.JSONWebKeysURI = metadata.JSONWebKeysURI
	registered.JSONWebKeys = metadata.JSONWebKeys
	registered.SoftwareID = metadata.SoftwareID
	registered.SoftwareStatement = metadata.SoftwareStatement
	registered.SoftwareVersion = metadata.SoftwareVersion
	registered.SoftwareStatementMembers = metadata.SoftwareStatementMembers

	registered.ApplicationType = metadata.ApplicationType
	registered.SectorIdentifierURI = metadata.SectorIdentifierURI
	registered.SubjectType = metadata.SubjectType
	registered.IDTokenSignedResponseAlg = metadata.IDTokenSignedResponseAlg
	registered.IDTokenEncryptedResponseAlg = metadata.IDTokenEncryptedResponseAlg
	registered.IDTokenEncryptedResponseEnc = metadata.IDTokenEncryptedResponseEnc
	registered.UserinfoSignedResponseAlg = metadata.UserinfoSignedResponseAlg
	registered.UserinfoEncryptedResponseAlg = metadata.UserinfoEncryptedResponseAlg
	registered.UserinfoEncryptedResponseEnc = metadata.UserinfoEncryptedResponseEnc
	registered.RequestObjectSigningAlg = metadata.RequestObjectSigningAlg
	registered.RequestObjectEncryptionAlg = metadata.RequestObjectEncryptionAlg
	registered.RequestObjectEncryptionEnc = metadata.RequestObjectEncryptionEnc
	registered.TokenEndpointAuthSigningAlg = metadata.TokenEndpointAuthSigningAlg
	registered.DefaultMaxAge = copyInt64(metadata.DefaultMaxAge)
	registered.RequireAuthTime = metadata.RequireAuthTime
	registered.DefaultACRValues = metadata.DefaultACRValues
	registered.InitiateLoginURI = metadata.InitiateLoginURI
	registered.RequestURIs = metadata.RequestURIs

	registered.TokenExchangeSubjectTokenTypes = metadata.TokenExchangeSubjectTokenTypes
	registered.TokenExchangeActorTokenTypes = metadata.TokenExchangeActorTokenTypes
	registered.TokenExchangeRequestTokenTypes = metadata.TokenExchangeRequestTokenTypes
	registered.TokenExchangePermittedClientIDs = metadata.TokenExchangePermittedClientIDs
	registered.AuthorizationGrantProfilesSupported = metadata.AuthorizationGrantProfilesSupported

	registered.RequireSignedRequestObject = metadata.RequireSignedRequestObject
	registered.AuthorizationDetailsTypes = metadata.AuthorizationDetailsTypes

	registered.PostLogoutRedirectURIs = metadata.PostLogoutRedirectURIs
	registered.BackChannelLogoutURI = metadata.BackChannelLogoutURI
	registered.BackChannelLogoutSessionRequired = metadata.BackChannelLogoutSessionRequired
	registered.FrontChannelLogoutURI = metadata.FrontChannelLogoutURI
	registered.FrontChannelLogoutSessionRequired = metadata.FrontChannelLogoutSessionRequired

	registered.BackChannelTokenDeliveryMode = metadata.BackChannelTokenDeliveryMode
	registered.BackChannelClientNotificationEndpoint = metadata.BackChannelClientNotificationEndpoint
	registered.BackChannelAuthenticationRequestSigningAlg = metadata.BackChannelAuthenticationRequestSigningAlg
	registered.BackChannelUserCodeParameter = metadata.BackChannelUserCodeParameter
	registered.BackChannelEndpointLoginHintTokenTypes = metadata.BackChannelEndpointLoginHintTokenTypes

	registered.TLSClientAuthSubjectDN = metadata.TLSClientAuthSubjectDN
	registered.TLSClientAuthSANDNS = metadata.TLSClientAuthSANDNS
	registered.TLSClientAuthSANURI = metadata.TLSClientAuthSANURI
	registered.TLSClientAuthSANIP = metadata.TLSClientAuthSANIP
	registered.TLSClientAuthSANEmail = metadata.TLSClientAuthSANEmail
	registered.TLSClientCertificateBoundAccessTokens = metadata.TLSClientCertificateBoundAccessTokens

	registered.IDTokenSignedResponseKeyID = metadata.IDTokenSignedResponseKeyID
	registered.IDTokenEncryptedResponseKeyID = metadata.IDTokenEncryptedResponseKeyID
	registered.UserinfoSignedResponseKeyID = metadata.UserinfoSignedResponseKeyID
	registered.UserinfoEncryptedResponseKeyID = metadata.UserinfoEncryptedResponseKeyID
	registered.RequestObjectSigningKeyID = metadata.RequestObjectSigningKeyID
	registered.RequestObjectEncryptionKeyID = metadata.RequestObjectEncryptionKeyID
	registered.AuthorizationSignedResponseKeyID = metadata.AuthorizationSignedResponseKeyID
	registered.AuthorizationSignedResponseAlg = metadata.AuthorizationSignedResponseAlg
	registered.AuthorizationEncryptedResponseKeyID = metadata.AuthorizationEncryptedResponseKeyID
	registered.AuthorizationEncryptedResponseAlg = metadata.AuthorizationEncryptedResponseAlg
	registered.AuthorizationEncryptedResponseEnc = metadata.AuthorizationEncryptedResponseEnc
	registered.IntrospectionSignedResponseKeyID = metadata.IntrospectionSignedResponseKeyID
	registered.IntrospectionSignedResponseAlg = metadata.IntrospectionSignedResponseAlg
	registered.IntrospectionEncryptedResponseKeyID = metadata.IntrospectionEncryptedResponseKeyID
	registered.IntrospectionEncryptedResponseAlg = metadata.IntrospectionEncryptedResponseAlg
	registered.IntrospectionEncryptedResponseEnc = metadata.IntrospectionEncryptedResponseEnc
	registered.AccessTokenSignedResponseKeyID = metadata.AccessTokenSignedResponseKeyID
	registered.AccessTokenSignedResponseAlg = metadata.AccessTokenSignedResponseAlg
	registered.AccessTokenEncryptedResponseKeyID = metadata.AccessTokenEncryptedResponseKeyID
	registered.AccessTokenEncryptedResponseAlg = metadata.AccessTokenEncryptedResponseAlg
	registered.AccessTokenEncryptedResponseEnc = metadata.AccessTokenEncryptedResponseEnc
	registered.IntrospectionEndpointAuthMethod = metadata.IntrospectionEndpointAuthMethod
	registered.IntrospectionEndpointAuthSigningAlg = metadata.IntrospectionEndpointAuthSigningAlg
	registered.RevocationEndpointAuthMethod = metadata.RevocationEndpointAuthMethod
	registered.RevocationEndpointAuthSigningAlg = metadata.RevocationEndpointAuthSigningAlg
	registered.RequirePushedAuthorizationRequests = metadata.RequirePushedAuthorizationRequests
	registered.DPoPBoundAccessTokens = metadata.DPoPBoundAccessTokens
	registered.Audience = metadata.Audience
	registered.Resource = metadata.Resource

	registered.ResponseModes = make([]oauth2.ResponseModeType, len(metadata.ResponseModes))
	for i, mode := range metadata.ResponseModes {
		registered.ResponseModes[i] = oauth2.ResponseModeType(mode)
	}

	registered.Extra = metadata.Extra
}

// copyInt64 returns a distinct pointer to the same value, or nil for nil, so the metadata and the client never share
// one int64.
func copyInt64(value *int64) (copied *int64) {
	if value == nil {
		return nil
	}

	copied = new(int64)
	*copied = *value

	return copied
}

var (
	_ oauth2.ClientRegistrationStrategy = (*DefaultClientRegistrationStrategy)(nil)
)
