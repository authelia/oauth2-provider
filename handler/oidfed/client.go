// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/json"
	"slices"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Client is a client registered through OpenID Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type Client struct {
	*oauth2.DefaultRegisteredClient

	// RegistrationType is oauth2.OpenIDFederationRegistrationTypeAutomatic or
	// oauth2.OpenIDFederationRegistrationTypeExplicit.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12
	RegistrationType string
}

// GetOpenIDFederationRegistrationType returns the registration type of the client.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
func (c *Client) GetOpenIDFederationRegistrationType() (registration string) {
	return c.RegistrationType
}

// GetTokenExchangePermitted reports whether client is listed as permitted to exchange a token issued to this one. No
// other client is permitted when the list is empty.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-5
func (c *Client) GetTokenExchangePermitted(client oauth2.Client, _ oauth2.RFC8693TokenType) (allowed bool) {
	// ASVS v5.0.0-8.2.1: functions must be restricted to those with explicit permission, so without a listed client
	// none may exchange the token.
	return !reflection.IsNil(client) && slices.Contains(c.TokenExchangePermittedClientIDs, client.GetID())
}

// ClientStrategy builds the client of a registration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type ClientStrategy interface {
	// NewClient returns the client of the registration. The client must implement oauth2.OpenIDFederationClient and
	// report the registration type of the registration, must have the identifier registration.ID, must not be a public
	// client, must not have the implicit grant type, a rotated client secret or an authentication method other than the
	// one of the registration, and must have a client secret when the registration has a ClientSecretDigest, which it
	// compares with it, and none otherwise. The registration is a copy the client may retain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	NewClient(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error)
}

// DefaultClientStrategy is the ClientStrategy which builds a *Client.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type DefaultClientStrategy struct{}

// NewClient returns a *Client built from the registration with rfc7591.DefaultClientRegistrationStrategy. The client
// has an *oauth2.BCryptClientSecret when the registration has a ClientSecretDigest, which expires when the registration
// does, and no secret otherwise.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
func (DefaultClientStrategy) NewClient(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error) {
	var secret oauth2.ClientSecret

	if registration.ClientSecretDigest != "" {
		// ASVS v5.0.0-11.4.2: a secret must be stored with an approved password hash, so only its bcrypt digest is
		// kept.
		secret = oauth2.NewBCryptClientSecret(registration.ClientSecretDigest)
	}

	if client, err = rfc7591.NewDefaultClientRegistrationStrategy().NewClient(ctx, registration.ID, secret, registration.Metadata); err != nil {
		return nil, err
	}

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The default client registration strategy returned a '%T' for the Federation Entity %q.", client, registration.ID))
	}

	registered.ClientIDIssuedAt = registration.RegisteredAt

	if secret != nil {
		// ASVS v5.0.0-13.3.4: secrets must expire, so the client secret expires with the registration.
		registered.ClientSecretExpiresAt = registration.ExpiresAt
	}

	// ASVS v5.0.0-10.4.11: a client must only have the permissions it needs, so a client without a value has no
	// authorization details type rather than every one.
	if registered.AuthorizationDetailsTypes == nil {
		registered.AuthorizationDetailsTypes = []string{}
	}

	return &Client{DefaultRegisteredClient: registered, RegistrationType: registration.RegistrationType}, nil
}

func (r *Resolver) bounded(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (cloned *oauth2.OpenIDFederationRegistration, err error) {
	if registration.Metadata == nil {
		return nil, errMetadata(nil, "The registration of the Federation Entity %q has no metadata.", registration.ID)
	}

	var data []byte

	cloned = &oauth2.OpenIDFederationRegistration{}

	if data, err = json.Marshal(registration); err == nil {
		err = json.Unmarshal(data, cloned)
	}

	if err != nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("The registration of the Federation Entity %q could not be copied: %s.", registration.ID, quote(err)))
	}

	// ASVS v5.0.0-8.3.2: changes to authorization values must apply immediately, so the configured limits apply
	// whenever a registration is served.
	if err = r.applyBounds(ctx, cloned.Metadata); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated, so a method which is no longer permitted is
	// refused.
	if err = checkAuthMethods(cloned.Metadata, r.permittedAuthMethods(ctx, hasSecret(cloned))); err != nil {
		return nil, err
	}

	return cloned, nil
}

func hasSecret(registration *oauth2.OpenIDFederationRegistration) (has bool) {
	return registration.RegistrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic && registration.ClientSecretDigest != ""
}

func (r *Resolver) newClient(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error) {
	var cloned *oauth2.OpenIDFederationRegistration

	if cloned, err = r.bounded(ctx, registration); err != nil {
		return nil, err
	}

	// Without a value every authorization details type is permitted.
	// ASVS v5.0.0-10.4.11: a client must only have the permissions it needs, so no value permits no authorization
	// details type.
	if cloned.Metadata.AuthorizationDetailsTypes == nil {
		cloned.Metadata.AuthorizationDetailsTypes = []string{}
	}

	method := cloned.Metadata.TokenEndpointAuthMethod

	if client, err = r.config.Strategy.NewClient(ctx, cloned); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The client strategy failed for the Federation Entity %q: %s.", registration.ID, quote(err)))
	}

	if fault := checkClient(client, registration, method); fault != "" {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The client strategy returned a client for the Federation Entity %q which %s.", registration.ID, fault))
	}

	return client, nil
}

func checkClient(client oauth2.Client, registration *oauth2.OpenIDFederationRegistration, method string) (fault string) {
	switch {
	case reflection.IsNil(client):
		return "is nil"
	case client.GetID() != registration.ID:
		return "has another identifier"
	case jwt.OpenIDFederationRegistrationType(client) != registration.RegistrationType:
		return "does not report its registration type"
	case jwt.IsClientIDMetadataDocumentClient(client):
		return "reports that it was resolved from a Client ID Metadata Document"
	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated, so a strategy which returns a public client is
	// refused.
	case client.IsPublic():
		return "is a public client"
	// ASVS v5.0.0-10.4.4: the implicit grant must no longer be used, so a strategy which returns a client with it is
	// refused.
	case client.GetGrantTypes().Has(consts.GrantTypeImplicit):
		return "has the implicit grant type"
	case hasSecret(registration) && reflection.IsNil(client.GetClientSecret()):
		return "has no client secret"
	case !hasSecret(registration) && !reflection.IsNil(client.GetClientSecret()):
		return "has a client secret"
	}

	if c, ok := client.(oauth2.RotatedClientSecretsClient); ok && len(c.GetRotatedClientSecrets()) != 0 {
		return "has a rotated client secret"
	}

	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated, so the client must have the registered
	// authentication method.
	if c, ok := client.(oauth2.AuthenticationMethodClient); !ok || c.GetTokenEndpointAuthMethod() != method {
		return "has another token endpoint authentication method, or none"
	}

	return ""
}

var (
	_ oauth2.OpenIDFederationClient = (*Client)(nil)
	_ ClientStrategy                = DefaultClientStrategy{}
)
