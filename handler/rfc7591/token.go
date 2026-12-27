// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ClientConfigurationURL returns the RFC 7592 'registration_client_uri' for the client with the given id.
func ClientConfigurationURL(endpoint, id string) (uri string) {
	// ASVS v5.0.0-1.2.2: Untrusted data in a URL is encoded for its context. The client identifier is escaped as a
	// single path segment.
	return strings.TrimSuffix(endpoint, "/") + "/" + url.PathEscape(id)
}

// NewClientManagementToken mints a client registration token permitting the holder to manage exactly one registered
// client. It binds to that client - which is how the token's managed client id is discovered, on the requester
// rather than the session, see DefaultEndpointAuthStrategy.authenticateClientConfiguration - is audienced to that
// client's registration_client_uri, and carries forward the grantable scope, audience and resource ceilings so an
// update cannot escalate beyond them.
func NewClientManagementToken(ctx context.Context, strategy ClientRegistrationTokenStrategy, store Storage, config oauth2.RFC7591ClientRegistrationConfigProvider, client oauth2.Client, scopes, audience, resource oauth2.Arguments) (tokenString string, err error) {
	id := client.GetID()

	// A management token never expires, as RFC 7592 provides no way to re-issue a registration_access_token. The
	// lifespan is not routed through oauth2.GetEffectiveLifespan, so a CustomTokenLifespansClient cannot shorten it.
	return newClientRegistrationToken(ctx, strategy, store, config, client, &oauth2.DefaultSession{}, ClientConfigurationURL(config.GetRFC7591ClientRegistrationEndpointURL(ctx), id), NonExpiringTokenLifespan, scopes, audience, resource)
}

// NewClientManagementTokenWithPolicy mints a client management token, as NewClientManagementToken does, for a client
// registered under a registration policy. It records no scope, audience or resource ceilings and instead carries the
// policy in its session's extra claims under consts.ClientRegistrationPolicyInternalKey, so an update through it is
// bounded by the policy alone. The policy must not hold 'max_registrations', which only applies to client creation.
func NewClientManagementTokenWithPolicy(ctx context.Context, strategy ClientRegistrationTokenStrategy, store Storage, config oauth2.RFC7591ClientRegistrationConfigProvider, client oauth2.Client, policy map[string]any) (tokenString string, err error) {
	session := &oauth2.DefaultSession{Extra: map[string]any{consts.ClientRegistrationPolicyInternalKey: policy}}

	return newClientRegistrationToken(ctx, strategy, store, config, client, session, ClientConfigurationURL(config.GetRFC7591ClientRegistrationEndpointURL(ctx), client.GetID()), NonExpiringTokenLifespan, nil, nil, nil)
}

// newClientRegistrationToken mints and persists a client registration access token. A zero lifespan means the token
// never expires, which RFC 7592 permits for registration access tokens; it is recorded as NonExpiringTokenLifespan
// rather than as no expiry at all, for the reasons given on that constant.
//
// scopes, audience and resource are the ceilings the minted token permits its holder to grant onward to the client it
// creates or manages; they are recorded as the requester's own granted scopes, audience and resource -
// CheckGrantableScopes, CheckGrantableAudience and CheckGrantableResource read them back from there - alongside the
// endpoint audience every such token carries.
func newClientRegistrationToken(ctx context.Context, strategy ClientRegistrationTokenStrategy, store Storage, config any, client oauth2.Client, session *oauth2.DefaultSession, audience string, lifespan time.Duration, scopes, ceilingAudience, ceilingResource oauth2.Arguments) (tokenString string, err error) {
	if lifespan <= 0 {
		lifespan = NonExpiringTokenLifespan
	}

	session.SetExpiresAt(oauth2.AccessToken, oauth2.GetClock(ctx, config).NowUTC().Add(lifespan))

	requester := oauth2.NewRequest()
	requester.ID = uuid.New().String()
	requester.Session = session

	// NewRequest supplies a non-nil default client which is kept when the caller supplies none: Requester.GetClient is
	// assumed non-nil elsewhere in this module.
	if client != nil {
		requester.Client = client
	}

	// ASVS v5.0.0-9.2.4: The audience of a token restricts where it is used. A registration access token names the URL
	// of a single client.
	requester.GrantAudience(audience)

	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	for _, aud := range ceilingAudience {
		requester.GrantAudience(aud)
	}

	for _, resource := range ceilingResource {
		requester.GrantResource(resource)
	}

	var signature string

	if tokenString, signature, err = strategy.GenerateClientRegistrationToken(ctx, requester); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = store.CreateClientRegistrationTokenSession(ctx, signature, requester); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return tokenString, nil
}
