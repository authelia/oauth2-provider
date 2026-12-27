// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
)

// OpenIDFederationClientKeysResolver is the optional interface of an OpenIDFederationClientResolver which resolves an
// entity again when a JWT has a 'kid' that the keys of its client do not have. Without it such a JWT is refused until
// the registration of the entity is made again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
type OpenIDFederationClientKeysResolver interface {
	// ResolveOpenIDFederationClientKeys returns the client of the registration of the Entity Identifier id which has
	// a key with the kid, after it resolved the entity again and replaced the registration. It is called for a Request
	// Object, a client assertion and a signed authentication request of a client which GetJSONWebKeys returns keys
	// for and which implements OpenIDFederationClient with OpenIDFederationRegistrationTypeAutomatic, when the keys
	// have none with the 'kid' of the JWT. It is not called for a JWT without a 'kid', nor for one which a key with
	// its 'kid' did not sign. The context has the Trust Chain hints of the request, as for
	// ResolveOpenIDFederationClient.
	//
	// The JWT is validated once more with the keys of the client which is returned, and that client is the one of
	// the request from then on: what was checked for the former client before the JWT was validated is checked for it
	// again. The requirements of ResolveOpenIDFederationClient apply to it. With an error, and
	// with a client which does not have the key, the request is answered as without this interface, and the error is
	// not part of the answer.
	//
	// Anyone can send a JWT with any 'kid' for a known client, so an implementation bounds how often it resolves an
	// entity for this.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	ResolveOpenIDFederationClientKeys(ctx context.Context, id, kid string) (client Client, err error)
}

func decodeOpenIDFederationClientJWT[C Client](ctx context.Context, config any, client C, decode func(client C) (token *jwt.Token, err error)) (token *jwt.Token, used C, replaced bool, err error) {
	if token, err = decode(client); err == nil {
		return token, client, false, nil
	}

	resolved, ok := resolveOpenIDFederationClientKeys(ctx, config, client, token, err)
	if !ok {
		return token, client, false, err
	}

	if used, ok = resolved.(C); !ok {
		return token, client, false, err
	}

	token, err = decode(used)

	return token, used, true, err
}

func resolveOpenIDFederationClientKeys(ctx context.Context, config any, client Client, token *jwt.Token, cause error) (resolved Client, ok bool) {
	if !isOpenIDFederationUnknownKey(client, token, cause) || !isOpenIDFederationAutomaticRegistrationEnabled(ctx, config) {
		return nil, false
	}

	provider, ok := config.(OpenIDFederationConfigProvider)
	if !ok {
		return nil, false
	}

	resolver, ok := provider.GetOpenIDFederationClientResolver(ctx).(OpenIDFederationClientKeysResolver)
	if !ok {
		return nil, false
	}

	id := client.GetID()

	var err error

	if resolved, err = resolver.ResolveOpenIDFederationClientKeys(ctx, id, token.KeyID); err != nil || reflection.IsNil(resolved) {
		return nil, false
	}

	// ASVS v5.0.0-9.1.3: Keys must come from a trusted source. The client which was resolved again must be the same
	// client.
	if checkOpenIDFederationClient(resolved, id) != nil || !isOpenIDFederationAutomaticClient(resolved) {
		return nil, false
	}

	// ASVS v5.0.0-9.1.3: Keys must come from a trusted source. The key must be one the federation resolved for the
	// client.
	if keys := openIDFederationClientKeys(resolved); keys == nil || len(keys.Key(token.KeyID)) == 0 {
		return nil, false
	}

	return resolved, true
}

func isOpenIDFederationUnknownKey(client Client, token *jwt.Token, cause error) (unknown bool) {
	if token == nil || token.KeyID == "" || !isOpenIDFederationAutomaticClient(client) {
		return false
	}

	// A key which is found and did not sign the JWT is not looked up again.
	verr, ok := errors.AsType[*jwt.ValidationError](cause)
	if !ok || verr.Inner == nil {
		return false
	}

	// ASVS v5.0.0-9.1.3, v5.0.0-2.4.1: Costly work must be bounded. Only an unknown key is resolved again, never one
	// which did not verify the signature.
	if _, ok = errors.AsType[*jwt.JWKLookupError](verr.Inner); !ok {
		return false
	}

	// The 'jwks_uri' of a client is fetched again by the lookup of the key.
	keys := openIDFederationClientKeys(client)

	return keys != nil && len(keys.Key(token.KeyID)) == 0
}

func openIDFederationClientKeys(client Client) (keys *jose.JSONWebKeySet) {
	if holder, ok := client.(interface{ GetJSONWebKeys() *jose.JSONWebKeySet }); ok {
		return holder.GetJSONWebKeys()
	}

	return nil
}
