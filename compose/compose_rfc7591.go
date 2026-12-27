// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
)

// RFC7591ClientRegistrationFactory creates the OAuth 2.0 Dynamic Client Registration (RFC 7591) endpoint handler.
func RFC7591ClientRegistrationFactory(config oauth2.Configurator, storage any, strategy any) any {
	mustClientRegistrationSecret(context.Background(), config)

	return &rfc7591.ClientRegistrationHandler{
		Store:    storage.(rfc7591.Storage),
		Strategy: mustClientRegistrationTokenStrategy(strategy),
		Config:   config,
	}
}

// RFC7592ClientConfigurationFactory creates the OAuth 2.0 Dynamic Client Registration Management (RFC 7592) endpoint
// handler.
func RFC7592ClientConfigurationFactory(config oauth2.Configurator, storage any, strategy any) any {
	mustClientRegistrationSecret(context.Background(), config)

	return &rfc7591.ClientConfigurationHandler{
		Store:    storage.(rfc7591.Storage),
		Strategy: mustClientRegistrationTokenStrategy(strategy),
		Config:   config,
	}
}

// RFC7591ClientRegistrationTokenIntrospectionFactory creates the token introspection handler for RFC 7591 / RFC 7592
// client registration tokens. It is opt-in by composition: it is not part of ComposeAllEnabled, so a deployment
// that wants registration tokens visible at the introspection endpoint must compose it explicitly.
func RFC7591ClientRegistrationTokenIntrospectionFactory(config oauth2.Configurator, storage any, strategy any) any {
	mustClientRegistrationSecret(context.Background(), config)

	return &rfc7591.ClientRegistrationTokenIntrospector{
		Store:    storage.(rfc7591.Storage),
		Strategy: mustClientRegistrationTokenStrategy(strategy),
		Config:   config,
	}
}

// mustClientRegistrationSecret panics when no client registration token secret of sufficient length is configured,
// or when that secret is identical to the global secret, so a misconfiguration fails at compose time.
//
// Every call site passes [context.Background](), so the secret getters run with no deadline and no cancellation.
func mustClientRegistrationSecret(ctx context.Context, config oauth2.Configurator) {
	secret, err := getClientRegistrationSecret(ctx, config)

	// Unreachable with the in-tree Config, which always returns a nil error; a third-party
	// RFC7591ClientRegistrationConfigProvider may have a getter that can fail.
	if err != nil {
		panic(fmt.Errorf("the RFC 7591 client registration handlers require a client registration token secret but reading it returned an error: %w", err))
	}

	// ASVS v5.0.0-11.2.3, v5.0.0-16.5.3: cryptography needs at least 128 bits of security, so a secret under 32 bytes
	// stops the provider from starting.
	if len(secret) < minimumClientRegistrationSecretLength {
		panic(fmt.Errorf("the RFC 7591 client registration handlers require Config.RFC7591ClientRegistrationGlobalSecret to be set to at least %d bytes, which is deliberately separate from the global secret because client management tokens never expire", minimumClientRegistrationSecretLength))
	}

	global, err := oauth2.GetGlobalSecret(ctx, config)

	// Same unreachable-in-tree, kept-for-third-parties reasoning as above: Config.GetGlobalSecret also always
	// returns a nil error.
	if err != nil {
		panic(fmt.Errorf("the RFC 7591 client registration handlers require the global secret, to confirm it differs from the client registration token secret, but reading it returned an error: %w", err))
	}

	// The client registration secret must differ from the current global secret, which rotates routinely while client
	// management tokens never expire. RotatedGlobalSecretKeys is deliberately not checked.
	// ASVS v5.0.0-13.3.4: secrets must be rotated, so the one for tokens which never expire has to differ from the
	// global secret which rotates.
	if bytes.Equal(secret, global) {
		panic(errors.New("the RFC 7591 client registration handlers require Config.RFC7591ClientRegistrationGlobalSecret to differ from Config.GlobalSecret: reusing the global secret defeats the separation this field exists for, because the global secret is expected to rotate routinely while client management tokens never expire, so the first global secret rotation would silently and permanently lock every registered client out of its own registration"))
	}
}

func getClientRegistrationSecret(ctx context.Context, config oauth2.RFC7591ClientRegistrationTokenSecretKeyProvider) (secret []byte, err error) {
	key, err := config.GetRFC7591ClientRegistrationGlobalSecretKey(ctx, "")
	if err != nil || key == nil {
		return nil, err
	}

	return key.Secret, nil
}
