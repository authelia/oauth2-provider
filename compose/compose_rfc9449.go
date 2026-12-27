// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc9449"
)

// DPoPAuthorizeFactory creates the RFC 9449 DPoP authorize endpoint binding handler, which records the 'dpop_jkt'
// parameter on the session.
//
// It is dispatched in the authorize binding phase, which runs ahead of every authorize endpoint handler, so its
// position in the factory list does not matter.
func DPoPAuthorizeFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &rfc9449.AuthorizeHandler{
		Config: config,
	}
}

// DPoPTokenFactory creates the RFC 9449 DPoP token endpoint handler and, when necessary, the default DPoP strategy.
// The handler is also the OpenID Connect CIBA backchannel authentication endpoint binding handler, which records the
// key of a DPoP proof or the 'dpop_jkt' parameter on the authentication request.
//
// It is dispatched in the token binding phase, which runs after every grant handler has restored its session and
// populated the response, so its position in the factory list does not matter, EXCEPT relative to
// OpenIDConnectKeyBindingFactory: when that factory is used, this one must precede it, see its doc comment.
func DPoPTokenFactory(config oauth2.Configurator, storage any, strategy any) any {
	c := config.(*oauth2.Config)

	if c.DPoPStrategy == nil {
		store, ok := storage.(rfc9449.Storage)
		if !ok {
			panic("oauth2: DPoPFactory requires either a preconfigured Config.DPoPStrategy or a storage implementing rfc9449.Storage, but neither was provided")
		}

		c.DPoPStrategy = rfc9449.NewDefaultStrategy(c, store)
	}

	// ASVS v5.0.0-11.2.3, v5.0.0-16.5.3: cryptography needs at least 128 bits of security, so a secret under 32 bytes
	// stops the provider from starting.
	if c.DPoPNonceStateless && len(c.GlobalSecret) < rfc9449.StatelessNonceSecretMinLength {
		panic(fmt.Sprintf("oauth2: DPoPFactory requires Config.GlobalSecret to be at least %d bytes when Config.DPoPNonceStateless is enabled, as the stateless nonce key is derived from it", rfc9449.StatelessNonceSecretMinLength))
	}

	return &rfc9449.Handler{
		Config:   c,
		Strategy: c.DPoPStrategy,
	}
}

// DPoPDeviceAuthorizeFactory creates the RFC 9449 DPoP device authorization endpoint binding handler, which records
// the 'dpop_jkt' parameter on the session.
//
// It is dispatched in the device authorization binding phase, which runs ahead of every device authorization endpoint
// handler, so its position in the factory list does not matter.
//
// It is part of ComposeAllEnabled. Without it a 'dpop_jkt' parameter in a device authorization request is ignored and
// the device code is not bound to the key.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-10
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.12
func DPoPDeviceAuthorizeFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &rfc9449.DeviceAuthorizeHandler{
		Config: config,
	}
}
