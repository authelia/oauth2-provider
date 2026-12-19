// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"

	"authelia.com/provider/oauth2"
)

// DefaultStrategy is the default oauth2.CredentialIssuerStrategy. Its 'c_nonce' values are stateless: each carries the
// time it was issued and an HMAC under a key derived from the global secret, so the unauthenticated Nonce Endpoint
// writes nothing to storage. Rotated global secrets are accepted. A 'c_nonce' is valid from the DPoP clock skew before
// it was issued until the Credential Issuer nonce lifespan after.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7
type DefaultStrategy struct {
	Config interface {
		oauth2.CredentialIssuerConfigProvider
		oauth2.GlobalSecretProvider
		oauth2.RotatedGlobalSecretsProvider
		oauth2.ClockProvider
		oauth2.IssuerProvider
		oauth2.DPoPClockSkewProvider
	}
}

// NewCredentialNonce implements oauth2.CredentialIssuerStrategy.
func (s *DefaultStrategy) NewCredentialNonce(ctx context.Context) (nonce string, err error) {
	return s.newStatelessNonce(ctx, oauth2.GetClock(ctx, s.Config).NowUTC())
}

// ValidateCredentialNonce implements oauth2.CredentialIssuerStrategy.
func (s *DefaultStrategy) ValidateCredentialNonce(ctx context.Context, nonce string) (err error) {
	return s.validateStatelessNonce(ctx, nonce, oauth2.GetClock(ctx, s.Config).NowUTC())
}
