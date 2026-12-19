// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultStrategy is the default oauth2.CredentialIssuerStrategy. Its 'c_nonce' values are stateless: each carries the
// time it was issued and an HMAC under a key derived from the global secret, so the unauthenticated Nonce Endpoint
// writes nothing to storage. Rotated global secrets are accepted. A 'c_nonce' is valid from the DPoP clock skew before
// it was issued until the Credential Issuer nonce lifespan after. Each Credential Offer handle is random bytes and an
// HMAC of them under a key derived separately from the global secret; the HMAC is the signature stored.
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

// NewCredentialOfferHandle implements oauth2.CredentialIssuerStrategy.
func (s *DefaultStrategy) NewCredentialOfferHandle(ctx context.Context) (value, signature string, err error) {
	var secret []byte

	if secret, err = s.Config.GetGlobalSecret(ctx); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	var key []byte

	if key, err = deriveKey(secret, credentialOfferHandleKeyInfo); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	raw := make([]byte, credentialOfferHandleRandomLength, credentialOfferHandleLength)

	if _, err = rand.Read(raw); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	tag := statelessNonceMAC(key, raw)

	return base64.RawURLEncoding.EncodeToString(append(raw, tag...)), base64.RawURLEncoding.EncodeToString(tag), nil
}

// CredentialOfferHandleSignature implements oauth2.CredentialIssuerStrategy. Rotated global secrets are accepted.
func (s *DefaultStrategy) CredentialOfferHandleSignature(ctx context.Context, value string) (signature string, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != credentialOfferHandleLength {
		return "", errorsx.WithStack(oauth2.ErrNotFound)
	}

	var (
		secret  []byte
		rotated [][]byte
	)

	if secret, err = s.Config.GetGlobalSecret(ctx); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if rotated, err = s.Config.GetRotatedGlobalSecrets(ctx); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	payload, tag := raw[:credentialOfferHandleRandomLength], raw[credentialOfferHandleRandomLength:]

	for _, candidate := range append([][]byte{secret}, rotated...) {
		key, errKey := deriveKey(candidate, credentialOfferHandleKeyInfo)
		if errKey != nil {
			continue
		}

		if hmac.Equal(tag, statelessNonceMAC(key, payload)) {
			return base64.RawURLEncoding.EncodeToString(tag), nil
		}
	}

	return "", errorsx.WithStack(oauth2.ErrNotFound)
}
