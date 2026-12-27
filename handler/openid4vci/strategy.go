// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultStrategy is the default oauth2.CredentialIssuerStrategy. Its 'c_nonce' values are stateless: each carries the
// time it was issued and an HMAC under a key derived from the global secret, so the unauthenticated Nonce Endpoint
// writes nothing to storage. Rotated global secrets are accepted. A 'c_nonce' is valid from the DPoP clock skew before
// it was issued until the Credential Issuer nonce lifespan after. Each Credential Offer handle is random bytes and an
// HMAC of them under a key derived separately from the global secret; the HMAC is the signature stored. A 'tx_code'
// signature is an HMAC of the 'tx_code' and the signature of its pre-authorized code under a third derived key.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7
type DefaultStrategy struct {
	Config interface {
		oauth2.CredentialIssuerConfigProvider
		oauth2.GlobalSecretKeyProvider
		oauth2.ClockProvider
		oauth2.IssuerProvider
		oauth2.DPoPClockSkewProvider
		oauth2.JWTClockSkewProvider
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

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	var key []byte

	if key, err = deriveKey(secret, credentialOfferHandleKeyInfo); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	raw := make([]byte, credentialOfferHandleRandomLength, credentialOfferHandleLength)

	// ASVS v5.0.0-11.5.1: a code needs at least 128 bits of entropy from a CSPRNG; the handle has 256.
	if _, err = rand.Read(raw); err != nil {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	tag := statelessNonceMAC(key, raw)

	return base64.RawURLEncoding.EncodeToString(append(raw, tag...)), base64.RawURLEncoding.EncodeToString(tag), nil
}

// CredentialOfferHandleSignature implements oauth2.CredentialIssuerStrategy. Rotated global secrets are accepted.
func (s *DefaultStrategy) CredentialOfferHandleSignature(ctx context.Context, value string) (signature string, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	// ASVS v5.0.0-2.2.1: input must be validated against the expected structure, so only the exact length is accepted.
	if err != nil || len(raw) != credentialOfferHandleLength {
		return "", errorsx.WithStack(oauth2.ErrNotFound)
	}

	var (
		secret  []byte
		rotated [][]byte
	)

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if rotated, err = oauth2.GetRotatedGlobalSecrets(ctx, s.Config); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	payload, tag := raw[:credentialOfferHandleRandomLength], raw[credentialOfferHandleRandomLength:]

	for _, candidate := range append([][]byte{secret}, rotated...) {
		key, errKey := deriveKey(candidate, credentialOfferHandleKeyInfo)
		if errKey != nil {
			continue
		}

		// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant time.
		if hmac.Equal(tag, statelessNonceMAC(key, payload)) {
			return base64.RawURLEncoding.EncodeToString(tag), nil
		}
	}

	return "", errorsx.WithStack(oauth2.ErrNotFound)
}

// CredentialOfferTxCodeSignatures implements oauth2.CredentialOfferTxCodeStrategy. The signature under the global
// secret is first, followed by one under each rotated global secret.
func (s *DefaultStrategy) CredentialOfferTxCodeSignatures(ctx context.Context, code, txCode string) (signatures []string, err error) {
	var (
		secret  []byte
		rotated [][]byte
	)

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if rotated, err = oauth2.GetRotatedGlobalSecrets(ctx, s.Config); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-6.6.2: an out-of-band code must be bound to its request, so the MAC of a tx_code also covers its
	// pre-authorized code.
	payload := binary.BigEndian.AppendUint32(nil, uint32(len(code))) //nolint:gosec // G115: a signature is far shorter than 4 GiB.
	payload = append(append(payload, code...), txCode...)

	for i, candidate := range append([][]byte{secret}, rotated...) {
		key, errKey := deriveKey(candidate, credentialOfferTxCodeKeyInfo)
		if errKey != nil {
			if i == 0 {
				return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(errKey).WithDebugError(errKey))
			}

			continue
		}

		signatures = append(signatures, base64.RawURLEncoding.EncodeToString(statelessNonceMAC(key, payload)))
	}

	return signatures, nil
}
