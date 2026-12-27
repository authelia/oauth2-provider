// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

func (s *DefaultStrategy) newStatelessNonce(ctx context.Context, now time.Time) (nonce string, err error) {
	var secret []byte

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	var key []byte

	if key, err = statelessNonceKey(secret); err != nil {
		return "", errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	raw := make([]byte, 1+statelessNonceTimeLength, statelessNonceLength)
	raw[0] = statelessNonceVersion
	binary.BigEndian.PutUint64(raw[1:], uint64(now.UnixNano()))

	return base64.RawURLEncoding.EncodeToString(append(raw, statelessNonceMAC(key, raw)...)), nil
}

func (s *DefaultStrategy) validateStatelessNonce(ctx context.Context, nonce string, now time.Time) (err error) {
	config := s.Config.GetCredentialIssuerConfig(ctx)
	if config == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer is not configured."))
	}

	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	// ASVS v5.0.0-2.2.1: input must be validated against the expected structure, so only the exact length and version
	// are accepted.
	if err != nil || len(raw) != statelessNonceLength || raw[0] != statelessNonceVersion {
		return errorsx.WithStack(oauth2.ErrInvalidNonce)
	}

	var (
		secret  []byte
		rotated [][]byte
	)

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if rotated, err = oauth2.GetRotatedGlobalSecrets(ctx, s.Config); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	payload, tag := raw[:1+statelessNonceTimeLength], raw[1+statelessNonceTimeLength:]

	// ASVS v5.0.0-9.1.1: a self-contained token must be validated by its MAC before its content is trusted.
	if !statelessNonceAuthentic(payload, tag, append([][]byte{secret}, rotated...)) {
		return errorsx.WithStack(oauth2.ErrInvalidNonce)
	}

	issued := time.Unix(0, int64(binary.BigEndian.Uint64(payload[1:]))) //nolint:gosec // Authenticated above.

	lifespan := config.NonceLifespan
	if lifespan <= 0 {
		lifespan = defaultNonceLifespan
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period.
	if issued.After(now.Add(s.clockSkew(ctx))) || now.After(issued.Add(lifespan)) {
		return errorsx.WithStack(oauth2.ErrInvalidNonce)
	}

	return nil
}

// clockSkew returns the DPoP clock skew, the skew allowed between the clocks of the servers sharing the global secret.
func (s *DefaultStrategy) clockSkew(ctx context.Context) time.Duration {
	return s.Config.GetDPoPClockSkew(ctx)
}

func statelessNonceAuthentic(payload, tag []byte, secrets [][]byte) bool {
	for _, secret := range secrets {
		key, err := statelessNonceKey(secret)
		if err != nil {
			continue
		}

		// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant time.
		if hmac.Equal(tag, statelessNonceMAC(key, payload)) {
			return true
		}
	}

	return false
}

func statelessNonceKey(secret []byte) (key []byte, err error) {
	return deriveKey(secret, statelessNonceKeyInfo)
}

// deriveKey derives the key for the purpose named by info from a global secret.
func deriveKey(secret []byte, info string) (key []byte, err error) {
	// ASVS v5.0.0-11.2.3: a cryptographic primitive must have at least 128 bits of security, so a global secret of less
	// than 32 bytes is refused.
	if len(secret) < statelessNonceSecretMinLength {
		return nil, fmt.Errorf("the global secret must be at least %d bytes to derive the openid4vci keys but it is %d bytes", statelessNonceSecretMinLength, len(secret))
	}

	// ASVS v5.0.0-11.4.1: only approved hash functions may be used for a KDF, which HKDF with SHA-256 is.
	return hkdf.Key(sha256.New, secret, nil, info, statelessNonceKeyLength)
}

func statelessNonceMAC(key, payload []byte) []byte {
	// ASVS v5.0.0-11.4.1: only approved hash functions may be used for an HMAC, which SHA-256 is.
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)

	return mac.Sum(nil)
}
