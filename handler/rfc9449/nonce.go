// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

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
	_, err = s.statelessNonceExpiry(ctx, nonce, now)

	return err
}

func (s *DefaultStrategy) statelessNonceExpiry(ctx context.Context, nonce string, now time.Time) (expiry time.Time, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(raw) != statelessNonceLength || raw[0] != statelessNonceVersion {
		return time.Time{}, errorsx.WithStack(oauth2.ErrUseDPoPNonce.WithHint("The DPoP proof 'nonce' claim is invalid or expired."))
	}

	var (
		secret  []byte
		rotated [][]byte
	)

	if secret, err = oauth2.GetGlobalSecret(ctx, s.Config); err != nil {
		return time.Time{}, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if rotated, err = oauth2.GetRotatedGlobalSecrets(ctx, s.Config); err != nil {
		return time.Time{}, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	payload, tag := raw[:1+statelessNonceTimeLength], raw[1+statelessNonceTimeLength:]

	// ASVS v5.0.0-9.1.1: a self-contained value must be authenticated before its contents are accepted, so the MAC of
	// the nonce is verified before its time is read.
	if !statelessNonceAuthentic(payload, tag, append([][]byte{secret}, rotated...)) {
		return time.Time{}, errorsx.WithStack(oauth2.ErrUseDPoPNonce.WithHint("The DPoP proof 'nonce' claim is invalid or expired."))
	}

	issued := time.Unix(0, int64(binary.BigEndian.Uint64(payload[1:]))) //nolint:gosec // Authenticated above.

	expiry = issued.Add(s.Config.GetDPoPNonceLifespan(ctx))

	// The nonce was issued by this or a sibling server, so the skew allowed is between server clocks.
	// ASVS v5.0.0-9.2.1: a self-contained value is only valid within its validity period, so an expired or future nonce
	// is refused.
	if issued.After(now.Add(s.Config.GetDPoPClockSkew(ctx))) || now.After(expiry) {
		return time.Time{}, errorsx.WithStack(oauth2.ErrUseDPoPNonce.WithHint("The DPoP proof 'nonce' claim is invalid or expired."))
	}

	return expiry, nil
}

func statelessNonceAuthentic(payload, tag []byte, secrets [][]byte) bool {
	for _, secret := range secrets {
		key, err := statelessNonceKey(secret)
		if err != nil {
			continue
		}

		// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant-time, as hmac.Equal is.
		if hmac.Equal(tag, statelessNonceMAC(key, payload)) {
			return true
		}
	}

	return false
}

func statelessNonceKey(secret []byte) (key []byte, err error) {
	// ASVS v5.0.0-11.2.3: cryptography needs at least 128 bits of security, so a secret shorter than 32 bytes is
	// refused.
	if len(secret) < StatelessNonceSecretMinLength {
		return nil, fmt.Errorf("the global secret must be at least %d bytes to derive the stateless DPoP nonce key but it is %d bytes", StatelessNonceSecretMinLength, len(secret))
	}

	return hkdf.Key(sha256.New, secret, nil, statelessNonceKeyInfo, statelessNonceKeyLength)
}

func statelessNonceMAC(key, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)

	return mac.Sum(nil)
}
