// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"authelia.com/provider/oauth2/x/errorsx"
)

// newClientAttestationChallenge returns a stateless challenge carrying the time at the server, authenticated with a
// key derived from the global secret. Attestation-Based Client Authentication draft 12 Section 6 and Section 12.1.
func newClientAttestationChallenge(ctx context.Context, config any, now time.Time) (challenge string, err error) {
	provider, ok := config.(GlobalSecretKeyProvider)
	if !ok {
		return "", errorsx.WithStack(ErrServerError.WithDebug("The configuration provides no global secret to derive the client attestation challenge key from."))
	}

	var secret, key []byte

	if secret, err = GetGlobalSecret(ctx, provider); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if key, err = clientAttestationChallengeKey(secret); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	raw := make([]byte, 1+clientAttestationChallengeTimeLength, clientAttestationChallengeLength)
	raw[0] = clientAttestationChallengeVersion
	binary.BigEndian.PutUint64(raw[1:], uint64(now.UnixNano()))

	// ASVS v5.0.0-6.7.2: The challenge has a 256-bit MAC over a nanosecond timestamp, so it is longer than 64 bits and
	// can not be guessed.
	return base64.RawURLEncoding.EncodeToString(append(raw, clientAttestationChallengeMAC(key, raw)...)), nil
}

// validClientAttestationChallenge reports whether challenge was issued by the server, under the global secret or a
// rotated one, no more than lifespan before now and no later than skew after it. Attestation-Based Client
// Authentication draft 12 Section 7.2 (5) and (6).
func validClientAttestationChallenge(ctx context.Context, config any, challenge string, now time.Time, lifespan, skew time.Duration) (valid bool, err error) {
	secrets, err := clientAttestationChallengeSecrets(ctx, config)
	if err != nil {
		return false, err
	}

	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(raw) != clientAttestationChallengeLength || raw[0] != clientAttestationChallengeVersion {
		return false, nil
	}

	payload, tag := raw[:1+clientAttestationChallengeTimeLength], raw[1+clientAttestationChallengeTimeLength:]

	authentic := false

	for _, secret := range secrets {
		key, err := clientAttestationChallengeKey(secret)
		if err != nil {
			continue
		}

		// ASVS v5.0.0-9.1.1, v5.0.0-11.2.4: The MAC of the challenge is verified in constant time.
		if hmac.Equal(tag, clientAttestationChallengeMAC(key, payload)) {
			authentic = true

			break
		}
	}

	if !authentic {
		return false, nil
	}

	issued := time.Unix(0, int64(binary.BigEndian.Uint64(payload[1:]))) //nolint:gosec // Authenticated above.

	// ASVS v5.0.0-9.2.1: A challenge is only accepted within its lifetime.
	return !issued.After(now.Add(skew)) && !now.After(issued.Add(lifespan)), nil
}

func clientAttestationChallengeSecrets(ctx context.Context, config any) (secrets [][]byte, err error) {
	provider, ok := config.(GlobalSecretKeyProvider)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The configuration provides no global secret to derive the client attestation challenge key from."))
	}

	var secret []byte

	if secret, err = GetGlobalSecret(ctx, provider); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-11.2.3: The secret must be long enough for at least 128 bits of security.
	if len(secret) < clientAttestationChallengeSecretLength {
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The global secret must be at least %d bytes to derive the client attestation challenge key but it is %d bytes.", clientAttestationChallengeSecretLength, len(secret)))
	}

	var others [][]byte

	if others, err = GetRotatedGlobalSecrets(ctx, provider); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	secrets = make([][]byte, 0, 1+len(others))
	secrets = append(secrets, secret)
	// ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: Rotated secrets are accepted too, so the secret can be replaced without
	// refusing live challenges.
	secrets = append(secrets, others...)

	return secrets, nil
}

func clientAttestationChallengeKey(secret []byte) (key []byte, err error) {
	// ASVS v5.0.0-11.2.3: The secret must be long enough for at least 128 bits of security.
	if len(secret) < clientAttestationChallengeSecretLength {
		return nil, fmt.Errorf("the global secret must be at least %d bytes to derive the client attestation challenge key but it is %d bytes", clientAttestationChallengeSecretLength, len(secret))
	}

	// ASVS v5.0.0-11.4.1: The key is derived with HKDF-SHA-256 for this purpose only, so the global secret is not used
	// directly.
	return hkdf.Key(sha256.New, secret, nil, clientAttestationChallengeKeyInfo, clientAttestationChallengeKeyLength)
}

func clientAttestationChallengeMAC(key, payload []byte) []byte {
	// ASVS v5.0.0-11.4.1: The MAC is HMAC-SHA-256.
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)

	return mac.Sum(nil)
}

// errUseAttestationChallenge returns ErrUseAttestationChallenge carrying a fresh challenge, or a server error when no
// challenge can be issued. Attestation-Based Client Authentication draft 12 Section 6.1.
func errUseAttestationChallenge(ctx context.Context, config any, now time.Time, debug string) error {
	challenge, err := newClientAttestationChallenge(ctx, config, now)
	if err != nil {
		return err
	}

	return errorsx.WithStack(ErrUseAttestationChallenge.WithDebug(debug).withAttestationChallenge(challenge))
}
