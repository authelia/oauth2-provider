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
	provider, ok := config.(GlobalSecretProvider)
	if !ok {
		return "", errorsx.WithStack(ErrServerError.WithDebug("The configuration provides no global secret to derive the client attestation challenge key from."))
	}

	var secret, key []byte

	if secret, err = provider.GetGlobalSecret(ctx); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if key, err = clientAttestationChallengeKey(secret); err != nil {
		return "", errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	raw := make([]byte, 1+clientAttestationChallengeTimeLength, clientAttestationChallengeLength)
	raw[0] = clientAttestationChallengeVersion
	binary.BigEndian.PutUint64(raw[1:], uint64(now.UnixNano()))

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

		if hmac.Equal(tag, clientAttestationChallengeMAC(key, payload)) {
			authentic = true

			break
		}
	}

	if !authentic {
		return false, nil
	}

	issued := time.Unix(0, int64(binary.BigEndian.Uint64(payload[1:]))) //nolint:gosec // Authenticated above.

	return !issued.After(now.Add(skew)) && !now.After(issued.Add(lifespan)), nil
}

func clientAttestationChallengeSecrets(ctx context.Context, config any) (secrets [][]byte, err error) {
	provider, ok := config.(GlobalSecretProvider)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The configuration provides no global secret to derive the client attestation challenge key from."))
	}

	var secret []byte

	if secret, err = provider.GetGlobalSecret(ctx); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if len(secret) < clientAttestationChallengeSecretLength {
		return nil, errorsx.WithStack(ErrServerError.WithDebugf("The global secret must be at least %d bytes to derive the client attestation challenge key but it is %d bytes.", clientAttestationChallengeSecretLength, len(secret)))
	}

	secrets = [][]byte{secret}

	if rotated, ok := config.(RotatedGlobalSecretsProvider); ok {
		var others [][]byte

		if others, err = rotated.GetRotatedGlobalSecrets(ctx); err != nil {
			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
		}

		secrets = append(secrets, others...)
	}

	return secrets, nil
}

func clientAttestationChallengeKey(secret []byte) (key []byte, err error) {
	if len(secret) < clientAttestationChallengeSecretLength {
		return nil, fmt.Errorf("the global secret must be at least %d bytes to derive the client attestation challenge key but it is %d bytes", clientAttestationChallengeSecretLength, len(secret))
	}

	return hkdf.Key(sha256.New, secret, nil, clientAttestationChallengeKeyInfo, clientAttestationChallengeKeyLength)
}

func clientAttestationChallengeMAC(key, payload []byte) []byte {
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
