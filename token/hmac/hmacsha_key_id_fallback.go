// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import (
	"context"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
)

// HMACKeyIDFallbackStrategy is responsible for generating and validating challenges for the transition from
// HMACStrategy to HMACKeyIDStrategy. It generates as HMACKeyIDStrategy does, and it accepts what either strategy
// generated with the same configuration:
//
//   - A token which is not valid as one of HMACKeyIDStrategy, either because it is malformed for that strategy or
//     because its signature does not match, which includes one naming a key that is not configured, is validated as
//     one of HMACStrategy, against the global secret key and then each rotated key in turn.
//   - GenerateFallbackHMACForString returns the HMAC of a string as HMACStrategy computes it, for a value which is
//     looked up by its HMAC rather than validated, such as an RFC 8628 user code, to be found under either.
//
// Adopt it in place of HMACStrategy, and replace it with HMACKeyIDStrategy once everything HMACStrategy generated has
// expired. Neither replacement invalidates anything.
type HMACKeyIDFallbackStrategy struct {
	Config HMACStrategyConfigurator
}

// Generate generates a token and a matching signature or returns an error, as HMACKeyIDStrategy does.
func (c *HMACKeyIDFallbackStrategy) Generate(ctx context.Context) (token string, signature string, err error) {
	return c.strategy().Generate(ctx)
}

// GenerateWithAlgorithm generates a token and a matching signature with the key of the given algorithm or returns an
// error, as HMACKeyIDStrategy does.
func (c *HMACKeyIDFallbackStrategy) GenerateWithAlgorithm(ctx context.Context, algorithm string) (token string, signature string, err error) {
	return c.strategy().GenerateWithAlgorithm(ctx, algorithm)
}

// GenerateHMACForString returns the base64url encoded (no padding) HMAC of text, as HMACKeyIDStrategy does.
func (c *HMACKeyIDFallbackStrategy) GenerateHMACForString(ctx context.Context, text string) (string, error) {
	return c.strategy().GenerateHMACForString(ctx, text)
}

// GenerateFallbackHMACForString returns the base64url encoded (no padding) HMAC of text, as HMACStrategy does. It is
// the result of GenerateHMACForString for a key which has no algorithm and a secret of exactly 32 bytes.
func (c *HMACKeyIDFallbackStrategy) GenerateFallbackHMACForString(ctx context.Context, text string) (string, error) {
	return c.fallback().GenerateHMACForString(ctx, text)
}

// Validate validates a token and returns an error if the token is not valid for HMACKeyIDStrategy and not valid for
// HMACStrategy either. An error of HMACKeyIDStrategy which is neither the format nor the signature of the token is
// returned as it is.
func (c *HMACKeyIDFallbackStrategy) Validate(ctx context.Context, token string) (err error) {
	err = c.strategy().Validate(ctx, token)

	// ASVS v5.0.0-11.2.2: Keys and token formats can be replaced. A token of the previous strategy is still verified
	// while the new one signs. Any other error is returned and not retried.
	if errors.Is(err, oauth2.ErrInvalidTokenFormat) || errors.Is(err, oauth2.ErrTokenSignatureMismatch) {
		return c.fallback().Validate(ctx, token)
	}

	return err
}

// Signature returns the signature part of a token, or an empty string if the token does not consist of exactly two
// parts separated by a period. It is the same for the tokens of both strategies.
func (c *HMACKeyIDFallbackStrategy) Signature(token string) string {
	return c.strategy().Signature(token)
}

// KeyID returns the identifier of the key a token names, or an empty string if the token does not have the format of
// HMACKeyIDStrategy. The token is not validated.
func (c *HMACKeyIDFallbackStrategy) KeyID(token string) (id string) {
	return c.strategy().KeyID(token)
}

func (c *HMACKeyIDFallbackStrategy) strategy() *HMACKeyIDStrategy {
	return &HMACKeyIDStrategy{Config: c.Config}
}

func (c *HMACKeyIDFallbackStrategy) fallback() *HMACStrategy {
	return &HMACStrategy{Config: c.Config}
}
