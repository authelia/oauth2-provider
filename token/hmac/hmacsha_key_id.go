// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"hash"
	"strings"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// HMACKeyIDStrategy is responsible for generating and validating challenges, as HMACStrategy is, but embeds the
// identifier of the signing key in each token. A token has the form:
//
//	<key id>_<base64url entropy>.<base64url signature>
//
// To validate a token the key it names is looked up and the signature is verified with that key alone, where
// HMACStrategy tries the global secret and then every rotated secret in turn. The signature is computed over the key
// identifier as well as the entropy, so a token is only valid under the identifier it was issued with.
//
// A token is signed with the key the configuration provides for an algorithm, which is the one asked for with
// GenerateWithAlgorithm and otherwise the one the configuration has as its default. It is an error for there to be no
// key for the algorithm. A key with the algorithm HS256, HS384 or HS512 is used with SHA-256, SHA-384 or SHA-512, and
// one with no algorithm, which is only signed with when no algorithm is configured or asked for, with the configured
// hash function, which is SHA-512/256 by default. A token is verified with the algorithm of the key it names, so keys
// of different algorithms may be configured together.
//
// The whole secret of a key is the HMAC key, where HMACStrategy uses its first 32 bytes, so a longer secret is not
// truncated. The secret must be at least as long as the output of the hash function, as RFC 2104 Section 3 and RFC
// 7518 Section 3.2 ask, and never less than 32 bytes: 32 bytes for HS256 and SHA-512/256, 48 bytes for HS384 and 64
// bytes for HS512.
//
// The tokens of HMACStrategy are not valid for this strategy unless Fallback is set, and its tokens are never valid for
// HMACStrategy.
type HMACKeyIDStrategy struct {
	Config HMACStrategyConfigurator

	// Fallback, when set, validates a token which is malformed for this strategy or whose signature does not match,
	// which includes one naming a key that is not configured. Set it to a HMACStrategy with the same Config to keep
	// accepting the tokens issued before this strategy was adopted, and unset it once those have expired.
	Fallback *HMACStrategy
}

// Generate generates a token and a matching signature or returns an error, as GenerateWithAlgorithm does for the
// configured algorithm.
func (c *HMACKeyIDStrategy) Generate(ctx context.Context) (token string, signature string, err error) {
	return c.GenerateWithAlgorithm(ctx, "")
}

// GenerateWithAlgorithm generates a token and a matching signature with the key of the given algorithm, which is one
// of HS256, HS384 and HS512, or of the configured algorithm when it is empty. It returns an error when there is no key
// for the algorithm.
// This method implements rfc6819 Section 5.1.4.2.2: Use High Entropy for Secrets.
func (c *HMACKeyIDStrategy) GenerateWithAlgorithm(ctx context.Context, algorithm string) (token string, signature string, err error) {
	id, signingKey, hasher, err := c.globalSigningKey(ctx, algorithm)
	if err != nil {
		return "", "", err
	}

	entropy := max(c.Config.GetTokenEntropy(ctx), minimumEntropy)

	// The token value should be at least 128 bits long and constructed from a cryptographically strong random
	// sequence.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-10.10
	tokenKey, err := RandomBytes(entropy)
	if err != nil {
		return "", "", errorsx.WithStack(err)
	}

	signature = b64.EncodeToString(generateKeyIDHMAC(hasher, id, tokenKey, signingKey))

	return id + keyIDSeparator + b64.EncodeToString(tokenKey) + "." + signature, signature, nil
}

// GenerateHMACForString returns the base64url encoded (no padding) HMAC of text, computed with the global secret key of
// the configured algorithm. The result does not name the key, so it only matches one computed with the same key.
func (c *HMACKeyIDStrategy) GenerateHMACForString(ctx context.Context, text string) (string, error) {
	_, signingKey, hasher, err := c.globalSigningKey(ctx, "")
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(generateHMAC(hasher, []byte(text), signingKey)), nil
}

// Validate validates a token and returns an error if the token is not valid. A token which names a key that is not
// configured is answered as a signature mismatch. A token this strategy refuses as malformed or for its signature is
// validated by Fallback instead when it is set.
func (c *HMACKeyIDStrategy) Validate(ctx context.Context, token string) (err error) {
	err = c.validate(ctx, token)

	if c.Fallback != nil && (errors.Is(err, oauth2.ErrInvalidTokenFormat) || errors.Is(err, oauth2.ErrTokenSignatureMismatch)) {
		return c.Fallback.Validate(ctx, token)
	}

	return err
}

func (c *HMACKeyIDStrategy) validate(ctx context.Context, token string) (err error) {
	id, tokenKey, tokenSignature, ok := splitKeyIDToken(token)
	if !ok {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat)
	}

	decodedTokenSignature, err := b64.DecodeString(tokenSignature)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithWrap(err).WithDebugError(err))
	}

	decodedTokenKey, err := b64.DecodeString(tokenKey)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithWrap(err).WithDebugError(err))
	}

	key, err := c.Config.GetGlobalSecretKeyByID(ctx, id)
	if err != nil {
		return err
	}

	if key == nil {
		return errorsx.WithStack(oauth2.ErrTokenSignatureMismatch)
	}

	if key.ID != id {
		return errors.Errorf("the secret key for signing HMAC with the identifier '%s' was requested, but the one with the identifier '%s' was provided", id, key.ID)
	}

	hasher, err := c.keyHasher(ctx, key)
	if err != nil {
		return err
	}

	if !hmac.Equal(generateKeyIDHMAC(hasher, id, decodedTokenKey, key.Secret), decodedTokenSignature) {
		return errorsx.WithStack(oauth2.ErrTokenSignatureMismatch)
	}

	return nil
}

// Signature returns the signature part of a token, or an empty string if the token does not consist of exactly two
// parts separated by a period.
func (c *HMACKeyIDStrategy) Signature(token string) string {
	split := strings.SplitN(token, ".", 3)

	if len(split) != 2 {
		return ""
	}

	return split[1]
}

// KeyID returns the identifier of the key a token names, or an empty string if the token does not have the format of
// this strategy. The token is not validated.
func (c *HMACKeyIDStrategy) KeyID(token string) (id string) {
	id, _, _, _ = splitKeyIDToken(token)

	return id
}

// globalSigningKey returns the key to sign with for the given algorithm, or for the configured one when it is empty.
func (c *HMACKeyIDStrategy) globalSigningKey(ctx context.Context, algorithm string) (id string, secret []byte, hasher func() hash.Hash, err error) {
	if algorithm == "" {
		algorithm = c.Config.GetHMACAlgorithm(ctx)
	}

	key, err := c.Config.GetGlobalSecretKey(ctx, algorithm)
	if err != nil {
		return "", nil, nil, err
	}

	switch {
	case key == nil && algorithm == "":
		return "", nil, nil, errors.New("a secret key for signing HMAC is expected to be defined, but none was")
	case key == nil:
		return "", nil, nil, errors.Errorf("a secret key for signing %s is expected to be defined, but none was", algorithm)
	case algorithm != "" && key.Algorithm != algorithm:
		return "", nil, nil, errors.Errorf("a secret key for signing %s is expected, but the one provided with the identifier '%s' has the algorithm '%s'", algorithm, key.ID, key.Algorithm)
	}

	if !IsValidKeyID(key.ID) {
		return "", nil, nil, errors.Errorf("the identifier of the secret key for signing HMAC is expected to be %d to %d of the characters A-Z, a-z, 0-9 and '-', got '%s'", minimumKeyIDLength, maximumKeyIDLength, key.ID)
	}

	if hasher, err = c.keyHasher(ctx, key); err != nil {
		return "", nil, nil, err
	}

	return key.ID, key.Secret, hasher, nil
}

// keyHasher returns the hash function of the algorithm of the key, or the configured one when it has no algorithm,
// and an error unless the secret of the key is at least as long as the output of the hash function, and at least
// minimumSecretLength.
//
// See: https://www.rfc-editor.org/rfc/rfc2104#section-3
// See: https://www.rfc-editor.org/rfc/rfc7518#section-3.2
func (c *HMACKeyIDStrategy) keyHasher(ctx context.Context, key *oauth2.HMACKey) (hasher func() hash.Hash, err error) {
	name := key.Algorithm

	switch key.Algorithm {
	case "":
		name, hasher = "HMAC", hasherOrDefault(c.Config.GetHMACHasher(ctx))
	case oauth2.HMACAlgorithmHS256:
		hasher = sha256.New
	case oauth2.HMACAlgorithmHS384:
		hasher = sha512.New384
	case oauth2.HMACAlgorithmHS512:
		hasher = sha512.New
	default:
		return nil, errors.Errorf("the algorithm of the secret key for signing HMAC with the identifier '%s' is expected to be HS256, HS384, HS512 or empty, got '%s'", key.ID, key.Algorithm)
	}

	if minimum := max(hasher().Size(), minimumSecretLength); len(key.Secret) < minimum {
		return nil, errors.Errorf("secret for signing %s is expected to be at least %d byte long, got %d byte", name, minimum, len(key.Secret))
	}

	return hasher, nil
}

// generateKeyIDHMAC computes the signature of a token over the identifier of its key, the separator and its entropy.
// The identifier never contains the separator, so the three are unambiguous.
func generateKeyIDHMAC(hasher func() hash.Hash, id string, tokenKey, secret []byte) []byte {
	data := make([]byte, 0, len(id)+len(keyIDSeparator)+len(tokenKey))
	data = append(data, id...)
	data = append(data, keyIDSeparator...)
	data = append(data, tokenKey...)

	return generateHMAC(hasher, data, secret)
}

// IsValidKeyID reports whether id may identify a key of HMACKeyIDStrategy, that is whether it is 8 to 64 of the
// characters A-Z, a-z, 0-9 and '-'.
func IsValidKeyID(id string) bool {
	if len(id) < minimumKeyIDLength || len(id) > maximumKeyIDLength {
		return false
	}

	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}

	return true
}

// splitKeyIDToken splits a token into the identifier of its key, its encoded entropy and its encoded signature.
func splitKeyIDToken(token string) (id, tokenKey, tokenSignature string, ok bool) {
	split := strings.SplitN(token, ".", 3)
	if len(split) != 2 {
		return "", "", "", false
	}

	if id, tokenKey, ok = strings.Cut(split[0], keyIDSeparator); !ok {
		return "", "", "", false
	}

	if !IsValidKeyID(id) || tokenKey == "" || split[1] == "" {
		return "", "", "", false
	}

	return id, tokenKey, split[1], true
}
