// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/x5c"
)

// Token is a Status List Token. Section 5.1.
type Token struct {
	// URI is the sub claim, the URI of the Status List Token.
	URI string

	// IssuedAt is the iat claim.
	IssuedAt time.Time

	// ExpiresAt is the exp claim. The zero value omits it.
	ExpiresAt time.Time

	// TTL is the ttl claim in whole seconds. Zero omits it.
	TTL time.Duration

	// List is the Status List.
	List *List

	// AggregationURI is the aggregation_uri member of the status_list claim. Empty omits it. Section 9.
	AggregationURI string
}

// KeyProvider returns the key that signs the Status List Token at uri, its algorithm and its certificate chain, the
// signing certificate first and without the trust anchor. HAIP 1.0 Section 6.1.
type KeyProvider interface {
	GetStatusListSigningKey(ctx context.Context, uri string) (key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, err error)
}

// Issue signs a Status List Token in JWT format with the key from keys and its chain in x5c. The key must match the
// signing certificate, no certificate in the chain may be self-signed, and the signing certificate must be valid at
// IssuedAt. Section 5.1 and HAIP 1.0 Section 6.1.
func Issue(ctx context.Context, keys KeyProvider, token *Token) (compact string, err error) {
	claims, err := token.claims()
	if err != nil {
		return "", err
	}

	if keys == nil {
		return "", fmt.Errorf("%w: no key provider", ErrSigningKey)
	}

	key, alg, chain, err := keys.GetStatusListSigningKey(ctx, token.URI)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSigningKey, err)
	}

	encoded, err := checkSigningKey(key, alg, chain, token.IssuedAt)
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrTokenInvalid, err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{headerType: TokenType, headerX5C: encoded}})
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSigningKey, err)
	}

	signed, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSigningKey, err)
	}

	if compact, err = signed.CompactSerialize(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSigningKey, err)
	}

	return compact, nil
}

// claims returns the JWT Claims Set. Section 5.1 and Section 4.2.
func (t *Token) claims() (claims map[string]any, err error) {
	switch {
	case t == nil:
		return nil, fmt.Errorf("%w: no token", ErrTokenInvalid)
	case t.List == nil:
		return nil, fmt.Errorf("%w: no status list", ErrTokenInvalid)
	case !isAbsoluteURI(t.URI):
		return nil, fmt.Errorf("%w: uri is not a URI", ErrTokenInvalid)
	case t.AggregationURI != "" && !isAbsoluteURI(t.AggregationURI):
		return nil, fmt.Errorf("%w: aggregation uri is not a URI", ErrTokenInvalid)
	case t.IssuedAt.IsZero():
		return nil, fmt.Errorf("%w: no issued at time", ErrTokenInvalid)
	case !t.ExpiresAt.IsZero() && t.ExpiresAt.Unix() <= t.IssuedAt.Unix():
		return nil, fmt.Errorf("%w: expiry is not after the issued at time", ErrTokenInvalid)
	case t.TTL < 0 || t.TTL%time.Second != 0:
		return nil, fmt.Errorf("%w: ttl is not a positive number of seconds", ErrTokenInvalid)
	}

	lst, err := t.List.Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenInvalid, err)
	}

	statusList := map[string]any{claimBits: t.List.Bits(), claimList: lst}

	if t.AggregationURI != "" {
		statusList[claimAggregationURI] = t.AggregationURI
	}

	claims = map[string]any{claimSubject: t.URI, claimIssuedAt: t.IssuedAt.Unix(), claimStatusList: statusList}

	if !t.ExpiresAt.IsZero() {
		claims[claimExpires] = t.ExpiresAt.Unix()
	}

	if t.TTL != 0 {
		claims[claimTTL] = int64(t.TTL / time.Second)
	}

	return claims, nil
}

// checkSigningKey applies the issuer checks and returns the x5c header value. HAIP 1.0 Section 6.1.
func checkSigningKey(key any, alg jose.SignatureAlgorithm, chain []*x509.Certificate, at time.Time) (encoded []string, err error) {
	if alg == "" || strings.EqualFold(string(alg), "none") || strings.HasPrefix(string(alg), "HS") {
		return nil, fmt.Errorf("%w: algorithm is not a digital signature algorithm", ErrSigningKey)
	}

	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: no certificate chain", ErrSigningKey)
	}

	encoded = make([]string, len(chain))

	for i, certificate := range chain {
		if certificate == nil {
			return nil, fmt.Errorf("%w: nil certificate in chain", ErrSigningKey)
		}

		// ASVS v5.0.0-9.1.3: Trust comes from a configured anchor. A self-signed certificate is not part of the chain.
		if x5c.IsSelfSigned(certificate) {
			return nil, fmt.Errorf("%w: self-signed certificate in chain", ErrSigningKey)
		}

		encoded[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	leaf := chain[0]

	// ASVS v5.0.0-9.1.3: Only a trusted key is used. The certificate must be within its validity period when the token
	// is issued.
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return nil, fmt.Errorf("%w: signing certificate is not valid at the issued at time", ErrSigningKey)
	}

	public := signingPublicKey(key)

	// ASVS v5.0.0-9.1.3: Keys belong to the issuer. The signing key must match the certificate.
	if equal, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); public == nil || !ok || !equal.Equal(public) {
		return nil, fmt.Errorf("%w: key does not match the signing certificate", ErrSigningKey)
	}

	return encoded, nil
}

// signingPublicKey returns the public key of a signing key, or nil when none is derivable.
func signingPublicKey(key any) (public crypto.PublicKey) {
	switch k := key.(type) {
	case *jose.JSONWebKey:
		if k == nil {
			return nil
		}

		return signingPublicKey(k.Key)
	case jose.JSONWebKey:
		return signingPublicKey(k.Key)
	case jose.OpaqueSigner:
		if p := k.Public(); p != nil {
			return p.Key
		}

		return nil
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil
		}

		return k.Public()
	case *rsa.PrivateKey:
		if k == nil {
			return nil
		}

		return k.Public()
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil
		}

		return k.Public()
	case crypto.Signer:
		return k.Public()
	default:
		return nil
	}
}
