// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/strictjson"
)

// ChainFromCompactJWS returns the certificate chain in the x5c parameter of the protected header of a compact JWS.
// The signature is not verified.
func ChainFromCompactJWS(token string) (chain []*x509.Certificate, err error) {
	encoded, _, found := strings.Cut(token, ".")
	if !found {
		return nil, fmt.Errorf("%w: not a compact serialization", ErrMalformedChain)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: protected header: %w", ErrMalformedChain, err)
	}

	var header map[string]any

	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. A header with repeated names or invalid UTF-8 is refused.
	if err = strictjson.Unmarshal(decoded, &header); err != nil {
		return nil, fmt.Errorf("%w: protected header: %w", ErrMalformedChain, err)
	}

	return ChainFromHeader(header)
}

// ChainFromHeader returns the certificate chain in the x5c member of a decoded JOSE header. Each value is base64
// (not base64url) DER, the signing certificate first. RFC 7515 Section 4.1.6.
func ChainFromHeader(header map[string]any) (chain []*x509.Certificate, err error) {
	raw, ok := header[headerX5C]
	if !ok {
		return nil, ErrMissingChain
	}

	values, ok := raw.([]any)
	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The chain is an array which is not empty.
	if !ok || len(values) == 0 {
		return nil, fmt.Errorf("%w: not a non-empty array", ErrMalformedChain)
	}

	if len(values) > maxChainLength {
		return nil, fmt.Errorf("%w: more than %d certificates", ErrMalformedChain, maxChainLength)
	}

	chain = make([]*x509.Certificate, len(values))

	for i, value := range values {
		if chain[i], err = parseCertificate(value); err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrMalformedChain, i, err)
		}
	}

	return chain, nil
}

func parseCertificate(value any) (certificate *x509.Certificate, err error) {
	encoded, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("not a string")
	}

	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}

	if certificate, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}

	if key, ok := certificate.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > jose.MaxRSAModulusBits {
		return nil, fmt.Errorf("RSA modulus larger than %d bits", jose.MaxRSAModulusBits)
	}

	return certificate, nil
}
