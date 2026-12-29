// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestChainFromCompactJWS(t *testing.T) {
	pki := newTestPKI(t)

	urlEncoded := base64.RawURLEncoding.EncodeToString(pki.leaf.Raw)

	require.True(t, strings.ContainsAny(urlEncoded, "-_") || len(pki.leaf.Raw)%3 != 0)

	eleven := make([]*x509.Certificate, 11)
	for i := range eleven {
		eleven[i] = pki.leaf
	}

	testCases := []struct {
		name     string
		token    string
		expected []*x509.Certificate
		err      error
	}{
		{"ShouldPassChain", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": encodeTestChain(pki.leaf, pki.intermediate)}), []*x509.Certificate{pki.leaf, pki.intermediate}, nil},
		{"ShouldPassTenCertificates", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": encodeTestChain(eleven[:10]...)}), eleven[:10], nil},
		{"ShouldFailMissing", encodeTestCompactJWS(t, map[string]any{"alg": "ES256"}), nil, ErrMissingChain},
		{"ShouldFailEmpty", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": []any{}}), nil, ErrMalformedChain},
		{"ShouldFailNotArray", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": "abc"}), nil, ErrMalformedChain},
		{"ShouldFailBase64URL", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": []any{urlEncoded}}), nil, ErrMalformedChain},
		{"ShouldFailNonString", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": []any{1}}), nil, ErrMalformedChain},
		{"ShouldFailTooLong", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": encodeTestChain(eleven...)}), nil, ErrMalformedChain},
		{"ShouldFailInvalidDER", encodeTestCompactJWS(t, map[string]any{"alg": "ES256", "x5c": []any{base64.StdEncoding.EncodeToString([]byte("not a certificate"))}}), nil, ErrMalformedChain},
		{"ShouldFailHeaderNotBase64URL", "!!!.e30.c2ln", nil, ErrMalformedChain},
		{"ShouldFailHeaderNotJSON", base64.RawURLEncoding.EncodeToString([]byte("nope")) + ".e30.c2ln", nil, ErrMalformedChain},
		{"ShouldFailHeaderRepeatedMember", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","x5c":["`+encodeTestChain(pki.intermediate)[0].(string)+`"],"x5c":["`+encodeTestChain(pki.leaf)[0].(string)+`"]}`)) + ".e30.c2ln", nil, ErrMalformedChain},
		{"ShouldFailNotCompact", "abc", nil, ErrMalformedChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ChainFromCompactJWS(tc.token)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestChainFromHeaderLargeRSA(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected error
	}{
		{"ShouldAcceptTheMaximum", jose.DefaultMaxRSAModulusBits, nil},
		{"ShouldRefuseAboveTheMaximum", jose.DefaultMaxRSAModulusBits + 1, ErrMalformedChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			certificate := newTestRSACertificate(t, tc.have)

			actual, err := ChainFromHeader(map[string]any{"x5c": encodeTestChain(certificate)})

			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []*x509.Certificate{certificate}, actual)
		})
	}
}
