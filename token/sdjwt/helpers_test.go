// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
)

type testClock struct {
	now time.Time
}

func (c testClock) Now() time.Time {
	return c.now
}

func (c testClock) NowUTC() time.Time {
	return c.now.UTC()
}

type testLimitedReader struct {
	remaining int
}

func (r *testLimitedReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("exhausted")
	}

	n := min(len(p), r.remaining)
	r.remaining -= n

	return n, nil
}

type testKeys struct {
	issuer      *ecdsa.PrivateKey
	holder      *ecdsa.PrivateKey
	other       *ecdsa.PrivateKey
	holderJWK   map[string]any
	issuerKeyFn func(ctx context.Context, header, payload map[string]any) (any, error)
}

func newTestKeys(t *testing.T) *testKeys {
	t.Helper()

	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	encoded, err := json.Marshal(jose.JSONWebKey{Key: &holder.PublicKey})
	require.NoError(t, err)

	keys := &testKeys{issuer: issuer, holder: holder, other: other, holderJWK: decodeTestObject(t, string(encoded))}

	keys.issuerKeyFn = func(_ context.Context, _, _ map[string]any) (any, error) {
		return &keys.issuer.PublicKey, nil
	}

	return keys
}

func rfcIssuerKey() func(ctx context.Context, header, payload map[string]any) (any, error) {
	var key jose.JSONWebKey

	if err := json.Unmarshal([]byte(testRFCIssuerJWK), &key); err != nil {
		panic(err)
	}

	return func(_ context.Context, _, _ map[string]any) (any, error) {
		return &key, nil
	}
}

func decodeTestObject(t *testing.T, value string) map[string]any {
	t.Helper()

	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.UseNumber()

	var object map[string]any

	require.NoError(t, decoder.Decode(&object))

	return object
}

func testDisclosure(t *testing.T, value ...any) (encoded, digest string) {
	t.Helper()

	raw, err := json.Marshal(value)
	require.NoError(t, err)

	encoded = base64.RawURLEncoding.EncodeToString(raw)

	digest, err = Digest(HashSHA256, encoded)
	require.NoError(t, err)

	return encoded, digest
}

func signTestJWT(t *testing.T, key any, alg jose.SignatureAlgorithm, header map[string]any, payload any) string {
	t.Helper()

	opts := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{}}

	for k, v := range header {
		opts.ExtraHeaders[jose.HeaderKey(k)] = v
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)

	var buf bytes.Buffer

	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	require.NoError(t, encoder.Encode(payload))

	signed, err := signer.Sign(bytes.TrimSpace(buf.Bytes()))
	require.NoError(t, err)

	compact, err := signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func signTestSDJWT(t *testing.T, key any, payload map[string]any, disclosures ...string) string {
	t.Helper()

	return signTestJWT(t, key, jose.ES256, map[string]any{"typ": "example+sd-jwt"}, payload) + "~" + joinTestDisclosures(disclosures...)
}

func joinTestDisclosures(disclosures ...string) string {
	var builder strings.Builder

	for _, disclosure := range disclosures {
		builder.WriteString(disclosure)
		builder.WriteString("~")
	}

	return builder.String()
}

func testKeyBinding(t *testing.T, key any, header map[string]any, sdjwt string, claims map[string]any) string {
	t.Helper()

	if header == nil {
		header = map[string]any{"typ": TypeKeyBinding}
	}

	if _, ok := claims[ClaimSDHash]; !ok {
		digest, err := Digest(HashSHA256, sdjwt)
		require.NoError(t, err)

		claims[ClaimSDHash] = digest
	}

	for k, v := range claims {
		if v == nil {
			delete(claims, k)
		}
	}

	return sdjwt + signTestJWT(t, key, jose.ES256, header, claims)
}

func decodeTestJWTClaims(t *testing.T, token string) map[string]any {
	t.Helper()

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	return decodeTestObject(t, string(raw))
}

func issueTestSDJWT(t *testing.T, keys *testKeys, decoys DecoyPolicy) *SDJWT {
	t.Helper()

	issued, err := Issue(t.Context(), &IssueOptions{
		Claims: map[string]any{
			"iss":         "https://issuer.example.com",
			"given_name":  "John",
			"family_name": "Doe",
			"email":       "johndoe@example.com",
			"birthdate":   "1940-01-01",
			"cnf":         map[string]any{"jwk": keys.holderJWK},
		},
		Disclosable: []claimspath.Pointer{
			{claimspath.Key("given_name")},
			{claimspath.Key("family_name")},
			{claimspath.Key("email")},
			{claimspath.Key("birthdate")},
		},
		Decoys:    decoys,
		Header:    map[string]any{"typ": "example+sd-jwt"},
		Key:       keys.issuer,
		Algorithm: jose.ES256,
	})
	require.NoError(t, err)

	return issued
}

func testDeepClaims(depth int) map[string]any {
	var value any = "x"

	for range depth {
		value = []any{value}
	}

	return map[string]any{"n": value}
}
