// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestKeyBindingSDHash(t *testing.T) {
	keys := newTestKeys(t)
	issued := issueTestSDJWT(t, keys, DecoyPolicy{Disabled: true})

	selected := []*Disclosure{issued.Disclosures[0], issued.Disclosures[1]}

	presentation, err := issued.Present(selected, &KeyBindingOptions{Key: keys.holder, Algorithm: jose.ES256, Audience: "https://verifier.example.org", Nonce: "n-1", IssuedAt: time.Now()})

	require.NoError(t, err)

	parsed, err := Parse(presentation)

	require.NoError(t, err)

	expected, err := Digest(HashSHA256, issued.IssuerSignedJWT+"~"+selected[0].Encoded+"~"+selected[1].Encoded+"~")

	require.NoError(t, err)

	claims := decodeTestJWTClaims(t, parsed.KeyBindingJWT)

	assert.Equal(t, expected, claims[ClaimSDHash])
	assert.Equal(t, "https://verifier.example.org", claims["aud"])
	assert.Equal(t, "n-1", claims["nonce"])

	policy := &KeyBindingPolicy{Audience: "https://verifier.example.org", Nonce: "n-1"}

	_, err = Verify(t.Context(), presentation, &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy})

	require.NoError(t, err)

	removed := issued.IssuerSignedJWT + "~" + selected[0].Encoded + "~" + parsed.KeyBindingJWT

	_, err = Verify(t.Context(), removed, &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy})

	assert.ErrorIs(t, err, ErrKeyBindingInvalid)

	reordered := issued.IssuerSignedJWT + "~" + selected[1].Encoded + "~" + selected[0].Encoded + "~" + parsed.KeyBindingJWT

	_, err = Verify(t.Context(), reordered, &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy})

	assert.ErrorIs(t, err, ErrKeyBindingInvalid)
}

func TestVerifyKeyBinding(t *testing.T) {
	keys := newTestKeys(t)

	now := time.Now()
	bound := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com", "cnf": map[string]any{"jwk": keys.holderJWK}})
	unbound := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com"})

	claims := func(extra map[string]any) map[string]any {
		values := map[string]any{"iat": now.Unix(), "aud": "https://verifier.example.org", "nonce": "n-1"}

		for k, v := range extra {
			values[k] = v
		}

		return values
	}

	testCases := []struct {
		name  string
		have  string
		setup func(policy *KeyBindingPolicy)
		err   error
	}{
		{"ShouldPass", testKeyBinding(t, keys.holder, nil, bound, claims(nil)), nil, nil},
		{"ShouldPassMediaType", testKeyBinding(t, keys.holder, map[string]any{"typ": "application/kb+jwt"}, bound, claims(nil)), nil, nil},
		{"ShouldPassExtraClaims", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"extra": "x"})), nil, nil},
		{"ShouldFailTypeJWT", testKeyBinding(t, keys.holder, map[string]any{"typ": "JWT"}, bound, claims(nil)), nil, ErrKeyBindingInvalid},
		{"ShouldFailTypeMissing", testKeyBinding(t, keys.holder, map[string]any{"kid": "x"}, bound, claims(nil)), nil, ErrKeyBindingInvalid},
		{"ShouldFailAudienceArray", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"aud": []any{"https://verifier.example.org"}})), nil, ErrKeyBindingInvalid},
		{"ShouldFailAudienceWrong", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"aud": "https://other.example.org"})), nil, ErrKeyBindingInvalid},
		{"ShouldFailAudienceMissing", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"aud": nil})), nil, ErrKeyBindingInvalid},
		{"ShouldFailNonceWrong", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"nonce": "n-2"})), nil, ErrKeyBindingInvalid},
		{"ShouldFailNonceNumber", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"nonce": 1})), nil, ErrKeyBindingInvalid},
		{"ShouldFailRepeatedMember", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"extra": json.RawMessage(`{"a":1,"a":2}`)})), nil, ErrMalformed},
		{"ShouldFailIssuedAtMissing", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": nil})), nil, ErrKeyBindingInvalid},
		{"ShouldFailIssuedAtString", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": "now"})), nil, ErrKeyBindingInvalid},
		{"ShouldFailIssuedAtOld", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": now.Add(-DefaultKeyBindingMaxAge - DefaultClockSkew - time.Second).Unix()})), nil, ErrKeyBindingInvalid},
		{"ShouldPassIssuedAtWithinMaxAge", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": now.Add(-DefaultKeyBindingMaxAge + time.Second).Unix()})), nil, nil},
		{"ShouldFailIssuedAtFuture", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": now.Add(DefaultClockSkew + 5*time.Second).Unix()})), nil, ErrKeyBindingInvalid},
		{"ShouldPassIssuedAtUnboundedMaxAge", testKeyBinding(t, keys.holder, nil, bound, claims(nil)), func(policy *KeyBindingPolicy) { policy.MaxAge = math.MaxInt64 }, nil},
		{"ShouldPassIssuedAtCustomMaxAge", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"iat": now.Add(-time.Hour).Unix()})), func(policy *KeyBindingPolicy) { policy.MaxAge = 2 * time.Hour }, nil},
		{"ShouldFailExpired", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"exp": now.Add(-time.Minute).Unix()})), nil, ErrKeyBindingInvalid},
		{"ShouldFailSDHashNotString", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{ClaimSDHash: 1})), nil, ErrKeyBindingInvalid},
		{"ShouldFailSDHashMissing", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{ClaimSDHash: nil})), nil, ErrKeyBindingInvalid},
		{"ShouldFailSDHashWrong", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{ClaimSDHash: "abc"})), nil, ErrKeyBindingInvalid},
		{"ShouldFailOtherKey", testKeyBinding(t, keys.other, nil, bound, claims(nil)), nil, ErrKeyBindingInvalid},
		{"ShouldFailAlgorithmNotAllowed", testKeyBinding(t, keys.holder, nil, bound, claims(nil)), func(policy *KeyBindingPolicy) { policy.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES384} }, ErrKeyBindingInvalid},
		{"ShouldFailHMACAllowed", testKeyBinding(t, keys.holder, nil, bound, claims(nil)), func(policy *KeyBindingPolicy) {
			policy.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.HS256}
		}, ErrKeyBindingInvalid},
		{"ShouldFailPolicyAudienceEmpty", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"aud": ""})), func(policy *KeyBindingPolicy) { policy.Audience = "" }, ErrKeyBindingInvalid},
		{"ShouldFailPolicyNonceEmpty", testKeyBinding(t, keys.holder, nil, bound, claims(map[string]any{"nonce": ""})), func(policy *KeyBindingPolicy) { policy.Nonce = "" }, ErrKeyBindingInvalid},
		{"ShouldFailNoConfirmation", testKeyBinding(t, keys.holder, nil, unbound, claims(nil)), nil, ErrHolderKey},
		{"ShouldPassCustomHolderKey", testKeyBinding(t, keys.holder, nil, unbound, claims(nil)), func(policy *KeyBindingPolicy) {
			policy.HolderKey = func(context.Context, map[string]any) (*jose.JSONWebKey, error) {
				return &jose.JSONWebKey{Key: &keys.holder.PublicKey}, nil
			}
		}, nil},
		{"ShouldFailCustomHolderKeyError", testKeyBinding(t, keys.holder, nil, bound, claims(nil)), func(policy *KeyBindingPolicy) {
			policy.HolderKey = func(context.Context, map[string]any) (*jose.JSONWebKey, error) { return nil, errors.New("no key") }
		}, ErrHolderKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy := &KeyBindingPolicy{Audience: "https://verifier.example.org", Nonce: "n-1"}

			if tc.setup != nil {
				tc.setup(policy)
			}

			actual, err := Verify(t.Context(), tc.have, &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy, Clock: testClock{now: now}})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, actual.HolderKey)
			assert.Equal(t, "n-1", actual.KeyBinding["nonce"])
		})
	}
}

func TestVerify_KeyBindingNonce(t *testing.T) {
	keys := newTestKeys(t)

	now := time.Now()
	bound := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com", "cnf": map[string]any{"jwk": keys.holderJWK}})

	testCases := []struct {
		name   string
		claims map[string]any
		nonce  bool
	}{
		{"ShouldFailNonce", map[string]any{"iat": now.Unix(), "aud": "https://verifier.example.org", "nonce": "other"}, true},
		{"ShouldFailAudience", map[string]any{"iat": now.Unix(), "aud": "https://other.example.org", "nonce": "n-0S6_WzA2Mj"}, false},
		{"ShouldFailNonceWithOldIssuedAt", map[string]any{"iat": now.Add(-time.Hour).Unix(), "aud": "https://verifier.example.org", "nonce": "other"}, true},
		{"ShouldFailNonceWithFutureIssuedAt", map[string]any{"iat": now.Add(time.Hour).Unix(), "aud": "https://verifier.example.org", "nonce": "other"}, true},
		{"ShouldFailIssuedAtOld", map[string]any{"iat": now.Add(-time.Hour).Unix(), "aud": "https://verifier.example.org", "nonce": "n-0S6_WzA2Mj"}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy := &KeyBindingPolicy{Audience: "https://verifier.example.org", Nonce: "n-0S6_WzA2Mj"}

			actual, err := Verify(t.Context(), testKeyBinding(t, keys.holder, nil, bound, tc.claims), &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy, Clock: testClock{now: now}})

			assert.ErrorIs(t, err, ErrKeyBindingInvalid)
			assert.Equal(t, tc.nonce, errors.Is(err, ErrKeyBindingNonce))
			assert.Nil(t, actual)
		})
	}
}

func TestVerify_KeyBindingAudiences(t *testing.T) {
	keys := newTestKeys(t)

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	bound := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com", "cnf": map[string]any{"jwk": keys.holderJWK}})

	origins := []string{"origin:https://rp.example", "origin:https://rp.example/"}

	testCases := []struct {
		name      string
		aud       any
		audience  string
		audiences []string
		err       error
	}{
		{"ShouldPassOrigin", "origin:https://rp.example", "", origins, nil},
		{"ShouldPassOriginTrailingSlash", "origin:https://rp.example/", "", origins, nil},
		{"ShouldFailOriginDoubleSlash", "origin:https://rp.example//", "", origins, ErrKeyBindingInvalid},
		{"ShouldFailOtherOrigin", "origin:https://other.example", "", origins, ErrKeyBindingInvalid},
		{"ShouldFailArray", []any{"origin:https://rp.example"}, "", origins, ErrKeyBindingInvalid},
		{"ShouldPassCombinedAudience", "x509_hash:abc", "x509_hash:abc", origins, nil},
		{"ShouldPassCombinedAudiences", "origin:https://rp.example/", "x509_hash:abc", origins, nil},
		{"ShouldFailCombinedOther", "x509_hash:def", "x509_hash:abc", origins, ErrKeyBindingInvalid},
		{"ShouldFailBothEmpty", "", "", nil, ErrKeyBindingInvalid},
		{"ShouldFailEmptyEntry", "", "", []string{""}, ErrKeyBindingInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy := &KeyBindingPolicy{Audience: tc.audience, Audiences: tc.audiences, Nonce: "n-1"}

			presentation := testKeyBinding(t, keys.holder, nil, bound, map[string]any{"iat": now.Unix(), "aud": tc.aud, "nonce": "n-1"})

			actual, err := Verify(t.Context(), presentation, &VerifyOptions{IssuerKey: keys.issuerKeyFn, KeyBinding: policy, Clock: testClock{now: now}})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.aud, actual.KeyBinding["aud"])
		})
	}
}

func TestHolderKeyFromConfirmation(t *testing.T) {
	keys := newTestKeys(t)

	private := map[string]any{}
	for k, v := range keys.holderJWK {
		private[k] = v
	}

	private["d"] = "AQ"

	testCases := []struct {
		name    string
		payload map[string]any
		err     error
	}{
		{"ShouldPass", map[string]any{"cnf": map[string]any{"jwk": keys.holderJWK}}, nil},
		{"ShouldFailMissing", map[string]any{}, ErrHolderKey},
		{"ShouldFailNotObject", map[string]any{"cnf": "x"}, ErrHolderKey},
		{"ShouldFailJWKMissing", map[string]any{"cnf": map[string]any{"jkt": "abc"}}, ErrHolderKey},
		{"ShouldFailJWKInvalid", map[string]any{"cnf": map[string]any{"jwk": map[string]any{"kty": "EC"}}}, ErrHolderKey},
		{"ShouldFailJWKSymmetric", map[string]any{"cnf": map[string]any{"jwk": map[string]any{"kty": "oct", "k": "AQAB"}}}, ErrHolderKey},
		{"ShouldFailJWKPrivate", map[string]any{"cnf": map[string]any{"jwk": private}}, ErrHolderKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := HolderKeyFromConfirmation(t.Context(), tc.payload)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.True(t, actual.IsPublic())
		})
	}
}

func TestCreateKeyBinding(t *testing.T) {
	keys := newTestKeys(t)

	sd := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "x"})
	sd512 := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "x", ClaimSDAlg: HashSHA512})
	sdMD5 := signTestSDJWT(t, keys.issuer, map[string]any{"iss": "x", ClaimSDAlg: "md5"})
	opts := &KeyBindingOptions{Key: keys.holder, Algorithm: jose.ES256, Audience: "a", Nonce: "n"}

	testCases := []struct {
		name  string
		sdjwt string
		hash  string
		opts  *KeyBindingOptions
		err   error
	}{
		{"ShouldPassDefaultHash", sd, HashSHA256, opts, nil},
		{"ShouldPassDeclaredHash", sd512, HashSHA512, opts, nil},
		{"ShouldPassDeclaredHashWithDisclosures", sd512 + "WyJzIiwibiIsInYiXQ~", HashSHA512, opts, nil},
		{"ShouldFailNoTrailingTilde", strings.TrimSuffix(sd, "~"), "", opts, ErrMalformed},
		{"ShouldFailHash", sdMD5, "", opts, ErrHashAlgorithm},
		{"ShouldFailNotCompactJWS", "a.b~", "", opts, ErrMalformed},
		{"ShouldFailPayloadNotJSON", "a.b.c~", "", opts, ErrMalformed},
		{"ShouldFailHMAC", sd, "", &KeyBindingOptions{Key: []byte("01234567890123456789012345678901"), Algorithm: jose.HS256, Audience: "a", Nonce: "n"}, ErrSignature},
		{"ShouldFailNone", sd, "", &KeyBindingOptions{Key: keys.holder, Algorithm: "none", Audience: "a", Nonce: "n"}, ErrSignature},
		{"ShouldFailNoAudience", sd, "", &KeyBindingOptions{Key: keys.holder, Algorithm: jose.ES256, Nonce: "n"}, ErrKeyBindingInvalid},
		{"ShouldFailNoNonce", sd, "", &KeyBindingOptions{Key: keys.holder, Algorithm: jose.ES256, Audience: "a"}, ErrKeyBindingInvalid},
		{"ShouldFailNilOptions", sd, "", nil, ErrKeyBindingInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := CreateKeyBinding(tc.sdjwt, tc.opts)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Empty(t, actual)

				return
			}

			require.NoError(t, err)

			claims := decodeTestJWTClaims(t, actual)

			expected, err := Digest(tc.hash, tc.sdjwt)
			require.NoError(t, err)

			assert.Contains(t, claims, "iat")
			assert.Equal(t, "a", claims["aud"])
			assert.Equal(t, "n", claims["nonce"])
			assert.Equal(t, expected, claims[ClaimSDHash])
		})
	}
}
