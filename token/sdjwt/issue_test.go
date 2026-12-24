// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"encoding/json"
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
)

func TestIssue(t *testing.T) {
	keys := newTestKeys(t)

	claims := func() map[string]any {
		return map[string]any{
			"iss":        "https://issuer.example.com",
			"given_name": "John",
			"address": map[string]any{
				"street_address": "123 Main St",
				"locality":       "Anytown",
			},
			"nationalities": []any{"US", "DE"},
			"age":           42,
		}
	}

	pointers := []claimspath.Pointer{
		{claimspath.Key("given_name")},
		{claimspath.Key("address"), claimspath.Key("street_address")},
		{claimspath.Key("nationalities"), claimspath.Wildcard()},
		{claimspath.Key("nationalities")},
	}

	issued, err := Issue(t.Context(), &IssueOptions{Claims: claims(), Disclosable: pointers, Decoys: DecoyPolicy{Min: 2, Max: 2}, Key: keys.issuer, Algorithm: jose.ES256})

	require.NoError(t, err)
	require.Len(t, issued.Disclosures, 5)
	assert.Empty(t, issued.KeyBindingJWT)

	salts := map[string]struct{}{}

	for _, disclosure := range issued.Disclosures {
		assert.Len(t, disclosure.Salt, 22)
		assert.NotEmpty(t, disclosure.Digest)

		salts[disclosure.Salt] = struct{}{}
	}

	assert.Len(t, salts, 5)

	payload := decodeTestJWTClaims(t, issued.IssuerSignedJWT)

	assert.Equal(t, HashSHA256, payload[ClaimSDAlg])
	assert.Equal(t, "https://issuer.example.com", payload["iss"])
	assert.NotContains(t, payload, "given_name")
	assert.NotContains(t, payload, "nationalities")

	top, ok := payload[ClaimSD].([]any)

	require.True(t, ok)
	assert.Len(t, top, 4)
	assert.True(t, slices.IsSortedFunc(top, func(a, b any) int { return compareStrings(a.(string), b.(string)) }))

	address, ok := payload["address"].(map[string]any)

	require.True(t, ok)
	assert.NotContains(t, address, "street_address")
	assert.Len(t, address[ClaimSD], 3)

	nationalities := findTestDisclosure(t, issued, "nationalities")
	elements, ok := nationalities.Value.([]any)

	require.True(t, ok)
	assert.Len(t, elements, 4)

	verified, err := Verify(t.Context(), issued.String(), &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	require.NoError(t, err)

	expected, err := json.Marshal(claims())

	require.NoError(t, err)

	assert.Equal(t, decodeTestObject(t, string(expected)), verified.Payload)

	disabled, err := Issue(t.Context(), &IssueOptions{Claims: claims(), Disclosable: pointers, Decoys: DecoyPolicy{Disabled: true}, Key: keys.issuer, Algorithm: jose.ES256})

	require.NoError(t, err)
	assert.Len(t, decodeTestJWTClaims(t, disabled.IssuerSignedJWT)[ClaimSD], 2)

	defaults, err := Issue(t.Context(), &IssueOptions{Claims: claims(), Disclosable: pointers, Key: keys.issuer, Algorithm: jose.ES256})

	require.NoError(t, err)

	count := len(decodeTestJWTClaims(t, defaults.IssuerSignedJWT)[ClaimSD].([]any))

	assert.GreaterOrEqual(t, count, 3)
	assert.LessOrEqual(t, count, 6)
}

func TestIssueErrors(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name string
		opts *IssueOptions
		err  error
	}{
		{"ShouldFailMissingClaim", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{claimspath.Key("b")}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrNotSelectable},
		{"ShouldFailNotArray", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{claimspath.Key("a"), claimspath.Wildcard()}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrNotSelectable},
		{"ShouldFailInvalidPointer", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrNotSelectable},
		{"ShouldFailRootPointer", &IssueOptions{Claims: map[string]any{"a": []any{1}}, Disclosable: []claimspath.Pointer{{claimspath.Key("a"), claimspath.Index(3)}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrNotSelectable},
		{"ShouldFailPointerSD", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{claimspath.Key(ClaimSD)}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrReservedClaimName},
		{"ShouldFailPointerSDAlg", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{claimspath.Key(ClaimSDAlg)}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrReservedClaimName},
		{"ShouldFailClaimSD", &IssueOptions{Claims: map[string]any{"a": map[string]any{ClaimSD: []any{}}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrReservedClaimName},
		{"ShouldFailClaimEllipsis", &IssueOptions{Claims: map[string]any{"a": []any{map[string]any{ArrayElementKey: "x"}}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrReservedClaimName},
		{"ShouldFailClaimSDAlg", &IssueOptions{Claims: map[string]any{ClaimSDAlg: "sha-256"}, Key: keys.issuer, Algorithm: jose.ES256}, ErrReservedClaimName},
		{"ShouldFailDeepClaims", &IssueOptions{Claims: testDeepClaims(100), Key: keys.issuer, Algorithm: jose.ES256}, ErrMalformed},
		{"ShouldFailHash", &IssueOptions{Claims: map[string]any{"a": 1}, HashAlgorithm: "md5", Key: keys.issuer, Algorithm: jose.ES256}, ErrHashAlgorithm},
		{"ShouldFailNone", &IssueOptions{Claims: map[string]any{"a": 1}, Key: keys.issuer, Algorithm: "none"}, ErrSignature},
		{"ShouldFailHMAC", &IssueOptions{Claims: map[string]any{"a": 1}, Key: []byte("01234567890123456789012345678901"), Algorithm: jose.HS256}, ErrSignature},
		{"ShouldFailNoAlgorithm", &IssueOptions{Claims: map[string]any{"a": 1}, Key: keys.issuer}, ErrSignature},
		{"ShouldFailWrongKey", &IssueOptions{Claims: map[string]any{"a": 1}, Key: "nope", Algorithm: jose.ES256}, ErrSignature},
		{"ShouldFailDecoyRange", &IssueOptions{Claims: map[string]any{"a": 1}, Decoys: DecoyPolicy{Min: 3, Max: 1}, Key: keys.issuer, Algorithm: jose.ES256}, ErrInvalidDecoyPolicy},
		{"ShouldFailDecoyNegative", &IssueOptions{Claims: map[string]any{"a": 1}, Decoys: DecoyPolicy{Min: -1, Max: 1}, Key: keys.issuer, Algorithm: jose.ES256}, ErrInvalidDecoyPolicy},
		{"ShouldFailDecoyMaxInt", &IssueOptions{Claims: map[string]any{"a": 1}, Disclosable: []claimspath.Pointer{{claimspath.Key("a")}}, Decoys: DecoyPolicy{Min: 0, Max: math.MaxInt}, Key: keys.issuer, Algorithm: jose.ES256}, ErrInvalidDecoyPolicy},
		{"ShouldFailDecoyAboveLimit", &IssueOptions{Claims: map[string]any{"a": 1}, Decoys: DecoyPolicy{Min: 65, Max: 65}, Key: keys.issuer, Algorithm: jose.ES256}, ErrInvalidDecoyPolicy},
		{"ShouldFailUnencodable", &IssueOptions{Claims: map[string]any{"a": func() {}}, Key: keys.issuer, Algorithm: jose.ES256}, ErrMalformed},
		{"ShouldFailNilOptions", nil, ErrMalformed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Issue(t.Context(), tc.opts)

			assert.ErrorIs(t, err, tc.err)
			assert.Nil(t, actual)
		})
	}
}

func TestIssueProtectedClaims(t *testing.T) {
	keys := newTestKeys(t)

	claims := map[string]any{
		"iss": "https://issuer.example.com",
		"exp": 4102444800,
		"nbf": 1700000000,
		"aud": []any{"https://a.example.com", "https://b.example.com"},
		"cnf": map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
		"a":   map[string]any{"iss": "x"},
	}

	testCases := []struct {
		name    string
		pointer claimspath.Pointer
		err     error
	}{
		{"ShouldFailIss", claimspath.Pointer{claimspath.Key("iss")}, ErrProtectedClaim},
		{"ShouldFailExp", claimspath.Pointer{claimspath.Key("exp")}, ErrProtectedClaim},
		{"ShouldFailNbf", claimspath.Pointer{claimspath.Key("nbf")}, ErrProtectedClaim},
		{"ShouldFailCNF", claimspath.Pointer{claimspath.Key("cnf")}, ErrProtectedClaim},
		{"ShouldFailCNFMember", claimspath.Pointer{claimspath.Key("cnf"), claimspath.Key("jkt")}, ErrProtectedClaim},
		{"ShouldFailWholeAud", claimspath.Pointer{claimspath.Key("aud")}, ErrProtectedClaim},
		{"ShouldPassAudEntry", claimspath.Pointer{claimspath.Key("aud"), claimspath.Index(1)}, nil},
		{"ShouldPassAudEntries", claimspath.Pointer{claimspath.Key("aud"), claimspath.Wildcard()}, nil},
		{"ShouldPassNestedIss", claimspath.Pointer{claimspath.Key("a"), claimspath.Key("iss")}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Issue(t.Context(), &IssueOptions{Claims: claims, Disclosable: []claimspath.Pointer{tc.pointer}, Key: keys.issuer, Algorithm: jose.ES256})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.NotEmpty(t, actual.Disclosures)
		})
	}
}

func TestIssueMergedPointers(t *testing.T) {
	keys := newTestKeys(t)

	claims := map[string]any{
		"degrees": []any{
			map[string]any{"type": "Bachelor of Science", "university": "Betelgeuse"},
			map[string]any{"type": "Master of Science", "university": "Betelgeuse"},
		},
		"nationalities": []any{"British", "Betelgeusian"},
	}

	issued, err := Issue(t.Context(), &IssueOptions{
		Claims: claims,
		Disclosable: []claimspath.Pointer{
			{claimspath.Key("degrees"), claimspath.Wildcard(), claimspath.Key("type")},
			{claimspath.Key("degrees"), claimspath.Index(0)},
			{claimspath.Key("degrees"), claimspath.Index(0), claimspath.Key("university")},
			{claimspath.Key("nationalities"), claimspath.Index(1)},
		},
		Decoys:    DecoyPolicy{Disabled: true},
		Key:       keys.issuer,
		Algorithm: jose.ES256,
	})

	require.NoError(t, err)
	assert.Len(t, issued.Disclosures, 5)

	payload := decodeTestJWTClaims(t, issued.IssuerSignedJWT)

	assert.Equal(t, "British", payload["nationalities"].([]any)[0])
	assert.Contains(t, payload["nationalities"].([]any)[1], ArrayElementKey)
	assert.Contains(t, payload["degrees"].([]any)[0], ArrayElementKey)
	assert.Equal(t, "Betelgeuse", payload["degrees"].([]any)[1].(map[string]any)["university"])

	verified, err := Verify(t.Context(), issued.String(), &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	require.NoError(t, err)

	expected, err := json.Marshal(claims)

	require.NoError(t, err)
	assert.Equal(t, decodeTestObject(t, string(expected)), verified.Payload)
}

func TestIssueRandomFailure(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name  string
		limit int
	}{
		{"ShouldFailOnTheFirstSalt", 0},
		{"ShouldFailAfterTheFirstSalt", saltBytes},
		{"ShouldFailAfterTheFirstDecoy", saltBytes + decoyBytes},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Issue(t.Context(), &IssueOptions{
				Claims:      map[string]any{"a": 1, "b": []any{1, 2}},
				Disclosable: []claimspath.Pointer{{claimspath.Key("b"), claimspath.Index(0)}},
				Decoys:      DecoyPolicy{Min: 2, Max: 3},
				Key:         keys.issuer,
				Algorithm:   jose.ES256,
				Rand:        &testLimitedReader{remaining: tc.limit},
			})

			assert.ErrorContains(t, err, "random")
			assert.Nil(t, actual)
		})
	}
}

func TestPresentAndVerifyEverySubset(t *testing.T) {
	keys := newTestKeys(t)
	issued := issueTestSDJWT(t, keys, DecoyPolicy{})

	require.Len(t, issued.Disclosures, 4)

	for mask := range 1 << len(issued.Disclosures) {
		var selected []*Disclosure

		for i, disclosure := range issued.Disclosures {
			if mask&(1<<i) != 0 {
				selected = append(selected, disclosure)
			}
		}

		presentation, err := issued.Present(selected, nil)

		require.NoError(t, err)

		verified, err := Verify(t.Context(), presentation, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

		require.NoError(t, err)

		for _, disclosure := range issued.Disclosures {
			_, disclosed := verified.Payload[disclosure.Name]

			assert.Equal(t, slices.Contains(selected, disclosure), disclosed)
		}
	}
}

func TestPresentErrors(t *testing.T) {
	keys := newTestKeys(t)

	issued, err := Issue(t.Context(), &IssueOptions{
		Claims:      map[string]any{"address": map[string]any{"street_address": "123 Main St", "locality": "Anytown"}},
		Disclosable: []claimspath.Pointer{{claimspath.Key("address"), claimspath.Key("street_address")}, {claimspath.Key("address")}},
		Key:         keys.issuer,
		Algorithm:   jose.ES256,
	})

	require.NoError(t, err)

	street, address := findTestDisclosure(t, issued, "street_address"), findTestDisclosure(t, issued, "address")

	_, err = issued.Present([]*Disclosure{street}, nil)

	assert.ErrorIs(t, err, ErrUnreferencedDisclosure)

	presentation, err := issued.Present([]*Disclosure{address, street}, nil)

	require.NoError(t, err)

	verified, err := Verify(t.Context(), presentation, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	require.NoError(t, err)
	assert.Equal(t, map[string]any{"street_address": "123 Main St", "locality": "Anytown"}, verified.Payload["address"])

	foreign, err := NewDisclosure("salt-foreign-1234567890", new("street_address"), "1 Other St")

	require.NoError(t, err)

	_, err = issued.Present([]*Disclosure{address, foreign}, nil)

	assert.ErrorIs(t, err, ErrUnreferencedDisclosure)

	_, err = issued.Present([]*Disclosure{address, address}, nil)

	assert.ErrorIs(t, err, ErrDuplicateDigest)

	_, err = issued.Present([]*Disclosure{address}, &KeyBindingOptions{Key: keys.holder, Algorithm: jose.ES256})

	assert.ErrorIs(t, err, ErrKeyBindingInvalid)

	bound := *issued
	bound.KeyBindingJWT = "a.b.c"

	_, err = bound.Present(nil, nil)

	assert.ErrorIs(t, err, ErrKeyBindingUnexpected)

	_, err = issued.Present([]*Disclosure{address, nil}, nil)

	assert.ErrorIs(t, err, ErrInvalidDisclosure)

	withNil := *issued
	withNil.Disclosures = append([]*Disclosure{nil}, issued.Disclosures...)

	_, err = withNil.Present([]*Disclosure{address}, nil)

	assert.ErrorIs(t, err, ErrInvalidDisclosure)
}

func TestPresentReadsReferencesFromEncoded(t *testing.T) {
	keys := newTestKeys(t)

	issued, err := Issue(t.Context(), &IssueOptions{
		Claims:      map[string]any{"given_name": "John", "address": map[string]any{"street_address": "123 Main St", "locality": "Anytown"}},
		Disclosable: []claimspath.Pointer{{claimspath.Key("given_name")}, {claimspath.Key("address"), claimspath.Key("street_address")}, {claimspath.Key("address")}},
		Key:         keys.issuer,
		Algorithm:   jose.ES256,
	})

	require.NoError(t, err)

	given, street, address := findTestDisclosure(t, issued, "given_name"), findTestDisclosure(t, issued, "street_address"), findTestDisclosure(t, issued, "address")

	testCases := []struct {
		name     string
		selected []*Disclosure
		err      error
	}{
		{"ShouldPassParentWithoutValue", []*Disclosure{{Encoded: address.Encoded}, street}, nil},
		{"ShouldFailChildReferencedOnlyByEditedValue", []*Disclosure{street, {Encoded: given.Encoded, Value: map[string]any{ClaimSD: []any{street.Digest}}}}, ErrUnreferencedDisclosure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			presentation, err := issued.Present(tc.selected, nil)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Empty(t, presentation)

				return
			}

			require.NoError(t, err)

			verified, err := Verify(t.Context(), presentation, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

			require.NoError(t, err)
			assert.NotNil(t, verified.Payload["address"])
		})
	}
}

func findTestDisclosure(t *testing.T, issued *SDJWT, name string) *Disclosure {
	t.Helper()

	for _, disclosure := range issued.Disclosures {
		if disclosure.Name == name {
			return disclosure
		}
	}

	require.FailNow(t, "disclosure not found", name)

	return nil
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
