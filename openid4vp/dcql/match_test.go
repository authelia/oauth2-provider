// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatch_Claims(t *testing.T) {
	testCases := []struct {
		name     string
		claims   string
		expected *Match
		err      error
	}{
		{"ShouldMatchWithoutClaims", ``, &Match{ClaimSet: -1}, nil},
		{"ShouldMatchNestedPath", `,"claims":[{"path":["address","country"]}]`, &Match{ClaimSet: -1}, nil},
		{"ShouldMatchAndReportIDs", `,"claims":[{"id":"c","path":["address","country"]},{"path":["given_name"]}]`, &Match{ClaimSet: -1, ClaimIDs: []string{"c"}}, nil},
		{"ShouldFailMissing", `,"claims":[{"path":["missing"]}]`, nil, ErrClaimMissing},
		{"ShouldMatchStringValue", `,"claims":[{"path":["address","country"],"values":["DE"]}]`, &Match{ClaimSet: -1}, nil},
		{"ShouldFailStringValue", `,"claims":[{"path":["address","country"],"values":["FR"]}]`, nil, ErrClaimValueMismatch},
		{"ShouldMatchIntegerValue", `,"claims":[{"path":["age"],"values":[34]}]`, &Match{ClaimSet: -1}, nil},
		{"ShouldFailIntegerAsString", `,"claims":[{"path":["age"],"values":["34"]}]`, nil, ErrClaimValueMismatch},
		{"ShouldFailOtherInteger", `,"claims":[{"path":["age"],"values":[35]}]`, nil, ErrClaimValueMismatch},
		{"ShouldMatchBooleanValue", `,"claims":[{"path":["over_18"],"values":[true]}]`, &Match{ClaimSet: -1}, nil},
		{"ShouldFailBooleanAsInteger", `,"claims":[{"path":["over_18"],"values":[1]}]`, nil, ErrClaimValueMismatch},
		{"ShouldFailBooleanFalse", `,"claims":[{"path":["over_18"],"values":[false]}]`, nil, ErrClaimValueMismatch},
		{"ShouldFailStringAsBoolean", `,"claims":[{"path":["given_name"],"values":[true]}]`, nil, ErrClaimValueMismatch},
		{"ShouldMatchWildcardValue", `,"claims":[{"path":["nationalities",null],"values":["FR"]}]`, &Match{ClaimSet: -1}, nil},
		{"ShouldFailIndexOutOfRange", `,"claims":[{"path":["nationalities",2]}]`, nil, ErrClaimMissing},
		{"ShouldFailKeyOnString", `,"claims":[{"path":["given_name","x"]}]`, nil, ErrClaimMissing},
		{"ShouldFailObjectValue", `,"claims":[{"path":["address"],"values":["DE"]}]`, nil, ErrClaimValueMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			query := parseCredentialQuery(t, tc.claims)

			actual, err := query.Match(context.Background(), testCredential(t), nil)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, actual)
			}
		})
	}
}

func TestMatch_ClaimValueNumbers(t *testing.T) {
	testCases := []struct {
		name     string
		claim    any
		expected bool
	}{
		{"ShouldMatchJSONNumber", json.Number("123456789012345678901234567890"), true},
		{"ShouldNotMatchFractionJSONNumber", json.Number("123456789012345678901234567890.0"), false},
		{"ShouldNotMatchFloat", float64(1), false},
		{"ShouldNotMatchString", "123456789012345678901234567890", false},
	}

	query := parseCredentialQuery(t, `,"claims":[{"path":["n"],"values":[123456789012345678901234567890]}]`)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			credential := &Credential{Format: FormatSDJWTVC, Types: []string{testVCT}, Claims: map[string]any{"n": tc.claim}, HolderBound: true}

			_, err := query.Match(context.Background(), credential, nil)

			if tc.expected {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrClaimValueMismatch)
			}
		})
	}
}

func TestMatch_ClaimSets(t *testing.T) {
	testCases := []struct {
		name     string
		claims   map[string]any
		expected *Match
		err      error
	}{
		{"ShouldReportSecondOption", map[string]any{"c": "x"}, &Match{ClaimSet: 1, ClaimIDs: []string{"c"}}, nil},
		{"ShouldReportFirstOption", map[string]any{"a": "x", "b": "x", "c": "x"}, &Match{ClaimSet: 0, ClaimIDs: []string{"a", "b"}}, nil},
		{"ShouldFailPartialFirstOption", map[string]any{"a": "x"}, nil, ErrClaimSetsUnsatisfied},
		{"ShouldFailNone", map[string]any{}, nil, ErrClaimSetsUnsatisfied},
	}

	query := parseCredentialQuery(t, `,"claims":[{"id":"a","path":["a"]},{"id":"b","path":["b"]},{"id":"c","path":["c"]}],"claim_sets":[["a","b"],["c"]]`)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			credential := &Credential{Format: FormatSDJWTVC, Types: []string{testVCT}, Claims: tc.claims, HolderBound: true}

			actual, err := query.Match(context.Background(), credential, nil)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, actual)
			}
		})
	}
}

func TestMatch_Format(t *testing.T) {
	query := parseCredentialQuery(t, ``)

	credential := testCredential(t)
	credential.Format = "other"

	actual, err := query.Match(context.Background(), credential, nil)

	assert.ErrorIs(t, err, ErrFormatMismatch)
	assert.Nil(t, actual)
}

func TestMatch_FormatNotConfigured(t *testing.T) {
	query := parseCredentialQuery(t, ``)

	actual, err := query.Match(context.Background(), testCredential(t), &MatchOptions{Formats: []Format{&testFormat{identifier: "mso_mdoc"}}})

	assert.ErrorIs(t, err, ErrFormatMismatch)
	assert.Nil(t, actual)
}

func TestMatch_Type(t *testing.T) {
	errResolver := errors.New("resolver failed")

	testCases := []struct {
		name     string
		types    []string
		resolver TypeResolver
		err      error
		wrapped  error
	}{
		{"ShouldMatchAKAVCT", []string{"urn:a", "urn:b"}, nil, nil, nil},
		{"ShouldMatchVCT", []string{"urn:b"}, nil, nil, nil},
		{"ShouldFailOtherType", []string{"urn:a"}, nil, ErrTypeMismatch, nil},
		{"ShouldFailNoTypes", nil, nil, ErrTypeMismatch, nil},
		{"ShouldMatchResolver", []string{"urn:a"}, &testResolver{matched: true}, nil, nil},
		{"ShouldFailResolverFalse", []string{"urn:a"}, &testResolver{}, ErrTypeMismatch, nil},
		{"ShouldFailResolverError", []string{"urn:a"}, &testResolver{err: errResolver}, ErrTypeMismatch, errResolver},
	}

	query := &CredentialQuery{ID: "pid", Format: FormatSDJWTVC, Meta: map[string]any{MetaVCTValues: []any{"urn:b"}}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			credential := &Credential{Format: FormatSDJWTVC, Types: tc.types, HolderBound: true}

			actual, err := query.Match(context.Background(), credential, &MatchOptions{Types: tc.resolver})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)

				if tc.wrapped != nil {
					assert.ErrorIs(t, err, tc.wrapped)
				}

				assert.Nil(t, actual)
			} else {
				require.NoError(t, err)
				assert.Equal(t, &Match{ClaimSet: -1}, actual)
			}
		})
	}
}

func TestMatch_TypeOtherRequested(t *testing.T) {
	query := &CredentialQuery{ID: "pid", Format: FormatSDJWTVC, Meta: map[string]any{MetaVCTValues: []string{"urn:x", "urn:c"}}}

	_, errMatch := query.Match(context.Background(), &Credential{Format: FormatSDJWTVC, Types: []string{"urn:c"}, HolderBound: true}, nil)
	_, errMismatch := query.Match(context.Background(), &Credential{Format: FormatSDJWTVC, Types: []string{"urn:a", "urn:b"}, HolderBound: true}, nil)

	assert.NoError(t, errMatch)
	assert.ErrorIs(t, errMismatch, ErrTypeMismatch)
}

func TestMatch_MalformedMeta(t *testing.T) {
	query := &CredentialQuery{ID: "pid", Format: FormatSDJWTVC, Meta: map[string]any{MetaVCTValues: []any{1}}}

	actual, err := query.Match(context.Background(), &Credential{Format: FormatSDJWTVC, Types: []string{testVCT}, HolderBound: true}, nil)

	assert.ErrorIs(t, err, ErrInvalidQuery)
	assert.NotErrorIs(t, err, ErrTypeMismatch)
	assert.Nil(t, actual)
}

func TestMatch_HolderBinding(t *testing.T) {
	required := parseCredentialQuery(t, ``)
	notRequired := parseCredentialQuery(t, `,"require_cryptographic_holder_binding":false`)

	credential := testCredential(t)
	credential.HolderBound = false

	actualRequired, errRequired := required.Match(context.Background(), credential, nil)
	actualNotRequired, errNotRequired := notRequired.Match(context.Background(), credential, nil)

	assert.ErrorIs(t, errRequired, ErrHolderBindingRequired)
	assert.Nil(t, actualRequired)
	assert.NoError(t, errNotRequired)
	assert.Equal(t, &Match{ClaimSet: -1}, actualNotRequired)
}

func TestMatch_InvalidInput(t *testing.T) {
	query := parseCredentialQuery(t, ``)

	var nilQuery *CredentialQuery

	actualNilCredential, errNilCredential := query.Match(context.Background(), nil, nil)
	actualNilQuery, errNilQuery := nilQuery.Match(context.Background(), testCredential(t), nil)

	assert.ErrorIs(t, errNilCredential, ErrFormatMismatch)
	assert.Nil(t, actualNilCredential)
	assert.ErrorIs(t, errNilQuery, ErrInvalidQuery)
	assert.Nil(t, actualNilQuery)
}

func TestQuery_Satisfied(t *testing.T) {
	optional := false

	plain := &Query{Credentials: []CredentialQuery{{ID: "a"}, {ID: "b", Multiple: true}}}
	sets := &Query{
		Credentials: []CredentialQuery{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}},
		CredentialSets: []CredentialSetQuery{
			{Options: [][]string{{"a", "b"}, {"c"}}},
			{Options: [][]string{{"d"}}, Required: &optional},
		},
	}

	testCases := []struct {
		name      string
		query     *Query
		presented map[string]int
		err       error
	}{
		{"ShouldSatisfyAll", plain, map[string]int{"a": 1, "b": 2}, nil},
		{"ShouldFailMultipleNotAllowed", plain, map[string]int{"a": 2, "b": 1}, ErrNotSatisfied},
		{"ShouldFailMultipleNotAllowedWithSets", sets, map[string]int{"c": 2}, ErrNotSatisfied},
		{"ShouldFailMultipleNotAllowedOptional", sets, map[string]int{"c": 1, "d": 2}, ErrNotSatisfied},
		{"ShouldFailOneMissing", plain, map[string]int{"a": 1}, ErrNotSatisfied},
		{"ShouldFailZeroCount", plain, map[string]int{"a": 1, "b": 0}, ErrNotSatisfied},
		{"ShouldFailNone", plain, map[string]int{}, ErrNotSatisfied},
		{"ShouldFailUnknownID", plain, map[string]int{"a": 1, "b": 1, "x": 1}, ErrNotSatisfied},
		{"ShouldSatisfySecondOption", sets, map[string]int{"c": 1}, nil},
		{"ShouldSatisfyFirstOption", sets, map[string]int{"a": 1, "b": 1}, nil},
		{"ShouldSatisfyWithOptional", sets, map[string]int{"c": 1, "d": 1}, nil},
		{"ShouldFailPartialOption", sets, map[string]int{"a": 1}, ErrNotSatisfied},
		{"ShouldFailOnlyOptional", sets, map[string]int{"d": 1}, ErrNotSatisfied},
		{"ShouldFailUnknownIDWithSets", sets, map[string]int{"c": 1, "x": 1}, ErrNotSatisfied},
		{"ShouldSatisfyOptionalOnlySet", &Query{Credentials: []CredentialQuery{{ID: "d"}}, CredentialSets: []CredentialSetQuery{{Options: [][]string{{"d"}}, Required: &optional}}}, map[string]int{}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.query.Satisfied(tc.presented)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func parseCredentialQuery(t *testing.T, extra string) *CredentialQuery {
	t.Helper()

	query, err := Parse(fmt.Appendf(nil, testQueryTemplate, credential(extra)))

	require.NoError(t, err)

	return &query.Credentials[0]
}

func testCredential(t *testing.T) *Credential {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader([]byte(testCredentialClaims)))
	decoder.UseNumber()

	var claims map[string]any

	require.NoError(t, decoder.Decode(&claims))

	return &Credential{Format: FormatSDJWTVC, Types: []string{testVCT}, Claims: claims, HolderBound: true}
}

type testResolver struct {
	matched bool
	err     error
}

func (r *testResolver) ResolveType(_ context.Context, _ string, _ *Credential) (bool, error) {
	return r.matched, r.err
}
