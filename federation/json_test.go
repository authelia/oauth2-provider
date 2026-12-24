// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

func TestConstraintsUnmarshalJSON(t *testing.T) {
	zero, two := 0, 2

	type stored struct {
		ID          string
		Constraints *federation.Constraints
	}

	testCases := []struct {
		name string
		have *federation.Constraints
	}{
		{"ShouldKeepNoConstraints", nil},
		{"ShouldKeepConstraintsWithoutAConstraint", &federation.Constraints{}},
		{"ShouldKeepMaxPathLengthOfZero", &federation.Constraints{MaxPathLength: &zero}},
		{"ShouldKeepMaxPathLength", &federation.Constraints{MaxPathLength: &two}},
		{"ShouldKeepNamingConstraintsWithoutALists", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{}}},
		{"ShouldKeepPermittedWhichIsEmpty", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{}}}},
		{"ShouldKeepExcluded", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{"a.example.com", ".b.example.com"}}}},
		{"ShouldKeepAllowedEntityTypesWhichAreEmpty", &federation.Constraints{AllowedEntityTypes: &[]string{}}},
		{"ShouldKeepEveryConstraint", &federation.Constraints{MaxPathLength: &zero, NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example.com"}, Excluded: []string{"a.example.com"}}, AllowedEntityTypes: &[]string{"openid_provider"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(stored{"https://rp.example", tc.have})
			require.NoError(t, err)

			var actual stored

			require.NoError(t, json.Unmarshal(data, &actual))

			assert.Equal(t, tc.have, actual.Constraints)

			if tc.have == nil {
				return
			}

			data, err = json.Marshal(*tc.have)
			require.NoError(t, err)

			var value federation.Constraints

			require.NoError(t, json.Unmarshal(data, &value))

			assert.Equal(t, *tc.have, value)
		})
	}

	refused := []struct {
		name string
		have string
	}{
		{"ShouldRefuseNull", `null`},
		{"ShouldRefuseArray", `[]`},
		{"ShouldRefuseMaxPathLengthWhichIsNegative", `{"max_path_length":-1}`},
		{"ShouldRefuseMaxPathLengthWhichIsAString", `{"max_path_length":"1"}`},
		{"ShouldRefuseMaxPathLengthWhichIsNull", `{"max_path_length":null}`},
		{"ShouldRefuseNamingConstraintsWhichAreAnArray", `{"naming_constraints":[]}`},
		{"ShouldRefuseNameWhichIsNotAHostName", `{"naming_constraints":{"permitted":["https://example.com"]}}`},
		{"ShouldRefuseAllowedEntityTypesWithFederationEntity", `{"allowed_entity_types":["federation_entity"]}`},
		{"ShouldRefuseAllowedEntityTypesWhichAreAString", `{"allowed_entity_types":"openid_provider"}`},
		{"ShouldRefuseMemberNameWhichIsRepeated", `{"max_path_length":1,"max_path_length":2}`},
		{"ShouldRefuseGoFieldNames", `{"MaxPathLength":1}`},
		{"ShouldRefuseGoFieldNamesOfNamingConstraints", `{"naming_constraints":{"Permitted":[".example.com"]}}`},
		{"ShouldRefuseNamingConstraintsListNameInAnotherCase", `{"naming_constraints":{"EXCLUDED":[]}}`},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			actual := federation.Constraints{MaxPathLength: &two}

			err := actual.UnmarshalJSON([]byte(tc.have))

			assert.Error(t, err)
			assert.Equal(t, federation.Constraints{MaxPathLength: &two}, actual)
		})
	}

	ignored := []struct {
		name     string
		have     string
		expected federation.Constraints
	}{
		{"ShouldIgnoreConstraintWhichIsNotUnderstood", `{"max_path_length":2,"x_other":true}`, federation.Constraints{MaxPathLength: &two}},
		{"ShouldIgnoreNamingConstraintsMemberWhichIsNotUnderstood", `{"naming_constraints":{"other":1}}`, federation.Constraints{NamingConstraints: &federation.NamingConstraints{}}},
	}

	for _, tc := range ignored {
		t.Run(tc.name, func(t *testing.T) {
			var actual federation.Constraints

			require.NoError(t, json.Unmarshal([]byte(tc.have), &actual))

			assert.Equal(t, tc.expected, actual)
		})
	}

	t.Run("ShouldReplaceEveryConstraint", func(t *testing.T) {
		actual := federation.Constraints{MaxPathLength: &two, AllowedEntityTypes: &[]string{"openid_provider"}}

		require.NoError(t, json.Unmarshal([]byte(`{"naming_constraints":{"excluded":["a.example.com"]}}`), &actual))

		assert.Equal(t, federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{"a.example.com"}}}, actual)
	})
}

func TestNamingConstraintsUnmarshalJSON(t *testing.T) {
	testCases := []struct {
		name string
		have federation.NamingConstraints
	}{
		{"ShouldKeepNoList", federation.NamingConstraints{}},
		{"ShouldKeepListsWhichAreEmpty", federation.NamingConstraints{Permitted: []string{}, Excluded: []string{}}},
		{"ShouldKeepPermitted", federation.NamingConstraints{Permitted: []string{".example.com"}}},
		{"ShouldKeepBothLists", federation.NamingConstraints{Permitted: []string{".example.com"}, Excluded: []string{"a.example.com"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.have)
			require.NoError(t, err)

			actual := federation.NamingConstraints{Permitted: []string{"other.example.com"}, Excluded: []string{"other.example.com"}}

			require.NoError(t, json.Unmarshal(data, &actual))

			assert.Equal(t, tc.have, actual)
		})
	}

	refused := []struct {
		name string
		have string
	}{
		{"ShouldRefuseNull", `null`},
		{"ShouldRefuseString", `"example.com"`},
		{"ShouldRefusePermittedWhichIsAString", `{"permitted":".example.com"}`},
		{"ShouldRefuseNameWhichIsNotAHostName", `{"excluded":["..example.com"]}`},
		{"ShouldRefuseGoFieldNames", `{"Permitted":[".example.com"]}`},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			var actual federation.NamingConstraints

			err := actual.UnmarshalJSON([]byte(tc.have))

			assert.Error(t, err)
			assert.Equal(t, federation.NamingConstraints{}, actual)
		})
	}
}

func TestTrustMarkOwnerUnmarshalJSON(t *testing.T) {
	s := testNewSimple(t)

	keys := s.im.TrustAnchor().Keys

	testCases := []struct {
		name     string
		have     federation.TrustMarkOwner
		expected int
	}{
		{"ShouldKeepOwner", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: keys}, len(keys.Keys)},
		{"ShouldKeepOwnerWithoutKeys", federation.TrustMarkOwner{Subject: testMarkOwnerID}, 0},
		{"ShouldKeepOwnerWithAnEmptySetOfKeys", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: &jose.JSONWebKeySet{}}, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(map[string]federation.TrustMarkOwner{testMarkOwned: tc.have})
			require.NoError(t, err)

			var actual map[string]federation.TrustMarkOwner

			require.NoError(t, json.Unmarshal(data, &actual))

			owner := actual[testMarkOwned]

			assert.Equal(t, tc.have.Subject, owner.Subject)
			require.NotNil(t, owner.JWKS)
			assert.Len(t, owner.JWKS.Keys, tc.expected)

			again, err := json.Marshal(actual)
			require.NoError(t, err)

			assert.JSONEq(t, string(data), string(again))
		})
	}

	public, err := json.Marshal(keys)
	require.NoError(t, err)

	refused := []struct {
		name string
		have string
	}{
		{"ShouldRefuseNull", `null`},
		{"ShouldRefuseArray", `[]`},
		{"ShouldRefuseOwnerWithoutSubject", `{"jwks":` + string(public) + `}`},
		{"ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", `{"sub":"tmo","jwks":` + string(public) + `}`},
		{"ShouldRefuseOwnerWithoutKeys", `{"sub":"https://tmo.example"}`},
		{"ShouldRefuseKeysWhichAreNotAJWKSet", `{"sub":"https://tmo.example","jwks":[]}`},
		{"ShouldRefuseGoFieldNames", `{"Subject":"https://tmo.example","JWKS":` + string(public) + `}`},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			var actual federation.TrustMarkOwner

			err := actual.UnmarshalJSON([]byte(tc.have))

			assert.Error(t, err)
			assert.Equal(t, federation.TrustMarkOwner{}, actual)
		})
	}
}

func TestJSONRoundTrip(t *testing.T) {
	s := testNewSimple(t)

	one := 1

	keys := s.im.TrustAnchor().Keys

	type stored struct {
		Anchor      federation.TrustAnchor
		Constraints *federation.Constraints
		Naming      federation.NamingConstraints
		Owners      map[string]federation.TrustMarkOwner
		Marks       []federation.TrustMarkEntry
		Policy      federation.MetadataPolicy
		Metadata    federation.Metadata
		Historical  []federation.HistoricalKey
	}

	have := stored{
		Anchor:      federation.TrustAnchor{EntityID: testAnchorID, Keys: keys},
		Constraints: &federation.Constraints{MaxPathLength: &one, NamingConstraints: &federation.NamingConstraints{Excluded: []string{"evil.example.org"}}, AllowedEntityTypes: &[]string{"openid_relying_party"}},
		Naming:      federation.NamingConstraints{Permitted: []string{".example.org"}},
		Owners:      map[string]federation.TrustMarkOwner{testMarkOwned: {Subject: testMarkOwnerID, JWKS: keys}},
		Marks:       []federation.TrustMarkEntry{{Type: testMarkOwned, TrustMark: "a.b.c"}},
		Policy:      federation.MetadataPolicy{"openid_relying_party": {"grant_types": {"subset_of": json.RawMessage(`["authorization_code"]`)}}},
		Metadata:    federation.Metadata{"openid_relying_party": {"client_name": "Example"}},
		Historical:  []federation.HistoricalKey{{Key: keys.Keys[0], IssuedAt: 1, ExpiresAt: 2, NotBefore: 1, Revoked: &federation.KeyRevocation{RevokedAt: 2, Reason: federation.ReasonSuperseded}}},
	}

	data, err := json.Marshal(have)
	require.NoError(t, err)

	var actual stored

	require.NoError(t, json.Unmarshal(data, &actual))

	assert.Equal(t, have.Constraints, actual.Constraints)
	assert.Equal(t, have.Naming, actual.Naming)
	assert.Equal(t, have.Marks, actual.Marks)
	assert.Equal(t, have.Policy, actual.Policy)
	assert.Equal(t, have.Metadata, actual.Metadata)
	assert.Equal(t, have.Anchor.EntityID, actual.Anchor.EntityID)
	assert.Equal(t, testMarkOwnerID, actual.Owners[testMarkOwned].Subject)
	require.Len(t, actual.Historical, 1)
	assert.Equal(t, have.Historical[0].Revoked, actual.Historical[0].Revoked)

	again, err := json.Marshal(actual)
	require.NoError(t, err)

	assert.JSONEq(t, string(data), string(again))
}
