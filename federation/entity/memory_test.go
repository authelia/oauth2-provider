// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestMemorySubordinateStorage(t *testing.T) {
	t.Run("ShouldReturnTheSubordinates", func(t *testing.T) {
		store := entity.NewMemorySubordinateStorage(testListed()...)

		got, err := store.GetSubordinate(t.Context(), testProviderID)
		require.NoError(t, err)

		assert.Equal(t, testListed()[1], got)

		listed, err := store.ListSubordinates(t.Context())
		require.NoError(t, err)

		expected := testListings()

		assert.Equal(t, []entity.SubordinateListing{expected[3], expected[2], expected[1], expected[0]}, listed)
	})

	t.Run("ShouldReturnNotFound", func(t *testing.T) {
		store := entity.NewMemorySubordinateStorage(testListed()...)

		for _, id := range []string{testOtherID, "", testLeafID + "/", "https://RP.example"} {
			got, err := store.GetSubordinate(t.Context(), id)

			assert.Nil(t, got)
			assert.Equal(t, federation.ErrNotFound, err)
		}
	})

	t.Run("ShouldListAnEmptySliceWhichIsNotNil", func(t *testing.T) {
		listed, err := entity.NewMemorySubordinateStorage().ListSubordinates(t.Context())
		require.NoError(t, err)

		assert.NotNil(t, listed)
		assert.Empty(t, listed)
	})

	t.Run("ShouldIgnoreNilAndKeepTheLastOfAnIdentifier", func(t *testing.T) {
		first, second := &entity.Subordinate{EntityID: testLeafID, EntityTypes: []string{"a"}}, &entity.Subordinate{EntityID: testLeafID, EntityTypes: []string{"b"}}

		store := entity.NewMemorySubordinateStorage(nil, first, nil, second)

		store.Put(nil)

		listed, err := store.ListSubordinates(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []entity.SubordinateListing{{EntityID: testLeafID, EntityTypes: []string{"b"}}}, listed)
	})

	t.Run("ShouldPutAndDelete", func(t *testing.T) {
		store := entity.NewMemorySubordinateStorage()

		store.Put(&entity.Subordinate{EntityID: testLeafID})
		store.Put(&entity.Subordinate{EntityID: testLeafID, EntityTypes: []string{"a"}})
		store.Put(&entity.Subordinate{EntityID: testOtherID})

		got, err := store.GetSubordinate(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, []string{"a"}, got.EntityTypes)

		store.Delete(testLeafID)
		store.Delete(testLeafID)
		store.Delete("unknown")

		_, err = store.GetSubordinate(t.Context(), testLeafID)
		assert.Equal(t, federation.ErrNotFound, err)

		listed, err := store.ListSubordinates(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []entity.SubordinateListing{{EntityID: testOtherID}}, listed)
	})

	t.Run("ShouldKeepTheDifferenceOfNilAndEmpty", func(t *testing.T) {
		store := entity.NewMemorySubordinateStorage(
			&entity.Subordinate{EntityID: testLeafID, EntityTypes: []string{}, MetadataPolicyCrit: []string{}, Metadata: federation.Metadata{}, Extra: map[string]any{}},
			&entity.Subordinate{EntityID: testOtherID},
		)

		got, err := store.GetSubordinate(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.NotNil(t, got.EntityTypes)
		assert.NotNil(t, got.MetadataPolicyCrit)
		assert.NotNil(t, got.Metadata)
		assert.NotNil(t, got.Extra)

		got, err = store.GetSubordinate(t.Context(), testOtherID)
		require.NoError(t, err)

		assert.Equal(t, &entity.Subordinate{EntityID: testOtherID}, got)
	})

	t.Run("ShouldShareNoMemory", func(t *testing.T) {
		f := federationtest.New(t)

		expected := func() []byte {
			data, err := json.Marshal(testShared(t, f))
			require.NoError(t, err)

			return data
		}()

		given := testShared(t, f)

		store := entity.NewMemorySubordinateStorage(given)

		testScribble(given)

		first, err := store.GetSubordinate(t.Context(), testIntermediateID)
		require.NoError(t, err)

		data, err := json.Marshal(first)
		require.NoError(t, err)

		assert.JSONEq(t, string(expected), string(data))
		assert.Contains(t, string(data), `"default_max_age":9007199254740993`)

		testScribble(first)

		listed, err := store.ListSubordinates(t.Context())
		require.NoError(t, err)
		require.Len(t, listed, 1)

		yes := true

		assert.Equal(t, entity.SubordinateListing{EntityID: testIntermediateID, EntityTypes: []string{federation.EntityTypeFederationEntity}, Intermediate: &yes}, listed[0])

		listed[0].EntityTypes[0], *listed[0].Intermediate = "scribbled", false

		listed, err = store.ListSubordinates(t.Context())
		require.NoError(t, err)

		assert.Equal(t, entity.SubordinateListing{EntityID: testIntermediateID, EntityTypes: []string{federation.EntityTypeFederationEntity}, Intermediate: &yes}, listed[0])

		second, err := store.GetSubordinate(t.Context(), testIntermediateID)
		require.NoError(t, err)

		data, err = json.Marshal(second)
		require.NoError(t, err)

		assert.JSONEq(t, string(expected), string(data))
		assert.Contains(t, string(data), `"default_max_age":9007199254740993`)

		put := testShared(t, f)

		store.Put(put)

		testScribble(put)

		third, err := store.GetSubordinate(t.Context(), testIntermediateID)
		require.NoError(t, err)

		data, err = json.Marshal(third)
		require.NoError(t, err)

		assert.JSONEq(t, string(expected), string(data))
		assert.Contains(t, string(data), `"default_max_age":9007199254740993`)
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		f := federationtest.New(t)

		store := entity.NewMemorySubordinateStorage(testShared(t, f))

		var wg sync.WaitGroup

		for i := range 8 {
			wg.Go(func() {
				for range 100 {
					switch i % 4 {
					case 0:
						got, err := store.GetSubordinate(t.Context(), testIntermediateID)

						if assert.NoError(t, err) {
							testScribble(got)
						}
					case 1:
						listed, err := store.ListSubordinates(t.Context())

						assert.NoError(t, err)

						for _, got := range listed {
							if got.EntityID == testIntermediateID {
								got.EntityTypes[0], *got.Intermediate = "scribbled", false
							}
						}
					case 2:
						store.Put(testShared(t, f))
					default:
						store.Put(&entity.Subordinate{EntityID: testOtherID})
						store.Delete(testOtherID)
					}
				}
			})
		}

		wg.Wait()
	})
}

func testShared(t *testing.T, f *federationtest.Federation) (subordinate *entity.Subordinate) {
	t.Helper()

	subordinate = testFullSubordinate(t, f)

	keys, err := testEntitySigner(f, testLeafID).PublicKeys(t.Context())
	require.NoError(t, err)

	subordinate.Metadata = federation.Metadata{
		federation.EntityTypeOpenIDRelyingParty: {
			"client_name":     "Named",
			"contacts":        []any{"a@rp.example", map[string]any{"nested": []any{"b"}}},
			"redirect_uris":   []string{"https://rp.example/callback"},
			"grant_types":     json.RawMessage(`["authorization_code"]`),
			"jwks":            keys,
			"default_max_age": 9007199254740993,
			"numbers":         []int{1, 2},
		},
	}
	subordinate.Constraints = &federation.Constraints{
		MaxPathLength:      new(int),
		NamingConstraints:  &federation.NamingConstraints{Permitted: []string{".example"}, Excluded: []string{"bad.example"}},
		AllowedEntityTypes: &[]string{federation.EntityTypeOpenIDRelyingParty},
	}
	subordinate.Extra = map[string]any{testExtraClaim: map[string]any{"tiers": []any{"gold"}}}

	return subordinate
}

func testScribble(s *entity.Subordinate) {
	const scribbled = "scribbled"

	for i := range s.JWKS {
		s.JWKS[i] = 'x'
	}

	testScribbleMetadata(s.Metadata)

	for _, parameter := range s.MetadataPolicy[federation.EntityTypeOpenIDRelyingParty] {
		for operator, value := range parameter {
			for i := range value {
				value[i] = 'x'
			}

			parameter[operator+scribbled] = nil
		}
	}

	s.MetadataPolicy[scribbled] = nil
	s.MetadataPolicyCrit[0] = scribbled

	*s.Constraints.MaxPathLength = 99
	s.Constraints.NamingConstraints.Permitted[0] = scribbled
	s.Constraints.NamingConstraints.Excluded[0] = scribbled
	(*s.Constraints.AllowedEntityTypes)[0] = scribbled

	s.EntityTypes[0] = scribbled
	*s.Intermediate = !*s.Intermediate

	if tier, ok := s.Extra[testExtraClaim].(map[string]any); ok {
		if tiers, ok := tier["tiers"].([]any); ok {
			tiers[0] = scribbled
		}

		tier[scribbled] = true
	}

	s.Extra[scribbled] = true
	s.EntityID = scribbled
}

func testScribbleMetadata(metadata federation.Metadata) {
	const scribbled = "scribbled"

	parameters := metadata[federation.EntityTypeOpenIDRelyingParty]

	if contacts, ok := parameters["contacts"].([]any); ok {
		if nested, ok := contacts[1].(map[string]any); ok {
			if values, ok := nested["nested"].([]any); ok {
				values[0] = scribbled
			}

			nested[scribbled] = true
		}

		contacts[0] = scribbled
	}

	switch uris := parameters["redirect_uris"].(type) {
	case []string:
		uris[0] = scribbled
	case []any:
		uris[0] = scribbled
	}

	switch types := parameters["grant_types"].(type) {
	case json.RawMessage:
		types[2] = 'x'
	case []any:
		types[0] = scribbled
	}

	switch keys := parameters["jwks"].(type) {
	case *jose.JSONWebKeySet:
		keys.Keys = nil
	case map[string]any:
		keys["keys"] = scribbled
	}

	switch numbers := parameters["numbers"].(type) {
	case []int:
		numbers[0] = 99
	case []any:
		numbers[0] = scribbled
	}

	parameters[scribbled] = true
	metadata[scribbled] = map[string]any{}
}
