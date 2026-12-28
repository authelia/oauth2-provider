// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestSpecificationTrustChain(t *testing.T) {
	const (
		now     = 1568350000
		expires = 1568397247
		op      = "https://op.umu.se"
		anchor  = "https://edugain.geant.org"
	)

	configurations := []struct {
		id     string
		figure int
	}{{op, 56}, {"https://umu.se", 58}, {"https://swamid.se", 62}, {anchor, 66}}

	keys, kids := map[string]*ecdsa.PrivateKey{}, map[string]string{}

	for _, configuration := range configurations {
		claims := testAppendixFigure(t, configuration.figure)

		require.Equal(t, configuration.id, claims[claimIssuer])
		require.Equal(t, configuration.id, claims[claimSubject])

		kid := testFigureKeyID(t, claims)

		require.NotContains(t, keys, kid)

		keys[kid], kids[configuration.id] = testECKey(t, elliptic.P256()), kid
	}

	sign := func(figure int) (compact string) {
		claims := testAppendixFigure(t, figure)

		issuer, subject := claims[claimIssuer].(string), claims[claimSubject].(string)

		require.Contains(t, kids, issuer)
		require.Equal(t, kids[subject], testFigureKeyID(t, claims))

		claims[claimJWKS] = map[string]any{jwkSetKeys: []any{testJWK(t, keys[kids[subject]].Public(), kids[subject])}}

		return testSignWith(t, keys[kids[issuer]], kids[issuer], claims)
	}

	// Section 3.2, step 6.
	for _, link := range [][2]int{{56, 60}, {58, 64}, {62, 68}} {
		assert.Contains(t, testAppendixFigure(t, link[0])[claimAuthorityHints], testAppendixFigure(t, link[1])[claimIssuer])
	}

	anchors := []TrustAnchor{{EntityID: anchor, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys[kids[anchor]].Public(), KeyID: kids[anchor]}}}}}

	for _, figures := range [][]int{{56, 60, 64, 68}, {56, 60, 64, 68, 66}} {
		raw := make([]string, len(figures))

		for i, figure := range figures {
			raw[i] = sign(figure)
		}

		// Section 10.2.
		chain, err := ValidateTrustChain(raw, anchors, testOptions(now))
		require.NoError(t, err)

		assert.Equal(t, op, chain.Subject)
		assert.Equal(t, anchor, chain.TrustAnchor)
		assert.Equal(t, time.Unix(expires, 0), chain.ExpiresAt)
		assert.Equal(t, raw, chain.Raw())

		require.Len(t, chain.Metadata, 1)

		resolved := chain.Metadata[EntityTypeOpenIDProvider]

		var expected map[string]any

		require.NoError(t, json.Unmarshal(testAppendixFile(t, 69), &expected))

		// Sections 6.1.3 and 6.1.3.1.5: no order is defined for a merged operator value or for an intersection.
		for _, parameter := range []string{"contacts", "id_token_signing_alg_values_supported", "token_endpoint_auth_methods_supported"} {
			assert.ElementsMatch(t, expected[parameter], resolved[parameter], parameter)

			delete(expected, parameter)
			delete(resolved, parameter)
		}

		// Section 6.1.4.2.
		assert.JSONEq(t, encodeJSON(t, expected), encodeJSON(t, resolved))
	}
}

func TestSpecificationFigure4(t *testing.T) {
	var header struct {
		TrustChain []string `json:"trust_chain"`
	}

	raw, err := os.ReadFile(filepath.Join(testFixtures, "figure4_trust_chain.json"))
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(raw, &header))
	require.Len(t, header.TrustChain, 4)

	data, err := json.Marshal(testDecodeSegment(t, header.TrustChain[3], 1)[claimJWKS])
	require.NoError(t, err)

	keys := &jose.JSONWebKeySet{}

	require.NoError(t, json.Unmarshal(data, keys))

	anchors := []TrustAnchor{{EntityID: "https://trust-anchor.example.org", Keys: keys}}

	for _, statements := range [][]string{header.TrustChain, header.TrustChain[:3]} {
		chain, err := ValidateTrustChain(statements, anchors, testOptions(1767800000))
		require.NoError(t, err)

		assert.Equal(t, "https://credential_issuer.example.org", chain.Subject)
		assert.Equal(t, "https://trust-anchor.example.org", chain.TrustAnchor)
		assert.Equal(t, time.Unix(1768010984, 0), chain.ExpiresAt)
		assert.Equal(t, statements, chain.Raw())
		assert.Len(t, chain.Statements, len(statements))
		assert.Contains(t, chain.Metadata, "openid_credential_issuer")
		assert.Contains(t, chain.Metadata, EntityTypeFederationEntity)
	}

	_, err = ValidateTrustChain(header.TrustChain, anchors, testOptions(1768010984))

	testAssertCode(t, err, ErrInvalidTrustChain)
}

func TestValidateTrustChain(t *testing.T) {
	const (
		notKnown     = "The JWT is signed with a key which is not known."
		notValid     = "The JWT signature is not valid."
		notStatement = "of the Trust Chain is not a Subordinate Statement."
		notLinked    = "is not the Claim 'sub' of the next."
		notHinted    = "The Claim 'authority_hints' of the subject of the Trust Chain does not name the issuer"
		notTrusted   = "The Trust Chain does not end at a Trust Anchor which is trusted."
		notOnce      = "The Trust Chain has an Entity Identifier more than once."
		notFulfilled = "The Trust Chain does not fulfill the constraints of the Subordinate Statement at index"
	)

	testCases := []struct {
		name     string
		build    func(t *testing.T, f *testFederation) (raw []string, anchors []TrustAnchor)
		target   *Error
		reason   string
		anchor   string
		subject  string
		expected int
	}{
		{
			"ShouldAcceptTheChainWithTheEntityConfigurationOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) { return f.chain(t, true), f.anchors() },
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldAcceptTheChainWithoutTheEntityConfigurationOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) { return f.chain(t, false), f.anchors() },
			nil, "", testAnchor, testLeaf, 3,
		},
		{
			"ShouldAcceptAChainWithoutIntermediates",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.intermediate.configuration(t, f.anchor), f.anchor.subordinate(t, f.intermediate)}, f.anchors()
			},
			nil, "", testAnchor, testIntermediate, 2,
		},
		{
			"ShouldAcceptTheEntityConfigurationOfATrustAnchorAlone",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.anchor.configuration(t, nil)}, f.anchors()
			},
			nil, "", testAnchor, testAnchor, 1,
		},
		{
			"ShouldAcceptATrustAnchorAsAnIntermediateOfAnotherTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return append(f.chain(t, false), f.other.subordinate(t, f.anchor)), []TrustAnchor{f.anchor.trusted(), f.other.trusted()}
			},
			nil, "", testOtherAnchor, testLeaf, 4,
		},
		{
			"ShouldAcceptAnotherKeyOfTheTrustAnchorWhichIsConfigured",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				rolled := testNewEntity(t, testAnchor)
				rolled.kid = "rolled"

				anchor := f.anchor.trusted()
				anchor.Keys.Keys = append(anchor.Keys.Keys, rolled.public().Keys...)

				published := map[string]any{jwkSetKeys: []any{testJWK(t, f.anchor.key.Public(), f.anchor.kid), testJWK(t, rolled.key.Public(), rolled.kid)}}

				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					rolled.subordinate(t, f.intermediate),
					f.anchor.configuration(t, nil, testSet(claimJWKS, published)),
				}, []TrustAnchor{anchor}
			},
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldRefuseAnEmptyArray",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) { return []string{}, f.anchors() },
			ErrInvalidTrustChain, "The Trust Chain has no Entity Statement.", "", "", 0,
		},
		{
			"ShouldRefuseAnAbsentArray",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) { return nil, f.anchors() },
			ErrInvalidTrustChain, "The Trust Chain has no Entity Statement.", "", "", 0,
		},
		{
			"ShouldRefuseMoreStatementsThanArePermittedBeforeAnyIsParsed",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return slices.Repeat([]string{"not a statement"}, maxChainIntermediates+4), f.anchors()
			},
			ErrInvalidTrustChain, "The Trust Chain has more Entity Statements than are permitted.", "", "", 0,
		},
		{
			"ShouldRefuseMoreIntermediatesThanArePermittedWithoutTheEntityConfigurationOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return testDeepChain(t, f, maxChainIntermediates+1), f.anchors()
			},
			ErrInvalidTrustChain, "The Trust Chain has more Intermediate Entities than are permitted.", "", "", 0,
		},
		{
			"ShouldAcceptASubjectWhoseHostHasAnUnderscoreBelowTwoIntermediates",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				subject, above := testNewEntity(t, testUnderscore), testNewEntity(t, "https://intermediate.eidas.example.org")

				return []string{
					subject.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, subject),
					above.subordinate(t, f.intermediate),
					f.anchor.subordinate(t, above),
				}, f.anchors()
			},
			nil, "", testAnchor, testUnderscore, 4,
		},
		{
			"ShouldAcceptAsManyIntermediatesAsArePermitted",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return testDeepChain(t, f, maxChainIntermediates), f.anchors()
			},
			nil, "", testAnchor, testLeaf, maxChainIntermediates + 2,
		},
		{
			"ShouldRefuseAStatementWhichIsNotAnEntityStatement",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[2] = "not a statement"

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, "The JWT is not a JWS in the JWS Compact Serialization.", "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfTheTrustAnchorSignedWithAnotherKey",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, false)

				return append(raw, f.forged.configuration(t, nil)), f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseTheStatementsOfTheTrustAnchorSignedWithAnotherKeyWhichItsEntityConfigurationHas",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.forged.subordinate(t, f.intermediate),
					f.forged.configuration(t, nil),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseTheKeyIdentifierOfTheTrustAnchorReusedByAnotherKey",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.attacker.configuration(t, f.anchor),
					f.forged.subordinate(t, f.attacker),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseAKeyOfTheEntityConfigurationOfTheTrustAnchorWhichIsNotConfigured",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				rolled := testNewEntity(t, testAnchor)
				rolled.kid = "rolled"

				published := map[string]any{jwkSetKeys: []any{testJWK(t, f.anchor.key.Public(), f.anchor.kid), testJWK(t, rolled.key.Public(), rolled.kid)}}

				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					rolled.subordinate(t, f.intermediate),
					f.anchor.configuration(t, nil, testSet(claimJWKS, published)),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notKnown, "", "", 0,
		},
		{
			"ShouldRefuseAStatementOfTheTrustAnchorSignedWithAKeyWhichItsEntityConfigurationDoesNotHave",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				rolled := testNewEntity(t, testAnchor)
				rolled.kid = "rolled"

				anchor := f.anchor.trusted()
				anchor.Keys.Keys = append(anchor.Keys.Keys, rolled.public().Keys...)

				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					rolled.subordinate(t, f.intermediate),
					f.anchor.configuration(t, nil),
				}, []TrustAnchor{anchor}
			},
			ErrInvalidTrustChain, notKnown, "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfTheTrustAnchorWhichHasAnotherKeyUnderTheKeyIdentifier",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return append(f.chain(t, false), f.anchor.configuration(t, nil, testSet(claimJWKS, f.forged.jwks(t)))), f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfATrustAnchorAloneWhichHasAnotherKeyUnderTheKeyIdentifier",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.anchor.configuration(t, nil, testSet(claimJWKS, f.forged.jwks(t)))}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldAcceptAKeyOfTheTrustAnchorWhichStatesItsUseOperationsAndAlgorithm",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				anchor := f.anchor.trusted()
				anchor.Keys.Keys[0].Use, anchor.Keys.Keys[0].KeyOps, anchor.Keys.Keys[0].Algorithm = "sig", []string{"verify"}, "ES256"

				return f.chain(t, true), []TrustAnchor{anchor}
			},
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldRefuseATrustAnchorWhichIsNotConfigured",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return f.chain(t, false), []TrustAnchor{f.other.trusted()}
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseATrustAnchorWhichIsNotConfiguredWithItsEntityConfiguration",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return f.chain(t, true), []TrustAnchor{f.other.trusted()}
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseEveryChainWithoutTrustAnchors",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) { return f.chain(t, true), nil },
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseATrustAnchorWhichDiffersInATrailingSlash",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				anchor := f.anchor.trusted()
				anchor.EntityID += "/"

				return f.chain(t, true), []TrustAnchor{anchor}
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseATrustAnchorWhichDiffersInTheCaseOfTheHost",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				anchor := f.anchor.trusted()
				anchor.EntityID = "https://TA.example.org"

				return f.chain(t, true), []TrustAnchor{anchor}
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseAChainWhichEndsAtAnUnknownTrustAnchorAboveAConfiguredOne",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return append(f.chain(t, false), f.attacker.subordinate(t, f.anchor), f.attacker.configuration(t, nil)), f.anchors()
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseAChainWhichContinuesAfterTheEntityConfigurationOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return append(f.chain(t, true), f.other.subordinate(t, f.anchor)), []TrustAnchor{f.anchor.trusted(), f.other.trusted()}
			},
			ErrInvalidTrustChain, notStatement, "", "", 0,
		},
		{
			"ShouldRefuseAFirstStatementWhichIsNotAnEntityConfiguration",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return f.chain(t, true)[1:], f.anchors()
			},
			ErrInvalidTrustChain, "The first Entity Statement of the Trust Chain is not an Entity Configuration.", "", "", 0,
		},
		{
			"ShouldRefuseASubordinateStatementAlone",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.anchor.subordinate(t, f.intermediate)}, f.anchors()
			},
			ErrInvalidTrustChain, "The first Entity Statement of the Trust Chain is not an Entity Configuration.", "", "", 0,
		},
		{
			"ShouldRefuseAnEntityConfigurationAloneWhichIsNotOfATrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.leaf.configuration(t, f.intermediate)}, f.anchors()
			},
			ErrInvalidTrustChain, "The Trust Chain has one Entity Statement which is not the Entity Configuration of a Trust Anchor.", "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfATrustAnchorAloneSignedWithAnotherKey",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.forged.configuration(t, nil)}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfTheSubjectTwice",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				configuration := f.anchor.configuration(t, []string{testAnchor})

				return []string{configuration, configuration}, f.anchors()
			},
			ErrInvalidTrustChain, notStatement, "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfTheSubjectFollowedByTheOneOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{f.leaf.configuration(t, f.anchor), f.anchor.configuration(t, nil)}, f.anchors()
			},
			ErrInvalidTrustChain, notStatement, "", "", 0,
		},
		{
			"ShouldRefuseTheEntityConfigurationOfAnIntermediateWithinTheChain",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.intermediate.configuration(t, f.anchor),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notStatement, "", "", 0,
		},
		{
			"ShouldRefuseAnIntermediateWhichEndsTheChainWithItsOwnEntityConfiguration",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.intermediate.configuration(t, f.anchor),
				}, f.anchors()
			},
			ErrInvalidTrustAnchor, notTrusted, "", "", 0,
		},
		{
			"ShouldRefuseABrokenLink",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.attacker),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notLinked, "", "", 0,
		},
		{
			"ShouldRefuseASubordinateStatementAboutAnotherSubject",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.attacker.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notLinked, "", "", 0,
		},
		{
			"ShouldRefuseAnEntityConfigurationSignedWithAKeyWhichTheSuperiorDoesNotState",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				posing := testNewEntity(t, testLeaf)

				return []string{
					posing.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseAnEntityConfigurationWhichDoesNotHaveTheKeyWhichSignedIt",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				stated := testNewEntity(t, testLeaf)
				stated.kid = "stated"

				return []string{
					f.leaf.configuration(t, f.intermediate, testSet(claimJWKS, stated.jwks(t))),
					f.intermediate.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notKnown, "", "", 0,
		},
		{
			"ShouldRefuseAStatementSignedByTheWrongSuperior",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				posing := testNewEntity(t, testIntermediate)

				return []string{
					f.leaf.configuration(t, f.intermediate),
					posing.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notValid, "", "", 0,
		},
		{
			"ShouldRefuseAStatementSignedWithAKeyIdentifierWhichTheSuperiorDoesNotState",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				posing := testNewEntity(t, testIntermediate)
				posing.kid = "posing"

				return []string{
					f.leaf.configuration(t, f.intermediate),
					posing.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notKnown, "", "", 0,
		},
		{
			"ShouldRefuseAnIssuerWhichTheAuthorityHintsOfTheSubjectDoNotName",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[0] = f.leaf.configuration(t, f.anchor)

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, notHinted, "", "", 0,
		},
		{
			"ShouldRefuseASubjectWithoutAuthorityHints",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[0] = f.leaf.configuration(t, nil)

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, notHinted, "", "", 0,
		},
		{
			"ShouldRefuseAnAuthorityHintWhichDiffersInATrailingSlash",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[0] = f.leaf.configuration(t, []string{testIntermediate + "/"})

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, notHinted, "", "", 0,
		},
		{
			"ShouldRefuseAnIdentifierWhichIsAnIntermediateTwice",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.attacker.subordinate(t, f.intermediate),
					f.intermediate.subordinate(t, f.attacker),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notOnce, "", "", 0,
		},
		{
			"ShouldRefuseATrustAnchorWhichIsAlsoAnIntermediate",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.anchor),
					f.anchor.subordinate(t, f.leaf),
					f.intermediate.subordinate(t, f.anchor),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notOnce, "", "", 0,
		},
		{
			"ShouldRefuseASubjectWhichIsAlsoItsSuperior",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.leaf.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, f.leaf),
					f.leaf.subordinate(t, f.intermediate),
					f.anchor.subordinate(t, f.leaf),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notOnce, "", "", 0,
		},
		{
			"ShouldRefuseAnExpiredMiddleStatement",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[1] = f.intermediate.subordinate(t, f.leaf, testSet(claimExpiresAt, testChainNow))

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, "The Claim 'exp' is in the past.", "", "", 0,
		},
		{
			"ShouldRefuseALastStatementWhichIsIssuedInTheFuture",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, false)
				raw[2] = f.anchor.subordinate(t, f.intermediate, testSet(claimIssuedAt, testChainNow+11))

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, "The Claim 'iat' is in the future.", "", "", 0,
		},
		{
			"ShouldRefuseALeafWhichPosesAsAnIntermediateBeyondTheMaxPathLength",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.attacker.configuration(t, f.leaf),
					f.leaf.subordinate(t, f.attacker),
					f.intermediate.subordinate(t, f.leaf, testSet(claimConstraints, map[string]any{constraintMaxPathLength: 0})),
					f.anchor.subordinate(t, f.intermediate),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 2.", "", "", 0,
		},
		{
			"ShouldRefuseALeafWhichPosesAsAnIntermediateBeyondTheMaxPathLengthOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				return []string{
					f.attacker.configuration(t, f.leaf),
					f.leaf.subordinate(t, f.attacker),
					f.intermediate.subordinate(t, f.leaf),
					f.anchor.subordinate(t, f.intermediate, testSet(claimConstraints, map[string]any{constraintMaxPathLength: 1})),
					f.anchor.configuration(t, nil),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 3.", "", "", 0,
		},
		{
			"ShouldAcceptAsManyIntermediatesAsTheMaxPathLengthOfTheTrustAnchor",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[2] = f.anchor.subordinate(t, f.intermediate, testSet(claimConstraints, map[string]any{constraintMaxPathLength: 1}))

				return raw, f.anchors()
			},
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldAcceptTheSubjectAsNoIntermediateOfItsImmediateSuperior",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[1] = f.intermediate.subordinate(t, f.leaf, testSet(claimConstraints, map[string]any{constraintMaxPathLength: 0}))

				return raw, f.anchors()
			},
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldRefuseASubjectWhichTheNamingConstraintsOfTheTrustAnchorExclude",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[2] = f.anchor.subordinate(t, f.intermediate, testSet(claimConstraints, map[string]any{
					constraintNamingConstraints: map[string]any{constraintExcluded: []string{"rp.example.org"}},
				}))

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 2.", "", "", 0,
		},
		{
			"ShouldRefuseAnIntermediateWhichTheNamingConstraintsOfTheTrustAnchorDoNotPermit",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, false)
				raw[2] = f.anchor.subordinate(t, f.intermediate, testSet(claimConstraints, map[string]any{
					constraintNamingConstraints: map[string]any{constraintPermitted: []string{"rp.example.org"}},
				}))

				return raw, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 2.", "", "", 0,
		},
		{
			"ShouldNotApplyTheNamingConstraintsOfAnIntermediateToItself",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				raw := f.chain(t, true)
				raw[1] = f.intermediate.subordinate(t, f.leaf, testSet(claimConstraints, map[string]any{
					constraintNamingConstraints: map[string]any{constraintPermitted: []string{"rp.example.org"}, constraintExcluded: []string{"org.example.org", "ta.example.org"}},
				}))

				return raw, f.anchors()
			},
			nil, "", testAnchor, testLeaf, 4,
		},
		{
			"ShouldAcceptAHostOfOneLabelWithoutNamingConstraints",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				local := testNewEntity(t, "https://localhost:8443")

				return []string{
					local.configuration(t, f.anchor),
					f.anchor.subordinate(t, local, testSet(claimConstraints, map[string]any{constraintMaxPathLength: 0, constraintNamingConstraints: map[string]any{}})),
				}, f.anchors()
			},
			nil, "", testAnchor, "https://localhost:8443", 2,
		},
		{
			"ShouldRefuseAHostOfOneLabelWithNamingConstraints",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				local := testNewEntity(t, "https://localhost:8443")

				return []string{
					local.configuration(t, f.anchor),
					f.anchor.subordinate(t, local, testSet(claimConstraints, map[string]any{
						constraintNamingConstraints: map[string]any{constraintExcluded: []string{"east.example.com"}},
					})),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 1.", "", "", 0,
		},
		{
			"ShouldRefuseAnAddressAsAHostWithNamingConstraints",
			func(t *testing.T, f *testFederation) ([]string, []TrustAnchor) {
				address := testNewEntity(t, "https://[2001:db8::1]")

				return []string{
					address.configuration(t, f.intermediate),
					f.intermediate.subordinate(t, address),
					f.anchor.subordinate(t, f.intermediate, testSet(claimConstraints, map[string]any{
						constraintNamingConstraints: map[string]any{constraintPermitted: []string{".example.org"}},
					})),
				}, f.anchors()
			},
			ErrInvalidTrustChain, notFulfilled + " 2.", "", "", 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := testNewFederation(t)

			raw, anchors := tc.build(t, f)

			chain, err := ValidateTrustChain(raw, anchors, testOptions(testChainNow))

			if tc.target != nil {
				testAssertCode(t, err, tc.target)
				assert.Contains(t, testErrorDescription(t, err), tc.reason)
				assert.Nil(t, chain)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, tc.subject, chain.Subject)
			assert.Equal(t, tc.anchor, chain.TrustAnchor)
			assert.Equal(t, raw, chain.Raw())

			require.Len(t, chain.Statements, tc.expected)

			for i, statement := range chain.Statements {
				assert.Equal(t, raw[i], statement.Compact())
				assert.True(t, statement.verified())
			}
		})
	}
}

func TestValidateTrustChainLeafAsIntermediate(t *testing.T) {
	f := testNewFederation(t)

	// Section 6.2.1.
	chain, err := ValidateTrustChain([]string{
		f.attacker.configuration(t, f.leaf),
		f.leaf.subordinate(t, f.attacker),
		f.intermediate.subordinate(t, f.leaf),
		f.anchor.subordinate(t, f.intermediate),
	}, f.anchors(), testOptions(testChainNow))

	require.NoError(t, err)

	assert.Equal(t, testAttacker, chain.Subject)
}

func TestValidateTrustChainTrustAnchors(t *testing.T) {
	f := testNewFederation(t)

	private := f.anchor.trusted()
	private.Keys.Keys[0].Key = f.anchor.key

	symmetric := f.anchor.trusted()
	symmetric.Keys.Keys[0].Key = []byte("0123456789abcdef0123456789abcdef")

	unnamed := f.anchor.trusted()
	unnamed.Keys.Keys[0].KeyID = ""

	repeated := f.anchor.trusted()
	repeated.Keys.Keys = append(repeated.Keys.Keys, f.forged.public().Keys...)

	absent := f.anchor.trusted()
	absent.Keys.Keys[0].Key = nil

	with := func(mutate func(key *jose.JSONWebKey)) (anchors []TrustAnchor) {
		anchor := f.anchor.trusted()

		mutate(&anchor.Keys.Keys[0])

		return []TrustAnchor{anchor}
	}

	testCases := []struct {
		name       string
		anchors    []TrustAnchor
		algorithms []jose.SignatureAlgorithm
	}{
		{"ShouldRefuseATrustAnchorWithoutAKeySet", []TrustAnchor{{EntityID: testAnchor}}, nil},
		{"ShouldRefuseATrustAnchorWithoutKeys", []TrustAnchor{{EntityID: testAnchor, Keys: &jose.JSONWebKeySet{}}}, nil},
		{"ShouldRefuseATrustAnchorWhichIsConfiguredTwice", []TrustAnchor{f.anchor.trusted(), f.anchor.trusted()}, nil},
		{"ShouldRefuseATrustAnchorWithoutAnIdentifier", []TrustAnchor{{Keys: f.anchor.public()}}, nil},
		{"ShouldRefuseATrustAnchorWithAnIdentifierWhichIsNotValid", []TrustAnchor{{EntityID: "http://ta.example.org", Keys: f.anchor.public()}}, nil},
		{"ShouldRefuseATrustAnchorWithAPrivateKey", []TrustAnchor{private}, nil},
		{"ShouldRefuseATrustAnchorWithASymmetricKey", []TrustAnchor{symmetric}, nil},
		{"ShouldRefuseATrustAnchorWithAKeyWithoutAKeyIdentifier", []TrustAnchor{unnamed}, nil},
		{"ShouldRefuseATrustAnchorWithAKeyIdentifierTwice", []TrustAnchor{repeated}, nil},
		{"ShouldRefuseATrustAnchorWithAKeyWhichIsAbsent", []TrustAnchor{absent}, nil},
		{"ShouldRefuseATrustAnchorWhichIsNotTheOneOfTheChain", []TrustAnchor{f.anchor.trusted(), {EntityID: testOtherAnchor}}, nil},
		{"ShouldRefuseATrustAnchorWithAKeyForEncryption", with(func(key *jose.JSONWebKey) { key.Use = "enc" }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyWhichDoesNotVerify", with(func(key *jose.JSONWebKey) { key.KeyOps = []string{"encrypt", "sign"} }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyWithoutOperations", with(func(key *jose.JSONWebKey) { key.KeyOps = []string{} }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyOfAnAlgorithmOfAnotherKeyType", with(func(key *jose.JSONWebKey) { key.Algorithm = "RS256" }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyOfAnAlgorithmOfAnotherCurve", with(func(key *jose.JSONWebKey) { key.Algorithm = "ES384" }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyOfAnAlgorithmWhichIsNotKnown", with(func(key *jose.JSONWebKey) { key.Algorithm = "none" }), nil},
		{"ShouldRefuseATrustAnchorWithAKeyOfAnAlgorithmWhichIsNotAccepted", with(func(key *jose.JSONWebKey) { key.Algorithm = "ES256" }), []jose.SignatureAlgorithm{jose.RS256}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, raw := range [][]string{f.chain(t, true), f.chain(t, false), {f.anchor.configuration(t, nil)}} {
				opts := testOptions(testChainNow)
				opts.Algorithms = tc.algorithms

				chain, err := ValidateTrustChain(raw, tc.anchors, opts)

				testAssertCode(t, err, ErrServerError)
				assert.Equal(t, ErrServerError.Description, testErrorDescription(t, err))
				assert.Nil(t, chain)
			}
		})
	}
}

func TestValidateTrustChainMLDSA(t *testing.T) {
	key := testMLDSAKey(t, mldsa.MLDSA44())

	compact := testSignWith(t, key, "k1", map[string]any{
		claimIssuer:    testAnchor,
		claimSubject:   testAnchor,
		claimIssuedAt:  testChainNow - 100,
		claimExpiresAt: testChainNow + 1000,
		claimJWKS:      map[string]any{jwkSetKeys: []any{testJWK(t, key.PublicKey(), "k1")}},
	})

	anchors := []TrustAnchor{{EntityID: testAnchor, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.PublicKey(), KeyID: "k1"}}}}}

	testCases := []struct {
		name       string
		algorithms []jose.SignatureAlgorithm
		err        bool
	}{
		{"ShouldRefuseByDefault", nil, true},
		{"ShouldRefuseOtherParameters", []jose.SignatureAlgorithm{jose.ML_DSA_65}, true},
		{"ShouldAcceptWhenListed", []jose.SignatureAlgorithm{jose.ES256, jose.ML_DSA_44}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions(testChainNow)
			opts.Algorithms = tc.algorithms

			chain, err := ValidateTrustChain([]string{compact}, anchors, opts)

			if tc.err {
				assert.Error(t, err)
				assert.Nil(t, chain)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, chain)
		})
	}
}

func TestValidateTrustChainKeysOfASubordinate(t *testing.T) {
	testCases := []struct {
		name    string
		members map[string]any
		err     bool
	}{
		{"ShouldAcceptAKeyWhichTheSuperiorLists", nil, false},
		{"ShouldAcceptAKeyWhichTheSuperiorListsUntilLater", map[string]any{claimExpiresAt: testChainNow + 1, claimNotBefore: testChainNow}, false},
		{"ShouldRefuseAKeyWhichTheSuperiorListsAsRevoked", map[string]any{claimRevoked: map[string]any{claimRevokedAt: testChainNow - 1, claimReason: ReasonCompromised}}, true},
		{"ShouldRefuseAKeyWhichTheSuperiorListsAsRevokedLater", map[string]any{claimRevoked: map[string]any{claimRevokedAt: testChainNow + 1000}}, true},
		{"ShouldRefuseAKeyWhichTheSuperiorListsAsExpired", map[string]any{claimExpiresAt: testChainNow}, true},
		{"ShouldRefuseAKeyWhichTheSuperiorListsAsNotYetValid", map[string]any{claimNotBefore: testChainNow + 11}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := testNewFederation(t)

			listed := map[string]any{jwkSetKeys: []any{
				testKeyWith(t, f.leaf.key.Public(), f.leaf.kid, tc.members),
				testJWK(t, f.other.key.Public(), "other"),
			}}

			raw := []string{
				f.leaf.configuration(t, f.intermediate),
				f.intermediate.subordinate(t, f.leaf, testSet(claimJWKS, listed)),
				f.anchor.subordinate(t, f.intermediate),
			}

			chain, err := ValidateTrustChain(raw, f.anchors(), testOptions(testChainNow))

			if tc.err {
				assert.Nil(t, chain)
				testAssertCode(t, err, ErrInvalidTrustChain)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, testLeaf, chain.Subject)
		})
	}

	t.Run("ShouldRefuseAnIntermediateWhoseKeyTheTrustAnchorListsAsRevoked", func(t *testing.T) {
		f := testNewFederation(t)

		listed := map[string]any{jwkSetKeys: []any{testKeyWith(t, f.intermediate.key.Public(), f.intermediate.kid, map[string]any{claimRevoked: map[string]any{claimRevokedAt: 1}})}}

		chain, err := ValidateTrustChain([]string{
			f.leaf.configuration(t, f.intermediate),
			f.intermediate.subordinate(t, f.leaf),
			f.anchor.subordinate(t, f.intermediate, testSet(claimJWKS, listed)),
		}, f.anchors(), testOptions(testChainNow))

		assert.Nil(t, chain)
		testAssertCode(t, err, ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseATrustAnchorWithAnRSAKeyOfFewerThan2048Bits", func(t *testing.T) {
		f := testNewFederation(t)

		anchors := []TrustAnchor{{EntityID: testAnchor, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.anchor.public().Keys[0], {Key: testSmallRSAKey(t).Public(), KeyID: "small"}}}}}

		chain, err := ValidateTrustChain(f.chain(t, false), anchors, testOptions(testChainNow))

		assert.Nil(t, chain)
		testAssertCode(t, err, ErrServerError)
	})
}

func TestValidateTrustChainExpiryOfKeys(t *testing.T) {
	const (
		now     int64 = testChainNow
		expires       = now + 1000
	)

	f := testNewFederation(t)

	at := testSetAll(map[string]any{claimIssuedAt: now - 10, claimExpiresAt: expires})

	set := func(keys ...any) func(claims map[string]any) {
		return testSet(claimJWKS, map[string]any{jwkSetKeys: keys})
	}

	key := func(entity *testEntity, exp any) map[string]any {
		if exp == nil {
			return testJWK(t, entity.key.Public(), entity.kid)
		}

		return testKeyWith(t, entity.key.Public(), entity.kid, map[string]any{claimExpiresAt: exp})
	}

	unused := func(exp any) map[string]any {
		return testKeyWith(t, testECKey(t, elliptic.P256()).Public(), "unused", map[string]any{claimExpiresAt: exp})
	}

	none := func(map[string]any) {}

	testCases := []struct {
		name          string
		leaf          func(claims map[string]any)
		about         func(claims map[string]any)
		issued        func(claims map[string]any)
		configuration func(claims map[string]any)
		expected      int64
	}{
		{"ShouldExpireWithTheStatementsWhenNoKeyExpires", none, none, none, none, expires},
		{"ShouldExpireWithTheStatementsWhenTheKeysExpireLater", set(key(f.leaf, expires+1)), set(key(f.leaf, expires+1)), set(key(f.intermediate, expires+1)), set(key(f.anchor, expires+1)), expires},
		{"ShouldExpireWithTheKeyOfTheSubjectWhichItsSuperiorLists", none, set(key(f.leaf, now+5)), none, none, now + 5},
		{"ShouldExpireWithTheKeyOfTheIntermediateWhichTheTrustAnchorLists", none, none, set(key(f.intermediate, now+7)), none, now + 7},
		{"ShouldExpireWithTheKeyOfTheSubjectWhichVerifiedItsConfiguration", set(key(f.leaf, now+8)), none, none, none, now + 8},
		{"ShouldExpireWithAKeyOfTheSubjectWhichVerifiedNothing", set(key(f.leaf, nil), unused(now+9)), none, none, none, now + 9},
		{"ShouldExpireWithTheKeyOfThePresentedConfigurationOfTheTrustAnchor", none, none, none, set(key(f.anchor, now+11)), now + 11},
		{"ShouldExpireWithTheEarliestKey", set(key(f.leaf, now+8)), set(key(f.leaf, now+5)), set(key(f.intermediate, now+7)), set(key(f.anchor, now+11)), now + 5},
		{"ShouldNotCountAKeyOfTheSubjectWhichItsSuperiorListsAndVerifiedNothing", none, set(key(f.leaf, nil), unused(now+5)), none, none, expires},
		{"ShouldNotCountAKeyOfTheIntermediateWhichVerifiedNothing", none, none, set(key(f.intermediate, nil), unused(now+5)), none, expires},
		{"ShouldNotCountAKeyOfTheTrustAnchorWhichVerifiedNothing", none, none, none, set(key(f.anchor, nil), unused(now+5)), expires},
		{"ShouldRoundAKeyExpiryWithAFractionDown", none, set(key(f.leaf, float64(now)+5.5)), none, none, now + 5},
		{"ShouldRoundAKeyExpiryOfTheSubjectWithAFractionDown", set(key(f.leaf, float64(now)+6.9)), none, none, none, now + 6},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []string{
				f.leaf.configuration(t, f.intermediate, at, tc.leaf),
				f.intermediate.subordinate(t, f.leaf, at, tc.about),
				f.anchor.subordinate(t, f.intermediate, at, tc.issued),
				f.anchor.configuration(t, nil, at, tc.configuration),
			}

			chain, err := ValidateTrustChain(raw, f.anchors(), testOptions(now))
			require.NoError(t, err)

			assert.Equal(t, tc.expected, chain.ExpiresAt.Unix())
		})
	}

	t.Run("ShouldNotCountTheKeysOfAConfigurationOfTheTrustAnchorWhichIsNotPresented", func(t *testing.T) {
		raw := []string{
			f.leaf.configuration(t, f.intermediate, at),
			f.intermediate.subordinate(t, f.leaf, at),
			f.anchor.subordinate(t, f.intermediate, at, set(key(f.intermediate, now+7))),
		}

		chain, err := ValidateTrustChain(raw, f.anchors(), testOptions(now))
		require.NoError(t, err)

		assert.Equal(t, now+7, chain.ExpiresAt.Unix())
	})

	t.Run("ShouldExpireWithTheKeyOfATrustAnchorWhichIsTheSubject", func(t *testing.T) {
		chain, err := ValidateTrustChain([]string{f.anchor.configuration(t, nil, at, set(key(f.anchor, now+11)))}, f.anchors(), testOptions(now))
		require.NoError(t, err)

		assert.Equal(t, now+11, chain.ExpiresAt.Unix())
	})

	t.Run("ShouldExpireWithinTheClockSkewWhenAKeyWasAcceptedWithinIt", func(t *testing.T) {
		opts := &Options{ClockSkew: time.Minute, Clock: testClockFunc(func() time.Time { return time.Unix(now, 0) })}

		raw := []string{
			f.leaf.configuration(t, f.intermediate, at),
			f.intermediate.subordinate(t, f.leaf, at, set(key(f.leaf, now-30))),
			f.anchor.subordinate(t, f.intermediate, at),
		}

		chain, err := ValidateTrustChain(raw, f.anchors(), opts)
		require.NoError(t, err)

		assert.Equal(t, now-30, chain.ExpiresAt.Unix())
	})
}

func TestValidateTrustChainTime(t *testing.T) {
	f := testNewFederation(t)

	calls, now := 0, time.Unix(testChainNow, 0)

	opts := &Options{Clock: testClockFunc(func() time.Time {
		calls++

		now = now.Add(time.Hour)

		return now
	})}

	raw := []string{
		f.leaf.configuration(t, f.intermediate, testSet(claimExpiresAt, testChainNow+3*3600)),
		f.intermediate.subordinate(t, f.leaf, testSet(claimExpiresAt, testChainNow+2*3600)),
		f.anchor.subordinate(t, f.intermediate, testSet(claimExpiresAt, testChainNow+3600+1)),
		f.anchor.configuration(t, nil, testSet(claimExpiresAt, testChainNow+3600+1)),
	}

	chain, err := ValidateTrustChain(raw, f.anchors(), opts)
	require.NoError(t, err)

	assert.Equal(t, 1, calls)
	assert.Equal(t, time.Unix(testChainNow+3600+1, 0), chain.ExpiresAt)

	_, err = ValidateTrustChain(raw, f.anchors(), opts)

	testAssertCode(t, err, ErrInvalidTrustChain)
	assert.Equal(t, 2, calls)
}

func TestValidateTrustChainMemory(t *testing.T) {
	f := testNewFederation(t)

	metadata := testSet(claimMetadata, map[string]any{EntityTypeOpenIDRelyingParty: map[string]any{"contacts": []string{"a"}, "nested": map[string]any{"a": []string{"b"}}}})

	raw := f.chain(t, true)
	raw[0] = f.leaf.configuration(t, f.intermediate, metadata)

	given, anchors := append([]string{}, raw...), f.anchors()

	chain, err := ValidateTrustChain(given, anchors, testOptions(testChainNow))
	require.NoError(t, err)

	given[0], given[3] = "replaced", "replaced"
	anchors[0] = TrustAnchor{EntityID: "https://replaced.example.org"}

	assert.Equal(t, raw, chain.Raw())
	assert.Equal(t, testAnchor, chain.TrustAnchor)

	returned := chain.Raw()
	returned[0] = "replaced"

	assert.Equal(t, raw, chain.Raw())

	expected := encodeJSON(t, chain.Statements[0].Metadata)

	scribble(chain.Metadata[EntityTypeOpenIDRelyingParty])

	chain.Metadata[EntityTypeOpenIDRelyingParty]["added"] = true

	assert.Equal(t, expected, encodeJSON(t, chain.Statements[0].Metadata))

	chain.Statements[0] = nil

	assert.Equal(t, raw, chain.Raw())

	var absent *TrustChain

	assert.Nil(t, absent.Raw())
	assert.Nil(t, (&TrustChain{}).Raw())
}

func TestChainVerified(t *testing.T) {
	f := testNewFederation(t)

	statements := make([]*EntityStatement, 0, 4)

	for _, compact := range f.chain(t, true) {
		statement, err := ParseEntityStatement(compact, KindEntityStatement, testOptions(testChainNow))
		require.NoError(t, err)

		statements = append(statements, statement)
	}

	v := &chainValidator{statements: statements}

	testAssertCode(t, v.verified(), ErrServerError)

	require.NoError(t, statements[0].VerifySignature(f.leaf.public()))
	require.NoError(t, statements[1].VerifySignature(f.intermediate.public()))
	require.NoError(t, statements[2].VerifySignature(f.anchor.public()))

	testAssertCode(t, v.verified(), ErrServerError)

	require.NoError(t, statements[3].VerifySignature(f.anchor.public()))

	assert.NoError(t, v.verified())

	require.Error(t, statements[1].VerifySignature(f.anchor.public()))

	assert.NoError(t, v.verified())
}

func TestValidateChainLength(t *testing.T) {
	testCases := []struct {
		name             string
		statements       int
		maxIntermediates int
		reason           string
	}{
		{"ShouldRefuseNoStatement", 0, 5, "The Trust Chain has no Entity Statement."},
		{"ShouldAcceptOneStatement", 1, 0, ""},
		{"ShouldAcceptAChainWithoutIntermediatesAndWithTheEntityConfigurationOfTheTrustAnchor", 3, 0, ""},
		{"ShouldRefuseAnIntermediateWhenNoneIsPermitted", 4, 0, "The Trust Chain has more Entity Statements than are permitted."},
		{"ShouldPermitNoIntermediateWhenTheMaximumIsNegative", 3, -1, ""},
		{"ShouldRefuseAnIntermediateWhenTheMaximumIsNegative", 4, -1, "The Trust Chain has more Entity Statements than are permitted."},
		{"ShouldAcceptTheMaximumWithTheEntityConfigurationOfTheTrustAnchor", 8, 5, ""},
		{"ShouldRefuseMoreThanTheMaximum", 9, 5, "The Trust Chain has more Entity Statements than are permitted."},
		{"ShouldRefuseFarMoreThanTheMaximum", 4096, 5, "The Trust Chain has more Entity Statements than are permitted."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateChainLength(slices.Repeat([]string{"not a statement"}, tc.statements), tc.maxIntermediates)

			if tc.reason == "" {
				assert.NoError(t, err)

				return
			}

			testAssertCode(t, err, ErrInvalidTrustChain)
			assert.Equal(t, tc.reason, testErrorDescription(t, err))
		})
	}
}

func TestResolvedMetadataOrder(t *testing.T) {
	const (
		subject  = `{"openid_relying_party":{"a":"subject","b":"subject","d":["x","y"]},"oauth_client":{"a":"subject"},"federation_entity":{"organization_name":"subject"}}`
		superior = `{"openid_relying_party":{"a":"superior","c":"superior"},"openid_provider":{"issuer":"https://rp.example.org"},"federation_entity":{"contacts":["superior"]}}`
		above    = `{"openid_relying_party":{"a":"above","e":"above"}}`
	)

	object := func(t *testing.T, raw string) (value map[string]any) {
		t.Helper()

		require.NoError(t, json.Unmarshal([]byte(raw), &value))

		return value
	}

	testCases := []struct {
		name         string
		intermediate map[string]any
		anchor       map[string]any
		opts         *Options
		target       *Error
		expected     string
	}{
		{
			"ShouldOverrideAndAddParametersOfTheEntityTypesOfTheSubjectOnly",
			map[string]any{claimMetadata: object(t, superior)},
			map[string]any{claimMetadata: object(t, above)},
			nil, nil,
			`{"openid_relying_party":{"a":"superior","b":"subject","c":"superior","d":["x","y"]},"oauth_client":{"a":"subject"},"federation_entity":{"organization_name":"subject","contacts":["superior"]}}`,
		},
		{
			"ShouldRemoveTheEntityTypesWhichAreNotAllowedAfterTheMetadataOfTheSuperior",
			map[string]any{claimMetadata: object(t, superior), claimConstraints: object(t, `{"allowed_entity_types":["openid_relying_party","openid_provider"]}`)},
			nil, nil, nil,
			`{"openid_relying_party":{"a":"superior","b":"subject","c":"superior","d":["x","y"]},"federation_entity":{"organization_name":"subject","contacts":["superior"]}}`,
		},
		{
			"ShouldRemoveTheEntityTypesWhichTheTrustAnchorDoesNotAllow",
			map[string]any{claimConstraints: object(t, `{"allowed_entity_types":["openid_relying_party","oauth_client"]}`)},
			map[string]any{claimConstraints: object(t, `{"allowed_entity_types":["oauth_client"]}`)},
			nil, nil,
			`{"oauth_client":{"a":"subject"},"federation_entity":{"organization_name":"subject"}}`,
		},
		{
			"ShouldKeepTheFederationEntityOnlyWhenNoEntityTypeIsAllowed",
			nil,
			map[string]any{claimConstraints: object(t, `{"allowed_entity_types":[]}`)},
			nil, nil,
			`{"federation_entity":{"organization_name":"subject"}}`,
		},
		{
			"ShouldApplyThePolicyLast",
			map[string]any{
				claimMetadata:       object(t, superior),
				claimMetadataPolicy: object(t, `{"openid_relying_party":{"a":{"one_of":["superior"]},"c":{"value":"policy"},"d":{"subset_of":["y","z"]}}}`),
			},
			map[string]any{claimMetadataPolicy: object(t, `{"openid_relying_party":{"d":{"subset_of":["x","y"]},"f":{"default":"policy"}},"openid_provider":{"issuer":{"essential":true},"f":{"default":"policy"}}}`)},
			nil, nil,
			`{"openid_relying_party":{"a":"superior","b":"subject","c":"policy","d":["y"],"f":"policy"},"oauth_client":{"a":"subject"},"federation_entity":{"organization_name":"subject","contacts":["superior"]}}`,
		},
		{
			"ShouldNotApplyThePolicyToAnEntityTypeWhichIsNotAllowed",
			map[string]any{claimConstraints: object(t, `{"allowed_entity_types":["openid_relying_party"]}`)},
			map[string]any{claimMetadataPolicy: object(t, `{"oauth_client":{"b":{"essential":true}}}`)},
			nil, nil,
			`{"openid_relying_party":{"a":"subject","b":"subject","d":["x","y"]},"federation_entity":{"organization_name":"subject"}}`,
		},
		{
			"ShouldRefuseAPolicyWhichTheMetadataDoesNotFulfill",
			nil,
			map[string]any{claimMetadataPolicy: object(t, `{"oauth_client":{"b":{"essential":true}}}`)},
			nil, ErrInvalidMetadata, "",
		},
		{
			"ShouldRefuseAPolicyWhichTheMetadataOfTheSuperiorDoesNotFulfill",
			map[string]any{claimMetadata: object(t, superior)},
			map[string]any{claimMetadataPolicy: object(t, `{"openid_relying_party":{"a":{"one_of":["subject"]}}}`)},
			nil, ErrInvalidMetadata, "",
		},
		{
			"ShouldRefuseAPolicyWhichCouldNotBeMerged",
			map[string]any{claimMetadataPolicy: object(t, `{"openid_relying_party":{"a":{"value":"a"}}}`)},
			map[string]any{claimMetadataPolicy: object(t, `{"openid_relying_party":{"a":{"value":"b"}}}`)},
			nil, ErrInvalidMetadata, "",
		},
		{
			"ShouldRefuseACriticalOperatorWhichIsNotUnderstood",
			nil,
			map[string]any{
				claimMetadataPolicy:         object(t, `{"openid_relying_party":{"a":{"regexp":"a"}}}`),
				claimMetadataPolicyCritical: []string{"regexp"},
			},
			nil, ErrInvalidMetadata, "",
		},
		{
			"ShouldRefuseAnOperatorOfTheOptionsWhichIsNotValid",
			nil, nil,
			&Options{PolicyOperators: []PolicyOperator{nil}},
			ErrServerError, "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := testNewFederation(t)

			raw := []string{
				f.leaf.configuration(t, f.intermediate, testSet(claimMetadata, object(t, subject))),
				f.intermediate.subordinate(t, f.leaf, testSetAll(tc.intermediate)),
				f.anchor.subordinate(t, f.intermediate, testSetAll(tc.anchor)),
				f.anchor.configuration(t, nil, testSet(claimMetadata, object(t, `{"federation_entity":{"organization_name":"anchor"},"openid_relying_party":{"a":"anchor"}}`))),
			}

			opts := testOptions(testChainNow)

			if tc.opts != nil {
				opts.PolicyOperators = tc.opts.PolicyOperators
			}

			chain, err := ValidateTrustChain(raw, f.anchors(), opts)

			if tc.target != nil {
				testAssertCode(t, err, tc.target)
				assert.Nil(t, chain)

				return
			}

			require.NoError(t, err)

			assert.JSONEq(t, tc.expected, encodeJSON(t, chain.Metadata))
			assert.JSONEq(t, subject, encodeJSON(t, chain.Statements[0].Metadata))
		})
	}

	t.Run("ShouldResolveNoMetadataToNoEntityType", func(t *testing.T) {
		f := testNewFederation(t)

		chain, err := ValidateTrustChain(f.chain(t, true), f.anchors(), testOptions(testChainNow))
		require.NoError(t, err)

		assert.NotNil(t, chain.Metadata)
		assert.Empty(t, chain.Metadata)
	})

	t.Run("ShouldResolveTheMetadataOfATrustAnchorAlone", func(t *testing.T) {
		f := testNewFederation(t)

		chain, err := ValidateTrustChain([]string{f.anchor.configuration(t, nil, testSet(claimMetadata, object(t, subject)))}, f.anchors(), testOptions(testChainNow))
		require.NoError(t, err)

		assert.JSONEq(t, subject, encodeJSON(t, chain.Metadata))
	})
}

func TestChainExpiry(t *testing.T) {
	for index := range 4 {
		t.Run(fmt.Sprintf("ShouldExpireWithTheStatementAtIndex%d", index), func(t *testing.T) {
			f := testNewFederation(t)

			expires := make([]func(claims map[string]any), 4)

			for i := range expires {
				expires[i] = testSet(claimExpiresAt, testChainNow+1000+int64(i))
			}

			expires[index] = testSet(claimExpiresAt, testChainNow+500)

			chain, err := ValidateTrustChain([]string{
				f.leaf.configuration(t, f.intermediate, expires[0]),
				f.intermediate.subordinate(t, f.leaf, expires[1]),
				f.anchor.subordinate(t, f.intermediate, expires[2]),
				f.anchor.configuration(t, nil, expires[3]),
			}, f.anchors(), testOptions(testChainNow))

			require.NoError(t, err)

			// Section 10.4.
			assert.Equal(t, time.Unix(testChainNow+500, 0), chain.ExpiresAt)
		})
	}
}

func TestChainExpiryNow(t *testing.T) {
	for index := range 4 {
		t.Run(fmt.Sprintf("ShouldRefuseTheStatementAtIndex%dWhichExpiresNow", index), func(t *testing.T) {
			f := testNewFederation(t)

			expires := make([]func(claims map[string]any), 4)

			for i := range expires {
				expires[i] = testSet(claimExpiresAt, testChainNow+1)
			}

			raw := func() (raw []string) {
				return []string{
					f.leaf.configuration(t, f.intermediate, expires[0]),
					f.intermediate.subordinate(t, f.leaf, expires[1]),
					f.anchor.subordinate(t, f.intermediate, expires[2]),
					f.anchor.configuration(t, nil, expires[3]),
				}
			}

			chain, err := ValidateTrustChain(raw(), f.anchors(), testOptions(testChainNow))
			require.NoError(t, err)

			assert.Equal(t, time.Unix(testChainNow+1, 0), chain.ExpiresAt)

			expires[index] = testSet(claimExpiresAt, testChainNow)

			// Section 3.2, step 8.
			chain, err = ValidateTrustChain(raw(), f.anchors(), testOptions(testChainNow))

			testAssertCode(t, err, ErrInvalidTrustChain)
			assert.Equal(t, "The Claim 'exp' is in the past.", testErrorDescription(t, err))
			assert.Nil(t, chain)

			opts := testOptions(testChainNow)
			opts.ClockSkew = time.Second

			chain, err = ValidateTrustChain(raw(), f.anchors(), opts)
			require.NoError(t, err)

			assert.Equal(t, time.Unix(testChainNow, 0), chain.ExpiresAt)
		})
	}

	t.Run("ShouldRefuseTheEntityConfigurationOfATrustAnchorAloneWhichExpiresNow", func(t *testing.T) {
		f := testNewFederation(t)

		chain, err := ValidateTrustChain([]string{f.anchor.configuration(t, nil, testSet(claimExpiresAt, testChainNow))}, f.anchors(), testOptions(testChainNow))

		testAssertCode(t, err, ErrInvalidTrustChain)
		assert.Equal(t, "The Claim 'exp' is in the past.", testErrorDescription(t, err))
		assert.Nil(t, chain)
	})
}

type testEntity struct {
	id  string
	kid string
	key *ecdsa.PrivateKey
}

type testFederation struct {
	leaf         *testEntity
	intermediate *testEntity
	anchor       *testEntity
	other        *testEntity
	attacker     *testEntity
	forged       *testEntity
}

func testNewEntity(t *testing.T, id string) (entity *testEntity) {
	t.Helper()

	return &testEntity{id: id, kid: "key of " + id, key: testECKey(t, elliptic.P256())}
}

func testNewFederation(t *testing.T) (f *testFederation) {
	t.Helper()

	return &testFederation{
		leaf:         testNewEntity(t, testLeaf),
		intermediate: testNewEntity(t, testIntermediate),
		anchor:       testNewEntity(t, testAnchor),
		other:        testNewEntity(t, testOtherAnchor),
		attacker:     testNewEntity(t, testAttacker),
		forged:       testNewEntity(t, testAnchor),
	}
}

func (f *testFederation) chain(t *testing.T, configuration bool) (raw []string) {
	t.Helper()

	raw = []string{
		f.leaf.configuration(t, f.intermediate),
		f.intermediate.subordinate(t, f.leaf),
		f.anchor.subordinate(t, f.intermediate),
	}

	if configuration {
		raw = append(raw, f.anchor.configuration(t, nil))
	}

	return raw
}

func (f *testFederation) anchors() (anchors []TrustAnchor) {
	return []TrustAnchor{f.anchor.trusted()}
}

func (e *testEntity) public() (keys *jose.JSONWebKeySet) {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: e.key.Public(), KeyID: e.kid}}}
}

func (e *testEntity) trusted() (anchor TrustAnchor) {
	return TrustAnchor{EntityID: e.id, Keys: e.public()}
}

func (e *testEntity) jwks(t *testing.T) (jwks map[string]any) {
	t.Helper()

	return map[string]any{jwkSetKeys: []any{testJWK(t, e.key.Public(), e.kid)}}
}

func (e *testEntity) configuration(t *testing.T, superiors any, mutate ...func(claims map[string]any)) (compact string) {
	t.Helper()

	claims := map[string]any{
		claimIssuer:    e.id,
		claimSubject:   e.id,
		claimIssuedAt:  testChainNow - 100,
		claimExpiresAt: testChainNow + 1000,
		claimJWKS:      e.jwks(t),
	}

	switch hints := superiors.(type) {
	case *testEntity:
		claims[claimAuthorityHints] = []string{hints.id}
	case []string:
		claims[claimAuthorityHints] = hints
	}

	for _, m := range mutate {
		m(claims)
	}

	return testSignWith(t, e.key, e.kid, claims)
}

func (e *testEntity) subordinate(t *testing.T, subject *testEntity, mutate ...func(claims map[string]any)) (compact string) {
	t.Helper()

	claims := map[string]any{
		claimIssuer:    e.id,
		claimSubject:   subject.id,
		claimIssuedAt:  testChainNow - 100,
		claimExpiresAt: testChainNow + 1000,
		claimJWKS:      subject.jwks(t),
	}

	for _, m := range mutate {
		m(claims)
	}

	return testSignWith(t, e.key, e.kid, claims)
}

func testDeepChain(t *testing.T, f *testFederation, intermediates int) (raw []string) {
	t.Helper()

	below := f.leaf

	for i := range intermediates {
		above := testNewEntity(t, fmt.Sprintf("https://i%d.example.org", i))

		if i == 0 {
			raw = append(raw, below.configuration(t, above))
		}

		raw = append(raw, above.subordinate(t, below))

		below = above
	}

	if intermediates == 0 {
		raw = append(raw, below.configuration(t, f.anchor))
	}

	return append(raw, f.anchor.subordinate(t, below))
}

func testSignWith(t *testing.T, key any, kid string, claims map[string]any) (compact string) {
	t.Helper()

	signer, err := NewStaticSigner(jose.JSONWebKey{Key: key, KeyID: kid})
	require.NoError(t, err)

	compact, err = Sign(t.Context(), signer, TypeEntityStatement, claims, nil)
	require.NoError(t, err)

	return compact
}

func testAssertCode(t *testing.T, err error, target *Error) {
	t.Helper()

	require.Error(t, err)

	for _, code := range []*Error{ErrInvalidTrustChain, ErrInvalidMetadata, ErrInvalidTrustAnchor, ErrServerError, ErrInvalidRequest} {
		assert.Equal(t, code == target, errors.Is(err, code), "%s: %v", code.Code, err)
	}
}

func testAppendixFile(t *testing.T, figure int) (content []byte) {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(testFixtures, "appendix_a2", fmt.Sprintf("figure%d.json", figure)))
	require.NoError(t, err)

	return content
}

func testAppendixFigure(t *testing.T, figure int) (claims map[string]any) {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader(testAppendixFile(t, figure)))

	decoder.UseNumber()

	require.NoError(t, decoder.Decode(&claims))

	return claims
}

func testFigureKeyID(t *testing.T, claims map[string]any) (kid string) {
	t.Helper()

	jwks, ok := claims[claimJWKS].(map[string]any)
	require.True(t, ok)

	keys, ok := jwks[jwkSetKeys].([]any)
	require.True(t, ok)
	require.Len(t, keys, 1)

	key, ok := keys[0].(map[string]any)
	require.True(t, ok)

	kid, ok = key[jwkKeyID].(string)
	require.True(t, ok)
	require.True(t, strings.HasSuffix(kid, "..."))

	return kid
}
