// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testAnchorID       = "https://ta.example"
	testIntermediateID = "https://int.example"
	testLeafID         = "https://rp.example"
	testOtherID        = "https://other.example"
	testIssuerID       = "https://tmi.example"
	testMarkType       = "https://ta.example/marks/member"
	testOtherMarkType  = "https://ta.example/marks/other"
	testCause          = "SECRET-CAUSE"

	testBuildTimeout = 10 * time.Second
	testRetryDelay   = 5 * time.Second
)

func TestNew(t *testing.T) {
	f := federationtest.New(t)

	leaf, anchor := testLeafConfig(f), testAnchorConfig(f)

	federationKeys, err := leaf.Signer.PublicKeys(t.Context())
	require.NoError(t, err)

	private := testKey(t)

	renamed := federationKeys.Keys[0]
	renamed.KeyID = "protocol"

	var encoded map[string]any

	data, err := json.Marshal(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t), renamed}})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &encoded))

	federationKey, err := json.Marshal(&federationKeys.Keys[0])
	require.NoError(t, err)

	protocolKey, err := json.Marshal(testPublicKey(t))
	require.NoError(t, err)

	mark := func(issuer federation.Signer, subject, markType string) (compact string) {
		return testMark(t, f, issuer, subject, markType, 0)
	}

	tmi := testEntitySigner(f, testIssuerID)

	testCases := []struct {
		name   string
		base   entity.Config
		change func(c *entity.Config)
		err    string
	}{
		{"ShouldAcceptLeaf", leaf, func(c *entity.Config) {}, ""},
		{"ShouldAcceptASigningAlgorithmWhichTheOptionsDoNotAccept", leaf, func(c *entity.Config) { c.Signer = testRSASigner(t, jose.RS384) }, ""},
		{"ShouldAcceptIntermediate", testIntermediateConfig(f), func(c *entity.Config) {}, ""},
		{"ShouldAcceptOpenIDProviderWithTheIssuerOfTheEntity", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testLeafID}, federation.EntityTypeOAuthAuthorizationServer: {"issuer": testLeafID}})
		}, ""},
		{"ShouldRefuseOpenIDProviderWithoutAnIssuer", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"jwks_uri": testLeafID + "/jwks"}})
		}, "'issuer'"},
		{"ShouldRefuseOpenIDProviderWithoutMetadata", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: nil})
		}, "'issuer'"},
		{"ShouldRefuseAuthorizationServerWithoutAnIssuer", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: {"jwks_uri": testLeafID + "/jwks"}})
		}, "'issuer'"},
		{"ShouldAcceptAnotherEntityTypeWithAnotherIssuer", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"issuer": testOtherID}})
		}, ""},
		{"ShouldRefuseOpenIDProviderWithAnotherIssuer", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testOtherID}})
		}, "'issuer'"},
		{"ShouldRefuseOpenIDProviderWithTheIssuerInAnotherForm", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testLeafID + "/"}})
		}, "'issuer'"},
		{"ShouldRefuseOpenIDProviderWithAnIssuerWhichIsNotAString", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": []string{testLeafID}}})
		}, "'issuer'"},
		{"ShouldRefuseOpenIDProviderWithAnIssuerWhichIsNull", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": nil}})
		}, "'issuer'"},
		{"ShouldRefuseAuthorizationServerWithAnotherIssuer", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: {"issuer": testOtherID}})
		}, "'issuer'"},
		{"ShouldAcceptTrustAnchor", anchor, func(c *entity.Config) {}, ""},
		{"ShouldAcceptTrustAnchorWithAuthorityHints", anchor, func(c *entity.Config) { c.AuthorityHints = testHints(testOtherID) }, ""},
		{"ShouldAcceptTrustAnchorWithTrustAnchorHintsAndAuthorityHints", anchor, func(c *entity.Config) {
			c.AuthorityHints, c.TrustAnchorHints = testHints(testOtherID), []string{testOtherID}
		}, ""},
		{"ShouldAcceptFederationRoleWithoutEntityType", leaf, func(c *entity.Config) {
			c.Metadata, c.Endpoints.Resolve, c.Resolver = nil, testLeafID+"/resolve", testResolverConfig(t, f)
		}, ""},
		{"ShouldAcceptEndpointWithPortPathAndQuery", leaf, func(c *entity.Config) {
			c.Endpoints.Resolve, c.Resolver = "https://rp.example:8443/a/resolve?tenant=a", testResolverConfig(t, f)
		}, ""},
		{"ShouldAcceptEndpointWithAnEncodedSemicolonInTheQuery", anchor, func(c *entity.Config) { c.Endpoints.Fetch = "https://ta.example/fetch?tenant=a%3Bb&mode=b" }, ""},
		{"ShouldAcceptProtocolKeysWhichAreNotFederationKeys", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}}})
		}, ""},
		{"ShouldAcceptProtocolKeyWhichCannotBeRead", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": map[string]any{"keys": []any{
				map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq", "pub": "AA"},
				map[string]any{"kty": "EC"},
			}}}})
		}, ""},
		{"ShouldAcceptTrustMark", leaf, func(c *entity.Config) { c.TrustMarks = testMarks(testMarkType, mark(tmi, testLeafID, testMarkType)) }, ""},

		{"ShouldRefuseZeroConfig", entity.Config{}, func(c *entity.Config) {}, "Entity Identifier"},
		{"ShouldRefuseEmptyEntityID", leaf, func(c *entity.Config) { c.EntityID = "" }, "Entity Identifier"},
		{"ShouldRefuseEntityIDWithHTTPScheme", leaf, func(c *entity.Config) { c.EntityID = "http://rp.example" }, "Entity Identifier"},
		{"ShouldRefuseEntityIDWithQuery", leaf, func(c *entity.Config) { c.EntityID = testLeafID + "?a=b" }, "Entity Identifier"},
		{"ShouldRefuseEntityIDWithFragment", leaf, func(c *entity.Config) { c.EntityID = testLeafID + "#a" }, "Entity Identifier"},
		{"ShouldRefuseNilSigner", leaf, func(c *entity.Config) { c.Signer = nil }, "Signer"},
		{"ShouldRefuseNegativeLifespan", leaf, func(c *entity.Config) { c.Lifespan = -time.Hour }, "Lifespan"},
		{"ShouldRefuseLifespanWithFractionOfSecond", leaf, func(c *entity.Config) { c.Lifespan = time.Hour + time.Millisecond }, "Lifespan"},
		{"ShouldRefuseNoEntityTypeAndNoFederationRole", leaf, func(c *entity.Config) { c.Metadata = nil }, "Entity Type"},
		{"ShouldRefuseEmptyMetadataAndNoFederationRole", leaf, func(c *entity.Config) { c.Metadata = testMetadata(federation.Metadata{}) }, "Entity Type"},
		{"ShouldRefuseEndpointWithHTTPScheme", leaf, func(c *entity.Config) { c.Endpoints.Resolve = "http://rp.example/resolve" }, "Endpoints.Resolve"},
		{"ShouldRefuseEndpointWithFragment", leaf, func(c *entity.Config) { c.Endpoints.TrustMark = "https://rp.example/mark#a" }, "Endpoints.TrustMark"},
		{"ShouldRefuseFetchEndpointWithHTTPScheme", anchor, func(c *entity.Config) { c.Endpoints.Fetch = "http://ta.example/fetch" }, "Endpoints.Fetch"},
		{"ShouldRefuseListEndpointWithFragment", anchor, func(c *entity.Config) { c.Endpoints.List = "https://ta.example/list#a" }, "Endpoints.List"},
		{"ShouldRefuseFetchEndpointWithAQueryWhichIsNotParsed", anchor, func(c *entity.Config) { c.Endpoints.Fetch = "https://ta.example/fetch?tenant=a;mode=b" }, "Endpoints.Fetch has a query component"},
		{"ShouldRefuseFetchEndpointWithParameterOfTheRequest", anchor, func(c *entity.Config) { c.Endpoints.Fetch = "https://ta.example/fetch?sub=a" }, "Endpoints.Fetch"},
		{"ShouldRefuseTrustMarkStatusEndpointWithHTTPScheme", leaf, func(c *entity.Config) { c.Endpoints.TrustMarkStatus = "http://rp.example/status" }, "Endpoints.TrustMarkStatus"},
		{"ShouldRefuseTrustMarkListEndpointWithFragment", leaf, func(c *entity.Config) { c.Endpoints.TrustMarkList = "https://rp.example/list#" }, "Endpoints.TrustMarkList"},
		{"ShouldRefuseHistoricalKeysEndpointWithHTTPScheme", leaf, func(c *entity.Config) { c.Endpoints.HistoricalKeys = "http://rp.example/keys" }, "Endpoints.HistoricalKeys"},
		{"ShouldRefuseFetchWithoutSubordinates", leaf, func(c *entity.Config) { c.Endpoints.Fetch = testLeafID + "/fetch" }, "Subordinates"},
		{"ShouldRefuseListWithoutSubordinates", leaf, func(c *entity.Config) { c.Endpoints.List = testLeafID + "/list" }, "Subordinates"},
		{"ShouldRefuseSubordinatesWithoutFetchAndList", anchor, func(c *entity.Config) { c.Endpoints.Fetch, c.Endpoints.List = "", "" }, "Endpoints.Fetch"},
		{"ShouldRefuseSubordinatesWithoutFetch", anchor, func(c *entity.Config) { c.Endpoints.Fetch = "" }, "Endpoints.Fetch"},
		{"ShouldRefuseSubordinatesWithoutList", anchor, func(c *entity.Config) { c.Endpoints.List = "" }, "Endpoints.List"},
		{"ShouldRefuseTrustAnchorWithoutSubordinates", anchor, func(c *entity.Config) {
			c.Subordinates, c.Endpoints, c.Metadata = nil, entity.Endpoints{}, testMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "TA"}})
		}, "Subordinates"},
		{"ShouldRefuseTrustAnchorWithoutSubordinatesWhichHasTheirEndpoints", anchor, func(c *entity.Config) { c.Subordinates = nil }, "Trust Anchor"},
		{"ShouldRefuseAuthorityHintMoreThanOnce", leaf, func(c *entity.Config) {
			c.AuthorityHints = testHints(testIntermediateID, testOtherID, testIntermediateID)
		}, "more than once"},
		{"ShouldRefuseTrustAnchorHintWhichIsTheEntity", leaf, func(c *entity.Config) { c.TrustAnchorHints = []string{testAnchorID, testLeafID} }, "TrustAnchorHints"},
		{"ShouldRefuseEmptyEntityType", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}, "": {}})
		}, "empty Entity Type"},
		{"ShouldRefuseProtocolJWKSWithKeyWhichIsNotAnObject", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": map[string]any{"keys": []any{"key"}}}})
		}, "JWK Set"},
		{"ShouldRefuseNoAuthorityHintsWithoutTrustAnchor", leaf, func(c *entity.Config) { c.AuthorityHints = nil }, "AuthorityHints"},
		{"ShouldRefuseEmptyAuthorityHintsWithoutTrustAnchor", leaf, func(c *entity.Config) { c.AuthorityHints = testHints() }, "authority_hints"},
		{"ShouldRefuseIntermediateWithoutAuthorityHints", testIntermediateConfig(f), func(c *entity.Config) { c.AuthorityHints = nil }, "AuthorityHints"},
		{"ShouldRefuseAuthorityHintWhichIsNotAnEntityIdentifier", leaf, func(c *entity.Config) { c.AuthorityHints = testHints("http://int.example") }, "authority_hints"},
		{"ShouldRefuseAuthorityHintWhichIsTheEntity", leaf, func(c *entity.Config) { c.AuthorityHints = testHints(testIntermediateID, testLeafID) }, "authority_hints"},
		{"ShouldRefuseTrustAnchorHintWhichIsNotAnEntityIdentifier", leaf, func(c *entity.Config) { c.TrustAnchorHints = []string{"ta"} }, "trust_anchor_hints"},
		{"ShouldRefuseTrustAnchorHintsOfTrustAnchorWithoutSuperiors", anchor, func(c *entity.Config) { c.TrustAnchorHints = []string{testOtherID} }, "TrustAnchorHints"},
		{"ShouldRefuseTrustAnchorHintsOfTrustAnchorWithEmptyAuthorityHints", anchor, func(c *entity.Config) {
			c.AuthorityHints, c.TrustAnchorHints = testHints(), []string{testOtherID}
		}, "trust_anchor_hints"},
		{"ShouldRefuseTrustMarkIssuersWithoutTrustAnchor", leaf, func(c *entity.Config) { c.TrustMarkIssuers = map[string][]string{testMarkType: {}} }, "TrustMarkIssuers"},
		{"ShouldRefuseTrustMarkIssuersOfIntermediate", testIntermediateConfig(f), func(c *entity.Config) { c.TrustMarkIssuers = map[string][]string{testMarkType: {testIssuerID}} }, "TrustMarkIssuers"},
		{"ShouldRefuseTrustMarkOwnersWithoutTrustAnchor", leaf, func(c *entity.Config) {
			c.TrustMarkOwners = map[string]federation.TrustMarkOwner{testMarkType: {Subject: testOtherID, JWKS: federationKeys}}
		}, "TrustMarkOwners"},
		{"ShouldRefuseTrustMarkOwnerWhichIsNotAnEntityIdentifier", anchor, func(c *entity.Config) {
			c.TrustMarkOwners = map[string]federation.TrustMarkOwner{testMarkType: {Subject: "owner", JWKS: federationKeys}}
		}, "Entity Configuration"},
		{"ShouldRefuseFederationKeyInProtocolJWKS", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": federationKeys}})
		}, "Federation Entity Key"},
		{"ShouldRefuseFederationKeyWithAnotherKeyIDInDecodedProtocolJWKS", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{"https://example.com/custom_type": {"jwks": encoded}})
		}, "Federation Entity Key"},
		{"ShouldRefuseFederationKeyInJWKSOfSecondEntityType", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{
				federation.EntityTypeOpenIDRelyingParty: {"jwks": &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}},
				federation.EntityTypeOAuthClient:        {"jwks": json.RawMessage(data)},
			})
		}, "Federation Entity Key"},
		{"ShouldRefuseFederationKeyWhichCannotBeReadInProtocolJWKS", leaf, func(c *entity.Config) {
			key := encoded["keys"].([]any)[1].(map[string]any)

			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": map[string]any{"keys": []any{
				map[string]any{"kty": key["kty"], "crv": key["crv"], "x": key["x"], "kid": "hidden", "use": 5, "x5c": "none"},
			}}}})
		}, "Federation Entity Key"},
		{"ShouldRefusePrivateKeyInProtocolJWKS", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{private}}}})
		}, "private or symmetric"},
		{"ShouldRefuseProtocolJWKSWithKeysInAnotherCase", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": map[string]any{"KEYS": []any{}}}})
		}, "no 'keys' member"},
		{"ShouldRefuseSymmetricKeyBesideKeysInAnotherCase", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": json.RawMessage(`{"keys":[{"kty":"oct","kid":"s","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}],"KEYS":[]}`)}})
		}, "private or symmetric"},
		{"ShouldRefuseFederationKeyBesideKeysInAnotherCase", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": json.RawMessage(`{"keys":[` + string(federationKey) + `],"KEYS":[]}`)}})
		}, "Federation Entity Key"},
		{"ShouldAcceptProtocolJWKSWithoutKeys", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": json.RawMessage(`{"keys":[]}`)}})
		}, ""},
		{"ShouldAcceptProtocolJWKSWithANullMemberOfKeysInAnotherCase", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": json.RawMessage(`{"keys":[` + string(protocolKey) + `],"Keys":null}`)}})
		}, ""},
		{"ShouldRefuseProtocolJWKSWhichIsNotAJWKSet", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": "keys"}})
		}, "JWK Set"},
		{"ShouldRefuseJWKSOfFederationEntity", leaf, func(c *entity.Config) {
			c.Metadata = testFederationEntity("jwks", &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}})
		}, "'jwks'"},
		{"ShouldRefuseJWKSURIOfFederationEntity", leaf, func(c *entity.Config) { c.Metadata = testFederationEntity("jwks_uri", testLeafID+"/jwks") }, "'jwks_uri'"},
		{"ShouldRefuseSignedJWKSURIOfFederationEntity", leaf, func(c *entity.Config) { c.Metadata = testFederationEntity("signed_jwks_uri", testLeafID+"/jwks") }, "'signed_jwks_uri'"},
		{"ShouldRefuseFetchEndpointOfMetadata", leaf, func(c *entity.Config) {
			c.Metadata = testFederationEntity(federation.MetadataFetchEndpoint, testLeafID+"/fetch")
		}, "'federation_fetch_endpoint'"},
		{"ShouldRefuseConfiguredEndpointOfMetadata", anchor, func(c *entity.Config) {
			c.Metadata = testFederationEntity(federation.MetadataListEndpoint, testAnchorID+"/other")
		}, "'federation_list_endpoint'"},
		{"ShouldRefuseResolveEndpointOfMetadata", leaf, func(c *entity.Config) {
			c.Metadata = testFederationEntity(federation.MetadataResolveEndpoint, testLeafID+"/resolve")
		}, "'federation_resolve_endpoint'"},
		{"ShouldRefuseAuthMethodsOfMetadata", anchor, func(c *entity.Config) {
			c.Metadata = testFederationEntity(federation.MetadataFetchEndpoint+federation.MetadataAuthMethodsSuffix, []string{federation.EndpointAuthMethodPrivateKeyJWT})
		}, "'federation_fetch_endpoint_auth_methods'"},
		{"ShouldRefuseAuthSigningAlgorithmsOfMetadata", anchor, func(c *entity.Config) {
			c.Metadata = testFederationEntity(federation.MetadataEndpointAuthSigningAlgValuesSupported, []string{"RS256"})
		}, "'endpoint_auth_signing_alg_values_supported'"},
		{"ShouldRefuseNullMetadataParameter", leaf, func(c *entity.Config) {
			c.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": nil}})
		}, "Entity Configuration"},
		{"ShouldRefuseTrustMarkWithAnotherType", leaf, func(c *entity.Config) {
			c.TrustMarks = testMarks(testOtherMarkType, mark(tmi, testLeafID, testMarkType))
		}, "of its element"},
		{"ShouldRefuseTrustMarkWithoutType", leaf, func(c *entity.Config) { c.TrustMarks = testMarks("", mark(tmi, testLeafID, testMarkType)) }, "of its element"},
		{"ShouldRefuseTrustMarkAboutAnotherEntity", leaf, func(c *entity.Config) { c.TrustMarks = testMarks(testMarkType, mark(tmi, testOtherID, testMarkType)) }, "another Entity"},
		{"ShouldRefuseSignerWithoutPublicKeys", leaf, func(c *entity.Config) { c.Signer = &testSigner{} }, "public Federation Entity Keys"},
		{"ShouldRefuseOptionsWithoutAlgorithm", leaf, func(c *entity.Config) {
			c.Options = &federation.Options{Algorithms: []jose.SignatureAlgorithm{"HS256"}}
		}, "Algorithms"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reported := &testErrors{}

			config := tc.base
			config.OnError = reported.OnError

			tc.change(&config)

			var (
				e   *entity.Entity
				err error
			)

			require.NotPanics(t, func() { e, err = entity.New(config) })

			if tc.err == "" {
				require.NoError(t, err)
				require.NotNil(t, e)

				return
			}

			require.Error(t, err)
			assert.Nil(t, e)
			assert.ErrorContains(t, err, tc.err)
			assert.NotContains(t, err.Error(), "left out")
			assert.Empty(t, reported.Errors())
		})
	}
}

func TestNewProtocolKeyMembers(t *testing.T) {
	f := federationtest.New(t)

	for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
		t.Run("ShouldRefuseMember/"+member, func(t *testing.T) {
			config := testLeafConfig(f)
			config.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": map[string]any{"keys": []any{
				map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq", "pub": "AA", member: "AA"},
			}}}})

			e, err := entity.New(config)

			assert.Nil(t, e)
			assert.ErrorContains(t, err, "private or symmetric")
		})
	}
}

func TestNewWithoutAnAnswer(t *testing.T) {
	testCases := []struct {
		name   string
		change func(source *testSource, signer *testSigner)
		cause  string
	}{
		{"ShouldReturnTheEntityWhenPublicKeysFails", func(_ *testSource, signer *testSigner) { signer.keysErr = errors.New(testCause) }, testCause},
		{"ShouldReturnTheEntityWhenSigningKeyFails", func(_ *testSource, signer *testSigner) { signer.signErr = errors.New(testCause) }, testCause},
		{"ShouldReturnTheEntityWhenMetadataFails", func(source *testSource, _ *testSigner) { source.err = errors.New(testCause) }, testCause},
		{"ShouldReturnTheEntityWhenMetadataFailsWithTheErrorOfARule", func(source *testSource, _ *testSigner) {
			source.err = federation.ErrServerError.WithCause(errors.New(testCause))
		}, testCause},
		{"ShouldReturnTheEntityWhenTrustMarksFails", func(source *testSource, _ *testSigner) { source.marksErr = errors.New(testCause) }, testCause},
		{"ShouldReturnTheEntityWhenAuthorityHintsFails", func(source *testSource, _ *testSigner) { source.hintsErr = errors.New(testCause) }, testCause},
		{"ShouldReturnTheEntityWhenAuthorityHintsFailsWithTheErrorOfARule", func(source *testSource, _ *testSigner) {
			source.hintsErr = federation.ErrServerError.WithCause(errors.New(testCause))
		}, testCause},
		{"ShouldReturnTheEntityWhenAuthorityHintsFailsWithHints", func(source *testSource, _ *testSigner) {
			source.hints, source.hintsErr = []string{testOtherID}, errors.New(testCause)
		}, testCause},
		{"ShouldReturnTheEntityWhenMetadataPanics", func(source *testSource, _ *testSigner) { source.panics = true }, "panicked"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := federationtest.New(t)

			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, hints: []string{testIntermediateID}}
			signer := &testSigner{signer: testEntitySigner(f, testLeafID)}
			reported := &testErrors{}

			tc.change(source, signer)

			config := testLeafConfig(f)
			config.Signer, config.Metadata, config.TrustMarks, config.OnError = signer, source.Metadata, source.Marks, reported.OnError
			config.AuthorityHints = source.Hints

			var (
				e   *entity.Entity
				err error
			)

			require.NotPanics(t, func() { e, err = entity.New(config) })
			require.NoError(t, err)
			require.NotNil(t, e)

			errs := reported.Wait(t, 1)

			require.Len(t, errs, 1)
			assert.ErrorIs(t, errs[0], federation.ErrServerError)
			assert.ErrorContains(t, errs[0], tc.cause)

			source.mu.Lock()
			source.err, source.marksErr, source.panics, source.hints, source.hintsErr = nil, nil, false, []string{testIntermediateID}, nil
			source.mu.Unlock()

			signer.mu.Lock()
			signer.keysErr, signer.signErr = nil, nil
			signer.mu.Unlock()

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			_, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
			assert.NoError(t, err)
			assert.Len(t, reported.Wait(t, 1), 1)
		})
	}

	t.Run("ShouldReturnTheEntityWithoutOnError", func(t *testing.T) {
		f := federationtest.New(t)

		config := testLeafConfig(f)
		config.Metadata = func(context.Context) (federation.Metadata, error) { return nil, errors.New(testCause) }

		e, err := entity.New(config)
		require.NoError(t, err)
		require.NotNil(t, e)

		compact, err := e.EntityConfiguration(t.Context())
		assert.Empty(t, compact)
		assert.ErrorIs(t, err, federation.ErrServerError)
		assert.ErrorContains(t, err, testCause)
	})

	t.Run("ShouldReturnTheEntityWhenOnErrorPanics", func(t *testing.T) {
		f := federationtest.New(t)

		config := testLeafConfig(f)
		config.Metadata = func(context.Context) (federation.Metadata, error) { return nil, errors.New(testCause) }
		config.OnError = func(context.Context, error) { panic(testCause) }

		var (
			e   *entity.Entity
			err error
		)

		require.NotPanics(t, func() { e, err = entity.New(config) })
		require.NoError(t, err)
		require.NotNil(t, e)
	})

	t.Run("ShouldLeaveOutTheTrustMarkWhichTheOptionsRefuse", func(t *testing.T) {
		f := federationtest.New(t)

		tmi := testEntitySigner(f, testIssuerID)
		held := testMark(t, f, tmi, testLeafID, testMarkType, 0)
		reported := &testErrors{}

		config := testLeafConfig(f)
		config.TrustMarks = testMarks(testOtherMarkType, "a.b.c", testMarkType, held, testMarkType, f.Entity(testIssuerID).Configuration())
		config.OnError = reported.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []any{map[string]any{"trust_mark_type": testMarkType, "trust_mark": held}}, testSegment(t, compact, 1)["trust_marks"])

		errs := reported.Wait(t, 2)

		require.Len(t, errs, 2)
		assert.ErrorContains(t, errs[0], "index 0")
		assert.ErrorContains(t, errs[1], "index 2")
	})

	t.Run("ShouldEndWhenTheBuildDoesNotFinishInTime", func(t *testing.T) {
		for _, ignores := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				reported := &testErrors{}

				config, _ := testPlainConfig(t)
				config.OnError = reported.OnError
				config.Metadata = func(ctx context.Context) (federation.Metadata, error) {
					if ignores {
						<-release

						return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}, nil
					}

					<-ctx.Done()

					return nil, ctx.Err()
				}

				start := time.Now()

				e, err := entity.New(config)
				require.NoError(t, err)
				require.NotNil(t, e)

				assert.Equal(t, testBuildTimeout, time.Since(start))

				errs := reported.Wait(t, 1)

				require.Len(t, errs, 1)
				assert.ErrorIs(t, errs[0], federation.ErrServerError)
				assert.ErrorIs(t, errs[0], context.DeadlineExceeded)

				close(release)
			})
		}
	})
}

func TestEntityConfiguration(t *testing.T) {
	t.Run("ShouldPublishLeaf", func(t *testing.T) {
		f := federationtest.New(t)

		config := testLeafConfig(f)
		config.Lifespan = time.Hour
		config.Metadata = testMetadata(federation.Metadata{
			federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP", "redirect_uris": []string{testLeafID + "/cb"}},
			federation.EntityTypeOAuthClient:        nil,
			federation.EntityTypeOAuthResource:      {},
		})

		compact := testConfiguration(t, config)

		header := testSegment(t, compact, 0)
		assert.Equal(t, federation.TypeEntityStatement, header["typ"])

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		assert.Equal(t, testLeafID, statement.Issuer)
		assert.Equal(t, testLeafID, statement.Subject)
		assert.True(t, statement.IsEntityConfiguration())
		assert.Equal(t, f.Now().Unix(), statement.IssuedAt)
		assert.Equal(t, int64(3600), statement.ExpiresAt-statement.IssuedAt)
		assert.Equal(t, []string{testIntermediateID}, statement.AuthorityHints)

		keys, err := config.Signer.PublicKeys(t.Context())
		require.NoError(t, err)

		assert.Equal(t, header["kid"], keys.Keys[0].KeyID)
		assert.NoError(t, statement.VerifySignature(keys))

		expected, err := json.Marshal(keys)
		require.NoError(t, err)

		claims := testSegment(t, compact, 1)

		actual, err := json.Marshal(claims["jwks"])
		require.NoError(t, err)

		assert.JSONEq(t, string(expected), string(actual))

		assert.Equal(t, map[string]any{
			federation.EntityTypeOpenIDRelyingParty: map[string]any{"client_name": "RP", "redirect_uris": []any{testLeafID + "/cb"}},
			federation.EntityTypeOAuthClient:        map[string]any{},
			federation.EntityTypeOAuthResource:      map[string]any{},
		}, claims["metadata"])

		for _, name := range []string{"trust_mark_issuers", "trust_mark_owners", "trust_marks", "trust_anchor_hints", "crit", "constraints", "source_endpoint"} {
			assert.NotContains(t, claims, name)
		}

		assert.Len(t, claims, 7)
	})

	t.Run("ShouldSignDefaultLifespan", func(t *testing.T) {
		f := federationtest.New(t)

		claims := testSegment(t, testConfiguration(t, testLeafConfig(f)), 1)

		assert.Equal(t, float64(24*60*60), claims["exp"].(float64)-claims["iat"].(float64))
	})

	t.Run("ShouldPublishExactlyTheEndpointsAndTheInformationalMetadata", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.Metadata = testFederationEntity("organization_name", "TA")
		config.Endpoints = entity.Endpoints{
			Fetch:           testAnchorID + "/fetch",
			List:            testAnchorID + "/list?tenant=a",
			Resolve:         testAnchorID + "/resolve",
			TrustMark:       testAnchorID + "/mark",
			TrustMarkStatus: testAnchorID + "/status",
			TrustMarkList:   testAnchorID + "/marked",
			HistoricalKeys:  testAnchorID + "/keys",
		}
		config.HistoricalKeys = &testHistory{}
		config.Resolver = testResolverConfig(t, f)
		config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: entity.NewMemoryTrustMarkStorage(), Types: map[string]entity.TrustMarkType{testMarkType: {}}}

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.Equal(t, map[string]any{federation.EntityTypeFederationEntity: map[string]any{
			"organization_name":                     "TA",
			"federation_fetch_endpoint":             testAnchorID + "/fetch",
			"federation_list_endpoint":              testAnchorID + "/list?tenant=a",
			"federation_resolve_endpoint":           testAnchorID + "/resolve",
			"federation_trust_mark_endpoint":        testAnchorID + "/mark",
			"federation_trust_mark_status_endpoint": testAnchorID + "/status",
			"federation_trust_mark_list_endpoint":   testAnchorID + "/marked",
			"federation_historical_keys_endpoint":   testAnchorID + "/keys",
		}}, claims["metadata"])
	})

	t.Run("ShouldPublishOnlyTheEndpointsWhichAreConfigured", func(t *testing.T) {
		f := federationtest.New(t)

		claims := testSegment(t, testConfiguration(t, testIntermediateConfig(f)), 1)

		assert.Equal(t, map[string]any{federation.EntityTypeFederationEntity: map[string]any{
			"federation_fetch_endpoint": testIntermediateID + "/fetch",
			"federation_list_endpoint":  testIntermediateID + "/list",
		}}, claims["metadata"])

		assert.Equal(t, []any{testAnchorID}, claims["authority_hints"])
	})

	t.Run("ShouldNotChangeTheMetadataOfTheIntegrator", func(t *testing.T) {
		f := federationtest.New(t)

		metadata := federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "TA"}, federation.EntityTypeOAuthResource: nil}

		config := testAnchorConfig(f)
		config.Metadata = testMetadata(metadata)

		testConfiguration(t, config)

		assert.Equal(t, federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "TA"}, federation.EntityTypeOAuthResource: nil}, metadata)
	})

	t.Run("ShouldOmitAuthorityHintsOfTrustAnchor", func(t *testing.T) {
		f := federationtest.New(t)

		for _, hints := range []func(context.Context) ([]string, error){nil, testHints(), func(context.Context) ([]string, error) { return []string{}, nil }} {
			config := testAnchorConfig(f)
			config.AuthorityHints = hints

			claims := testSegment(t, testConfiguration(t, config), 1)

			assert.NotContains(t, claims, "authority_hints")
			assert.NotContains(t, claims, "trust_anchor_hints")
		}
	})

	t.Run("ShouldPublishAuthorityHintsAndTrustAnchorHints", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.AuthorityHints, config.TrustAnchorHints = testHints(testOtherID, testIssuerID), []string{testOtherID}

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.Equal(t, []any{testOtherID, testIssuerID}, claims["authority_hints"])
		assert.Equal(t, []any{testOtherID}, claims["trust_anchor_hints"])
	})

	t.Run("ShouldNotPublishATrustAnchorWithoutTheAuthorityHintsWhichCouldNotBeObtained", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source, reported := &testSource{hints: []string{testOtherID}}, &testErrors{}

			config, _ := testPlainConfig(t)
			config.TrustAnchor, config.Subordinates, config.AuthorityHints, config.OnError = true, testStorage{}, source.Hints, reported.OnError
			config.Endpoints = entity.Endpoints{Fetch: testLeafID + "/fetch", List: testLeafID + "/list"}

			e, err := entity.New(config)
			require.NoError(t, err)

			first, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)
			require.Equal(t, []any{testOtherID}, testSegment(t, first, 1)["authority_hints"])

			source.mu.Lock()
			source.hints, source.hintsErr = nil, errors.New(testCause)
			source.mu.Unlock()

			time.Sleep(7 * time.Minute)

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)
			assert.Equal(t, first, compact)

			time.Sleep(6 * time.Minute)

			compact, err = e.EntityConfiguration(t.Context())
			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, testCause)
			assert.Empty(t, compact)

			for _, err = range reported.Errors() {
				assert.ErrorContains(t, err, "the 'authority_hints' could not be obtained")
			}

			assert.NotEmpty(t, reported.Errors())
		})
	})

	t.Run("ShouldPublishTrustMarkIssuersAndOwnersOfTrustAnchor", func(t *testing.T) {
		f := federationtest.New(t)

		owner, err := testEntitySigner(f, testOtherID).PublicKeys(t.Context())
		require.NoError(t, err)

		config := testAnchorConfig(f)
		config.TrustMarkIssuers = map[string][]string{testMarkType: {testIssuerID, testOtherID}, testOtherMarkType: {}}
		config.TrustMarkOwners = map[string]federation.TrustMarkOwner{testMarkType: {Subject: testOtherID, JWKS: owner}}

		e, err := entity.New(config)
		require.NoError(t, err)

		config.TrustMarkIssuers[testMarkType][0] = testLeafID
		delete(config.TrustMarkOwners, testMarkType)

		f.SetNow(f.Now().Add(24 * time.Hour))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		claims := testSegment(t, compact, 1)

		assert.Equal(t, map[string]any{testMarkType: []any{testIssuerID, testOtherID}, testOtherMarkType: []any{}}, claims["trust_mark_issuers"])

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		require.Len(t, statement.TrustMarkOwners, 1)
		assert.Equal(t, testOtherID, statement.TrustMarkOwners[testMarkType].Subject)
		assert.Equal(t, owner.Keys[0].KeyID, statement.TrustMarkOwners[testMarkType].JWKS.Keys[0].KeyID)

		owners, err := json.Marshal(claims["trust_mark_owners"])
		require.NoError(t, err)

		expected, err := json.Marshal(map[string]federation.TrustMarkOwner{testMarkType: {Subject: testOtherID, JWKS: owner}})
		require.NoError(t, err)

		assert.JSONEq(t, string(expected), string(owners))
	})

	t.Run("ShouldOmitTrustMarkIssuersAndOwnersWhichAreEmpty", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.TrustMarkIssuers, config.TrustMarkOwners = map[string][]string{}, map[string]federation.TrustMarkOwner{}

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.NotContains(t, claims, "trust_mark_issuers")
		assert.NotContains(t, claims, "trust_mark_owners")
	})

	t.Run("ShouldPublishTrustMarksWithTheTypeOfEachJWT", func(t *testing.T) {
		f := federationtest.New(t)

		tmi := testEntitySigner(f, testIssuerID)

		first, second := testMark(t, f, tmi, testLeafID, testMarkType, 0), testMark(t, f, tmi, testLeafID, testOtherMarkType, time.Hour)

		config := testLeafConfig(f)
		config.TrustMarks = testMarks(testMarkType, first, testOtherMarkType, second)

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.Equal(t, []any{
			map[string]any{"trust_mark_type": testMarkType, "trust_mark": first},
			map[string]any{"trust_mark_type": testOtherMarkType, "trust_mark": second},
		}, claims["trust_marks"])

		for _, element := range claims["trust_marks"].([]any) {
			entry := element.(map[string]any)

			assert.Equal(t, testSegment(t, entry["trust_mark"].(string), 1)["trust_mark_type"], entry["trust_mark_type"])
		}
	})

	t.Run("ShouldLeaveOutTrustMarkWhichHasExpired", func(t *testing.T) {
		f := federationtest.New(t)

		tmi := testEntitySigner(f, testIssuerID)

		short, long := testMark(t, f, tmi, testLeafID, testMarkType, time.Minute), testMark(t, f, tmi, testLeafID, testOtherMarkType, time.Hour)

		config := testLeafConfig(f)
		config.TrustMarks = testMarks(testMarkType, short, testOtherMarkType, long)

		e, err := entity.New(config)
		require.NoError(t, err)

		f.SetNow(f.Now().Add(time.Minute))

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []any{map[string]any{"trust_mark_type": testOtherMarkType, "trust_mark": long}}, testSegment(t, compact, 1)["trust_marks"])

		f.SetNow(f.Now().Add(time.Hour))

		compact, err = e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.NotContains(t, testSegment(t, compact, 1), "trust_marks")

		_, err = entity.New(config)
		assert.NoError(t, err)
	})

	t.Run("ShouldOmitTrustMarksWhenThereAreNone", func(t *testing.T) {
		f := federationtest.New(t)

		config := testLeafConfig(f)
		config.TrustMarks = testMarks()

		assert.NotContains(t, testSegment(t, testConfiguration(t, config), 1), "trust_marks")
	})

	t.Run("ShouldCheckTheRulesAtEveryBuild", func(t *testing.T) {
		testCases := []struct {
			name   string
			change func(t *testing.T, signer *testSigner, s *testSource)
		}{
			{"ShouldRefuseMetadataError", func(_ *testing.T, _ *testSigner, s *testSource) { s.err = errors.New(testCause) }},
			{"ShouldRefuseNoEntityType", func(_ *testing.T, _ *testSigner, s *testSource) { s.metadata = nil }},
			{"ShouldRefuseJWKSOfFederationEntity", func(_ *testing.T, _ *testSigner, s *testSource) {
				s.metadata = federation.Metadata{federation.EntityTypeFederationEntity: {"jwks_uri": testLeafID + "/jwks"}}
			}},
			{"ShouldRefuseEndpointOfMetadata", func(_ *testing.T, _ *testSigner, s *testSource) {
				s.metadata = federation.Metadata{federation.EntityTypeFederationEntity: {federation.MetadataFetchEndpoint: testLeafID + "/fetch"}}
			}},
			{"ShouldRefuseFederationKeyInProtocolJWKS", func(t *testing.T, signer *testSigner, s *testSource) {
				keys, err := signer.PublicKeys(t.Context())
				require.NoError(t, err)

				s.metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"jwks": keys}}
			}},
			{"ShouldRefuseEmptyAuthorityHints", func(_ *testing.T, _ *testSigner, s *testSource) { s.hints = nil }},
			{"ShouldRefuseAuthorityHintWhichIsNotAnEntityIdentifier", func(_ *testing.T, _ *testSigner, s *testSource) { s.hints = []string{"int"} }},
			{"ShouldRefuseAuthorityHintMoreThanOnce", func(_ *testing.T, _ *testSigner, s *testSource) {
				s.hints = []string{testIntermediateID, testIntermediateID}
			}},
			{"ShouldRefuseTrustMarksError", func(_ *testing.T, _ *testSigner, s *testSource) { s.marksErr = errors.New(testCause) }},
			{"ShouldRefuseIssuerWhichIsNotTheEntity", func(_ *testing.T, _ *testSigner, s *testSource) {
				s.metadata = federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testOtherID}}
			}},
			{"ShouldRefuseAuthorityHintsError", func(_ *testing.T, _ *testSigner, s *testSource) { s.hintsErr = errors.New(testCause) }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					source := &testSource{
						metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}},
						hints:    []string{testIntermediateID},
					}

					config, signer := testPlainConfig(t)
					config.AuthorityHints, config.Metadata, config.TrustMarks = source.Hints, source.Metadata, source.Marks

					e, err := entity.New(config)
					require.NoError(t, err)

					metadata, hints := source.metadata, source.hints

					source.mu.Lock()
					tc.change(t, signer, source)
					source.mu.Unlock()

					first, err := e.EntityConfiguration(t.Context())
					require.NoError(t, err)

					time.Sleep(12 * time.Minute)

					compact, err := e.EntityConfiguration(t.Context())
					assert.ErrorIs(t, err, federation.ErrServerError)
					assert.Empty(t, compact)

					calls := source.Calls()

					compact, err = e.EntityConfiguration(t.Context())
					assert.ErrorIs(t, err, federation.ErrServerError)
					assert.Empty(t, compact)
					assert.Equal(t, calls, source.Calls())

					source.mu.Lock()
					source.metadata, source.err, source.hints, source.hintsErr, source.marks, source.marksErr = metadata, nil, hints, nil, nil, nil
					source.mu.Unlock()

					time.Sleep(testRetryDelay)

					compact, err = e.EntityConfiguration(t.Context())
					require.NoError(t, err)
					assert.NotEqual(t, first, compact)

					_, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, nil)
					assert.NoError(t, err)
				})
			})
		}
	})
}

func TestServeEntityConfiguration(t *testing.T) {
	t.Run("ShouldServeGet", func(t *testing.T) {
		f := federationtest.New(t)

		config := testLeafConfig(f)
		config.Lifespan = time.Hour

		e, err := entity.New(config)
		require.NoError(t, err)

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		for _, target := range []string{federation.WellKnownPath, federation.WellKnownPath + "?sub=" + testOtherID + "&unknown=1"} {
			recorder := httptest.NewRecorder()

			e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, []string{"application/entity-statement+jwt"}, recorder.Header().Values("Content-Type"))
			assert.Equal(t, []string{strconv.Itoa(len(compact))}, recorder.Header().Values("Content-Length"))
			assert.Equal(t, []string{"max-age=360"}, recorder.Header().Values("Cache-Control"))
			assert.Equal(t, compact, recorder.Body.String())
		}

		f.SetNow(f.Now().Add(100 * time.Second))

		recorder := httptest.NewRecorder()

		e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, federation.WellKnownPath, nil))

		assert.Equal(t, []string{"max-age=260"}, recorder.Header().Values("Cache-Control"))
		assert.Equal(t, compact, recorder.Body.String())
	})

	t.Run("ShouldServeHeadWithoutTheBody", func(t *testing.T) {
		f := federationtest.New(t)

		e, err := entity.New(testLeafConfig(f))
		require.NoError(t, err)

		compact, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(e.ServeEntityConfiguration))
		defer server.Close()

		for _, method := range []string{http.MethodHead, http.MethodGet} {
			request, err := http.NewRequestWithContext(t.Context(), method, server.URL+federation.WellKnownPath, nil)
			require.NoError(t, err)

			response, err := server.Client().Do(request)
			require.NoError(t, err)

			body, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())

			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.Equal(t, "application/entity-statement+jwt", response.Header.Get("Content-Type"))
			assert.Equal(t, strconv.Itoa(len(compact)), response.Header.Get("Content-Length"))

			if method == http.MethodHead {
				assert.Empty(t, body)
			} else {
				assert.Equal(t, compact, string(body))
			}
		}
	})

	t.Run("ShouldRefuseOtherMethods", func(t *testing.T) {
		f := federationtest.New(t)

		source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
		reported := &testErrors{}

		config := testLeafConfig(f)
		config.Metadata, config.OnError = source.Metadata, reported.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		f.SetNow(f.Now().Add(24 * time.Hour))

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, "get"} {
			recorder := httptest.NewRecorder()

			e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), method, federation.WellKnownPath, strings.NewReader("sub="+testLeafID)))

			assert.Equal(t, http.StatusMethodNotAllowed, recorder.Code, method)
			assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
			assert.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))
			assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))

			var body map[string]any

			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
			assert.Equal(t, "invalid_request", body["error"])
			assert.NotEmpty(t, body["error_description"])
			assert.Len(t, body, 2)
		}

		assert.Equal(t, 1, source.Calls())
		assert.Empty(t, reported.Errors())
	})

	t.Run("ShouldAnswerServerErrorWithoutTheCause", func(t *testing.T) {
		causes := []error{
			errors.New(testCause),
			federation.ErrNotFound.WithDescription(testCause),
			federation.ErrInvalidRequest.WithCause(errors.New(testCause)),
		}

		for _, cause := range causes {
			f := federationtest.New(t)

			source := &testSource{metadata: federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {}}}
			reported := &testErrors{}

			config := testLeafConfig(f)
			config.Metadata, config.OnError = source.Metadata, reported.OnError

			e, err := entity.New(config)
			require.NoError(t, err)

			f.SetNow(f.Now().Add(24 * time.Hour))

			source.mu.Lock()
			source.err = cause
			source.mu.Unlock()

			for _, method := range []string{http.MethodGet, http.MethodHead} {
				recorder := httptest.NewRecorder()

				e.ServeEntityConfiguration(recorder, httptest.NewRequestWithContext(t.Context(), method, federation.WellKnownPath, nil))

				assert.Equal(t, http.StatusInternalServerError, recorder.Code)
				assert.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))
				assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
				assert.NotContains(t, recorder.Body.String(), testCause)

				var body map[string]any

				require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
				assert.Equal(t, map[string]any{"error": "server_error", "error_description": federation.ErrServerError.Description}, body)
			}

			errs := reported.Wait(t, 1)

			require.Len(t, errs, 1)
			assert.ErrorIs(t, errs[0], federation.ErrServerError)
			assert.ErrorContains(t, errs[0], testCause)
			assert.Equal(t, 2, source.Calls())
		}
	})
}

func TestTrustChain(t *testing.T) {
	f := federationtest.New(t)

	leafConfig, intermediateConfig, anchorConfig := testLeafConfig(f), testIntermediateConfig(f), testAnchorConfig(f)

	leafConfig.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}})
	intermediateConfig.Metadata = testFederationEntity("organization_name", "Intermediate")

	configurations := map[string]string{}

	for _, config := range []entity.Config{leafConfig, intermediateConfig, anchorConfig} {
		configurations[config.EntityID] = testConfiguration(t, config)
	}

	subordinate := func(issuer entity.Config, subject entity.Config) (compact string) {
		keys, err := subject.Signer.PublicKeys(t.Context())
		require.NoError(t, err)

		now := f.Now().Unix()

		compact, err = federation.SignEntityStatement(t.Context(), issuer.Signer, &federation.EntityStatement{
			Issuer: issuer.EntityID, Subject: subject.EntityID, IssuedAt: now, ExpiresAt: now + 3600, JWKS: keys, SourceEndpoint: issuer.Endpoints.Fetch,
		}, federation.KindEntityStatement, nil, f.Options())
		require.NoError(t, err)

		return compact
	}

	raw := []string{
		configurations[testLeafID],
		subordinate(intermediateConfig, leafConfig),
		subordinate(anchorConfig, intermediateConfig),
		configurations[testAnchorID],
	}

	anchors := []federation.TrustAnchor{f.Entity(testAnchorID).TrustAnchor()}

	chain, err := federation.ValidateTrustChain(raw, anchors, f.Options())
	require.NoError(t, err)

	assert.Equal(t, testLeafID, chain.Subject)
	assert.Equal(t, testAnchorID, chain.TrustAnchor)
	assert.Equal(t, federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}}, chain.Metadata)
	assert.Equal(t, f.Now().Add(time.Hour).Unix(), chain.ExpiresAt.Unix())

	chain, err = federation.ValidateTrustChain([]string{configurations[testIntermediateID], raw[2], raw[3]}, anchors, f.Options())
	require.NoError(t, err)

	assert.Equal(t, testIntermediateID, chain.Subject)
	assert.Equal(t, testIntermediateID+"/fetch", chain.Metadata[federation.EntityTypeFederationEntity][federation.MetadataFetchEndpoint])
	assert.Equal(t, "Intermediate", chain.Metadata[federation.EntityTypeFederationEntity]["organization_name"])

	chain, err = federation.ValidateTrustChain([]string{configurations[testAnchorID]}, anchors, f.Options())
	require.NoError(t, err)

	assert.Equal(t, testAnchorID, chain.Subject)
}

type testStorage struct{}

func (testStorage) GetSubordinate(context.Context, string) (subordinate *entity.Subordinate, err error) {
	return nil, federation.ErrNotFound
}

func (testStorage) ListSubordinates(context.Context) (listings []entity.SubordinateListing, err error) {
	return nil, nil
}

type testSource struct {
	mu       sync.Mutex
	calls    int
	metadata federation.Metadata
	err      error
	panics   bool
	hints    []string
	hintsErr error
	marks    []federation.TrustMarkEntry
	marksErr error
}

func (s *testSource) Metadata(context.Context) (metadata federation.Metadata, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls++

	if s.panics {
		panic(testCause)
	}

	return s.metadata, s.err
}

func (s *testSource) Hints(context.Context) (hints []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hints, s.hintsErr
}

func (s *testSource) Marks(context.Context) (marks []federation.TrustMarkEntry, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.marks, s.marksErr
}

func (s *testSource) Calls() (calls int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.calls
}

func (s *testSource) Fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.err = err
}

type testErrors struct {
	mu   sync.Mutex
	errs []error
}

func (r *testErrors) OnError(_ context.Context, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.errs = append(r.errs, err)
}

func (r *testErrors) Errors() (errs []error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.errs)
}

func (r *testErrors) Wait(t *testing.T, n int) (errs []error) {
	t.Helper()

	assert.Eventually(t, func() bool { return len(r.Errors()) >= n }, time.Second, time.Millisecond)

	return r.Errors()
}

type testSigner struct {
	mu      sync.Mutex
	signer  federation.Signer
	keysErr error
	signErr error
}

func (s *testSigner) Set(signer federation.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.signer = signer
}

func (s *testSigner) FailKeys(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.keysErr = err
}

func (s *testSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.signer == nil || s.signErr != nil {
		return nil, s.signErr
	}

	return s.signer.SigningKey(ctx)
}

func (s *testSigner) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.signer == nil || s.keysErr != nil {
		return nil, s.keysErr
	}

	return s.signer.PublicKeys(ctx)
}

func testPlainConfig(t *testing.T) (config entity.Config, signer *testSigner) {
	t.Helper()

	static, err := federation.NewStaticSigner(testKey(t))
	require.NoError(t, err)

	signer = &testSigner{signer: static}

	return entity.Config{
		EntityID:       testLeafID,
		Signer:         signer,
		Lifespan:       time.Hour,
		AuthorityHints: testHints(testIntermediateID),
		Metadata:       testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}}),
	}, signer
}

func testLeafConfig(f *federationtest.Federation) (config entity.Config) {
	return entity.Config{
		EntityID:       testLeafID,
		Signer:         testEntitySigner(f, testLeafID),
		AuthorityHints: testHints(testIntermediateID),
		Metadata:       testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}}),
		Options:        f.Options(),
	}
}

func testIntermediateConfig(f *federationtest.Federation) (config entity.Config) {
	return entity.Config{
		EntityID:       testIntermediateID,
		Signer:         testEntitySigner(f, testIntermediateID),
		AuthorityHints: testHints(testAnchorID),
		Endpoints:      entity.Endpoints{Fetch: testIntermediateID + "/fetch", List: testIntermediateID + "/list"},
		Subordinates:   testStorage{},
		Options:        f.Options(),
	}
}

func testAnchorConfig(f *federationtest.Federation) (config entity.Config) {
	return entity.Config{
		EntityID:     testAnchorID,
		Signer:       testEntitySigner(f, testAnchorID),
		TrustAnchor:  true,
		Endpoints:    entity.Endpoints{Fetch: testAnchorID + "/fetch", List: testAnchorID + "/list"},
		Subordinates: testStorage{},
		Options:      f.Options(),
	}
}

func testEntitySigner(f *federationtest.Federation, id string) (signer federation.Signer) {
	testSigners.Lock()
	defer testSigners.Unlock()

	key := testSignerKey{f, id}

	if signer = testSigners.signers[key]; signer == nil {
		signer = f.AddEntity(id).Signer()

		testSigners.signers[key] = signer
	}

	return signer
}

type testSignerKey struct {
	f  *federationtest.Federation
	id string
}

var testSigners = struct {
	sync.Mutex
	signers map[testSignerKey]federation.Signer
}{signers: map[testSignerKey]federation.Signer{}}

func testHints(hints ...string) (source func(ctx context.Context) ([]string, error)) {
	return func(context.Context) ([]string, error) { return hints, nil }
}

func testMetadata(metadata federation.Metadata) (source func(ctx context.Context) (federation.Metadata, error)) {
	return func(context.Context) (federation.Metadata, error) { return metadata, nil }
}

func testFederationEntity(name string, value any) (source func(ctx context.Context) (federation.Metadata, error)) {
	return testMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {name: value}})
}

func testMarks(pairs ...string) (source func(ctx context.Context) ([]federation.TrustMarkEntry, error)) {
	marks := make([]federation.TrustMarkEntry, 0, len(pairs)/2)

	for i := 0; i+1 < len(pairs); i += 2 {
		marks = append(marks, federation.TrustMarkEntry{Type: pairs[i], TrustMark: pairs[i+1]})
	}

	return func(context.Context) ([]federation.TrustMarkEntry, error) { return marks, nil }
}

func testMark(t *testing.T, f *federationtest.Federation, issuer federation.Signer, subject, markType string, lifespan time.Duration) (compact string) {
	t.Helper()

	return testMarkAt(t, f.Now(), issuer, subject, markType, lifespan)
}

func testMarkAt(t *testing.T, issued time.Time, issuer federation.Signer, subject, markType string, lifespan time.Duration) (compact string) {
	t.Helper()

	mark := &federation.TrustMark{Issuer: testIssuerID, Subject: subject, Type: markType, IssuedAt: issued.Unix()}

	if lifespan != 0 {
		mark.ExpiresAt = issued.Add(lifespan).Unix()
	}

	compact, err := federation.SignTrustMark(t.Context(), issuer, mark, "", nil)
	require.NoError(t, err)

	return compact
}

func testRSASigner(t *testing.T, alg jose.SignatureAlgorithm) (signer *federation.StaticSigner) {
	t.Helper()

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signer, err = federation.NewStaticSigner(jose.JSONWebKey{Key: private, Algorithm: string(alg)})
	require.NoError(t, err)

	return signer
}

func testKey(t *testing.T) (key jose.JSONWebKey) {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	key = jose.JSONWebKey{Key: private}

	thumbprint, err := key.Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	key.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)

	return key
}

func testPublicKey(t *testing.T) (key jose.JSONWebKey) {
	t.Helper()

	key = testKey(t)

	return key.Public()
}

func testConfiguration(t *testing.T, config entity.Config) (compact string) {
	t.Helper()

	e, err := entity.New(config)
	require.NoError(t, err)

	compact, err = e.EntityConfiguration(t.Context())
	require.NoError(t, err)

	return compact
}

func testSegment(t *testing.T, compact string, index int) (object map[string]any) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	data, err := base64.RawURLEncoding.DecodeString(segments[index])
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(data, &object))

	return object
}

func testCurrent(compact string, opts *federation.Options) (err error) {
	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, opts)
	if err != nil {
		return err
	}

	return statement.VerifySignature(statement.JWKS)
}
