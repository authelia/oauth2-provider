// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestVerifyCredential(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)
	binder := &testBinder{}

	verifier := pki.verifier()
	verifier.Binder = binder

	actual, err := verifier.Verify(t.Context(), presentTestCredential(t, issued, pki.holder), testKeyBindingPolicy())

	require.NoError(t, err)
	require.NotNil(t, actual.Issuer)
	assert.Equal(t, MechanismX5C, actual.Issuer.Mechanism)
	assert.Equal(t, pki.leaf, actual.Issuer.Certificate)
	assert.Equal(t, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, actual.Issuer.Chain)
	assert.Equal(t, testIssuer, actual.Issuer.ClaimedIssuer)
	assert.Equal(t, pki.leaf.PublicKey, actual.Issuer.Key)
	assert.Equal(t, testIssuer, actual.Payload["iss"])
	assert.Equal(t, "Arthur", actual.Payload["given_name"])
	assert.Equal(t, "Cottington", actual.Payload["address"].(map[string]any)["locality"])
	assert.Equal(t, testVCT, actual.Type)
	assert.Equal(t, []string{testVCTGeneral}, actual.AlsoKnownAs)
	assert.Equal(t, map[string]any{"idx": json.Number("7"), "uri": testStatusURI}, actual.Status["status_list"])
	assert.True(t, actual.HolderKey.Valid())
	assert.Equal(t, testNonce, actual.KeyBinding["nonce"])
	assert.ElementsMatch(t, []string{`["given_name"]`, `["address","locality"]`}, disclosedPaths(actual.Disclosures))
	assert.True(t, actual.IsType(testVCT))
	assert.True(t, actual.IsType(testVCTGeneral))
	assert.False(t, actual.IsType("urn:example:other"))
	assert.False(t, actual.IsType(""))
	require.Len(t, binder.identities, 1)
	assert.Same(t, actual.Issuer, binder.identities[0])
	assert.Equal(t, actual.Payload, binder.payloads[0])
}

func TestVerifyWithoutKeyBinding(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	actual, err := pki.verifier().Verify(t.Context(), issued.String(), nil)

	require.NoError(t, err)
	assert.Nil(t, actual.HolderKey)
	assert.Nil(t, actual.KeyBinding)
	assert.Equal(t, []string{testVCTGeneral}, actual.AlsoKnownAs)
}

func TestVerify(t *testing.T) {
	pki := newTestPKI(t)

	leafHeader := func(mutate func(header map[string]any)) map[string]any {
		header := testHeader(pki.leaf, pki.intermediate)

		if mutate != nil {
			mutate(header)
		}

		return header
	}

	raw := func(t *testing.T, header func(map[string]any), claims func(map[string]any), disclosable ...claimspath.Pointer) string {
		t.Helper()

		values := pki.claims(t)

		if claims != nil {
			claims(values)
		}

		return issueTestRaw(t, pki.leafKey, jose.ES256, leafHeader(header), values, disclosable...).String()
	}

	signed := func(t *testing.T, key any, alg jose.SignatureAlgorithm, header map[string]any) string {
		t.Helper()

		return issueTestRaw(t, key, alg, header, pki.claims(t)).String()
	}

	identity := func() *IssuerIdentity {
		return &IssuerIdentity{Mechanism: testMechanism, Key: pki.leaf.PublicKey}
	}

	useResolver := func(_, _ map[string]any) bool { return true }

	testCases := []struct {
		name         string
		presentation func(t *testing.T) string
		setup        func(verifier *Verifier)
		kb           *sdjwt.KeyBindingPolicy
		expected     []error
	}{
		{
			"ShouldPass",
			func(t *testing.T) string { return raw(t, nil, nil) },
			nil, nil, nil,
		},
		{
			"ShouldPassApplicationMediaType",
			func(t *testing.T) string {
				return raw(t, func(h map[string]any) { h["typ"] = "application/dc+sd-jwt" }, nil)
			},
			nil, nil, nil,
		},
		{
			"ShouldFailLegacyMediaType",
			func(t *testing.T) string { return raw(t, func(h map[string]any) { h["typ"] = "vc+sd-jwt" }, nil) },
			nil, nil, []error{ErrType},
		},
		{
			"ShouldFailMissingType",
			func(t *testing.T) string { return raw(t, func(h map[string]any) { delete(h, "typ") }, nil) },
			nil, nil, []error{ErrType},
		},
		{
			"ShouldFailMissingVCT",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { delete(c, ClaimVCT) }) },
			nil, nil, []error{ErrMissingVCT},
		},
		{
			"ShouldFailNumericVCT",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c[ClaimVCT] = 42 }) },
			nil, nil, []error{ErrMissingVCT},
		},
		{
			"ShouldFailEmptyVCT",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c[ClaimVCT] = "" }) },
			nil, nil, []error{ErrMissingVCT},
		},
		{
			"ShouldFailDisclosedVCT",
			func(t *testing.T) string { return raw(t, nil, nil, claimspath.Pointer{claimspath.Key(ClaimVCT)}) },
			nil, nil, []error{ErrDisclosedProtectedClaim},
		},
		{
			"ShouldFailDisclosedExp",
			func(t *testing.T) string { return issueTestDisclosed(t, pki, "exp") },
			nil, nil, []error{ErrDisclosedProtectedClaim},
		},
		{
			"ShouldFailDisclosedCNFJWK",
			func(t *testing.T) string { return issueTestDisclosed(t, pki, "cnf", "jwk") },
			nil, nil, []error{ErrDisclosedProtectedClaim},
		},
		{
			"ShouldFailDisclosedStatusList",
			func(t *testing.T) string {
				return raw(t, nil, nil, claimspath.Pointer{claimspath.Key(ClaimStatus), claimspath.Key("status_list")})
			},
			nil, nil, []error{ErrDisclosedProtectedClaim},
		},
		{
			"ShouldPassDisclosedSubjectClaims",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c["sub"] = "arthur"; c["iat"] = 1700000000 },
					claimspath.Pointer{claimspath.Key("sub")}, claimspath.Pointer{claimspath.Key("iat")}, claimspath.Pointer{claimspath.Key("given_name")})
			},
			nil, nil, nil,
		},
		{
			"ShouldFailEmptyAKAVCTs",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c[ClaimAKAVCTs] = []any{} }) },
			nil, nil, []error{ErrInvalidAKAVCTs},
		},
		{
			"ShouldFailAKAVCTsContainsVCT",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c[ClaimAKAVCTs] = []any{testVCTGeneral, testVCT} })
			},
			nil, nil, []error{ErrInvalidAKAVCTs},
		},
		{
			"ShouldFailAKAVCTsNonString",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c[ClaimAKAVCTs] = []any{1} }) },
			nil, nil, []error{ErrInvalidAKAVCTs},
		},
		{
			"ShouldFailAKAVCTsNotArray",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c[ClaimAKAVCTs] = testVCTGeneral })
			},
			nil, nil, []error{ErrInvalidAKAVCTs},
		},
		{
			"ShouldFailNoX5CWithoutResolver",
			func(t *testing.T) string { return raw(t, func(h map[string]any) { delete(h, "x5c") }, nil) },
			nil, nil, []error{ErrIssuerKey, x5c.ErrMissingChain},
		},
		{
			"ShouldFailAnchorInChain",
			func(t *testing.T) string {
				return raw(t, func(h map[string]any) { h["x5c"] = encodeTestChain(pki.leaf, pki.intermediate, pki.root) }, nil)
			},
			nil, nil, []error{ErrIssuerKey, x5c.ErrAnchorInChain},
		},
		{
			"ShouldPassAnchorInChainWhenAllowed",
			func(t *testing.T) string {
				return raw(t, func(h map[string]any) { h["x5c"] = encodeTestChain(pki.leaf, pki.intermediate, pki.root) }, nil)
			},
			func(v *Verifier) { v.Policy.AllowAnchorInChain = true }, nil, nil,
		},
		{
			"ShouldFailSelfSignedLeaf",
			func(t *testing.T) string { return signed(t, pki.selfSignedKey, jose.ES256, testHeader(pki.selfSigned)) },
			func(v *Verifier) { v.Anchors = &testAnchors{anchors: []*x509.Certificate{pki.root, pki.selfSigned}} }, nil,
			[]error{ErrIssuerKey, x5c.ErrSelfSignedLeaf},
		},
		{
			"ShouldFailUnknownAnchor",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) { v.Anchors = &testAnchors{anchors: []*x509.Certificate{pki.otherRoot}} }, nil,
			[]error{ErrIssuerKey, x5c.ErrChainInvalid},
		},
		{
			"ShouldFailNoAnchorProvider",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) { v.Anchors = nil }, nil,
			[]error{ErrIssuerKey, x5c.ErrNoAnchors},
		},
		{
			"ShouldFailLeafKeyMismatch",
			func(t *testing.T) string {
				return signed(t, pki.selfSignedKey, jose.ES256, testHeader(pki.leaf, pki.intermediate))
			},
			nil, nil, []error{sdjwt.ErrSignature},
		},
		{
			"ShouldFailES384ByDefault",
			func(t *testing.T) string {
				return signed(t, pki.leaf384Key, jose.ES384, testHeader(pki.leaf384, pki.intermediate))
			},
			nil, nil, []error{sdjwt.ErrSignature},
		},
		{
			"ShouldPassES384WhenAllowed",
			func(t *testing.T) string {
				return signed(t, pki.leaf384Key, jose.ES384, testHeader(pki.leaf384, pki.intermediate))
			},
			func(v *Verifier) { v.Policy.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384} }, nil, nil,
		},
		{
			"ShouldPassResolverWhenPolicySelectsIt",
			func(t *testing.T) string { return raw(t, func(h map[string]any) { delete(h, "x5c") }, nil) },
			func(v *Verifier) {
				v.Resolver = &testResolver{identity: identity()}
				v.Policy.UseResolver = useResolver
			}, nil, nil,
		},
		{
			"ShouldFailResolverWithoutPolicy",
			func(t *testing.T) string { return raw(t, func(h map[string]any) { delete(h, "x5c") }, nil) },
			func(v *Verifier) { v.Resolver = &testResolver{identity: identity()} }, nil,
			[]error{ErrIssuerKey},
		},
		{
			"ShouldFailPolicyWithoutResolver",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) { v.Policy.UseResolver = useResolver }, nil,
			[]error{ErrIssuerKey},
		},
		{
			"ShouldFailResolverError",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) {
				v.Resolver = &testResolver{err: errors.New("not found")}
				v.Policy.UseResolver = useResolver
			}, nil, []error{ErrIssuerKey},
		},
		{
			"ShouldFailResolverWithoutKey",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) {
				v.Resolver = &testResolver{identity: &IssuerIdentity{Mechanism: testMechanism}}
				v.Policy.UseResolver = useResolver
			}, nil, []error{ErrIssuerKey},
		},
		{
			"ShouldFailResolverWithoutIdentity",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) {
				v.Resolver = &testResolver{}
				v.Policy.UseResolver = useResolver
			}, nil, []error{ErrIssuerKey},
		},
		{
			"ShouldFailResolverWrongKey",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) {
				v.Resolver = &testResolver{identity: &IssuerIdentity{Mechanism: testMechanism, Key: &pki.other.PublicKey}}
				v.Policy.UseResolver = useResolver
			}, nil, []error{sdjwt.ErrSignature},
		},
		{
			"ShouldFailBinderError",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) { v.Binder = &testBinder{err: errors.New("iss not bound")} }, nil,
			[]error{ErrIssuerBinding},
		},
		{
			"ShouldFailNonStringIss",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c["iss"] = 1 }) },
			nil, nil, []error{sdjwt.ErrClaimsInvalid},
		},
		{
			"ShouldPassWithoutIss",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { delete(c, "iss") }) },
			nil, nil, nil,
		},
		{
			"ShouldPassWithoutStatus",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { delete(c, ClaimStatus) }) },
			nil, nil, nil,
		},
		{
			"ShouldFailStatusWithoutStatusList",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c[ClaimStatus] = map[string]any{"other": map[string]any{}} })
			},
			nil, nil, []error{ErrStatus},
		},
		{
			"ShouldPassStatusWithoutStatusListWhenAllowed",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c[ClaimStatus] = map[string]any{"other": map[string]any{}} })
			},
			func(v *Verifier) { v.Policy.AllowMissingStatusList = true }, nil, nil,
		},
		{
			"ShouldFailStatusListNotObject",
			func(t *testing.T) string {
				return raw(t, nil, func(c map[string]any) { c[ClaimStatus] = map[string]any{"status_list": "x"} })
			},
			nil, nil, []error{ErrStatus},
		},
		{
			"ShouldFailStatusNotObject",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c[ClaimStatus] = "valid" }) },
			func(v *Verifier) { v.Policy.AllowMissingStatusList = true }, nil, []error{ErrStatus},
		},
		{
			"ShouldFailExpired",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c["exp"] = 1700000000 }) },
			nil, nil, []error{sdjwt.ErrClaimsInvalid},
		},
		{
			"ShouldFailRequiredClaim",
			func(t *testing.T) string { return raw(t, nil, nil) },
			func(v *Verifier) { v.Policy.RequiredClaims = []string{"birthdate"} }, nil,
			[]error{sdjwt.ErrRequiredClaim},
		},
		{
			"ShouldFailAudienceNotAccepted",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c["aud"] = testAudience }) },
			nil, nil, []error{sdjwt.ErrClaimsInvalid},
		},
		{
			"ShouldPassAudienceAccepted",
			func(t *testing.T) string { return raw(t, nil, func(c map[string]any) { c["aud"] = testAudience }) },
			func(v *Verifier) { v.Policy.Audience = testAudience }, nil, nil,
		},
		{
			"ShouldFailHashAlgorithmNotAllowed",
			func(t *testing.T) string {
				return issueTestRawHash(t, pki, sdjwt.HashSHA384)
			},
			nil, nil, []error{sdjwt.ErrHashAlgorithm},
		},
		{
			"ShouldPassHashAlgorithmAllowed",
			func(t *testing.T) string {
				return issueTestRawHash(t, pki, sdjwt.HashSHA384)
			},
			func(v *Verifier) { v.Policy.HashAlgorithms = []string{sdjwt.HashSHA384} }, nil, nil,
		},
		{
			"ShouldFailKeyBindingOtherKey",
			func(t *testing.T) string { return presentTestCredential(t, issueTestCredential(t, pki), pki.other) },
			nil, testKeyBindingPolicy(), []error{sdjwt.ErrKeyBindingInvalid},
		},
		{
			"ShouldFailKeyBindingHolderKeyOverride",
			func(t *testing.T) string { return presentTestCredential(t, issueTestCredential(t, pki), pki.other) },
			nil, &sdjwt.KeyBindingPolicy{Audience: testAudience, Nonce: testNonce, HolderKey: otherHolderKey(pki)},
			[]error{sdjwt.ErrKeyBindingInvalid},
		},
		{
			"ShouldFailKeyBindingUnexpected",
			func(t *testing.T) string { return presentTestCredential(t, issueTestCredential(t, pki), pki.holder) },
			nil, nil, []error{sdjwt.ErrKeyBindingUnexpected},
		},
		{
			"ShouldFailKeyBindingMissing",
			func(t *testing.T) string { return issueTestCredential(t, pki).String() },
			nil, testKeyBindingPolicy(), []error{sdjwt.ErrKeyBindingRequired},
		},
		{
			"ShouldFailKeyBindingWithoutCNF",
			func(t *testing.T) string {
				issued := issueTestRaw(t, pki.leafKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), withoutCNF(pki.claims(t)))

				return presentTestCredential(t, issued, pki.holder)
			},
			nil, testKeyBindingPolicy(), []error{sdjwt.ErrHolderKey},
		},
		{
			"ShouldFailMalformed",
			func(_ *testing.T) string { return "not-an-sd-jwt" },
			nil, nil, []error{sdjwt.ErrMalformed},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			verifier := pki.verifier()

			if tc.setup != nil {
				tc.setup(verifier)
			}

			actual, err := verifier.Verify(t.Context(), tc.presentation(t), tc.kb)

			if len(tc.expected) == 0 {
				assert.NoError(t, err)
				assert.NotNil(t, actual)
			} else {
				for _, expected := range tc.expected {
					assert.ErrorIs(t, err, expected)
				}

				assert.Nil(t, actual)
			}
		})
	}
}

func TestVerifyResolver(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	resolver := &testResolver{identity: &IssuerIdentity{Mechanism: testMechanism, Key: pki.leaf.PublicKey}}

	var seen []map[string]any

	verifier := pki.verifier()
	verifier.Resolver = resolver
	verifier.Policy.UseResolver = func(header, payload map[string]any) bool {
		seen = append(seen, header, payload)

		return payload["iss"] == testIssuer
	}

	actual, err := verifier.Verify(t.Context(), issued.String(), nil)

	require.NoError(t, err)
	assert.Equal(t, 1, resolver.calls)
	assert.Equal(t, testMechanism, actual.Issuer.Mechanism)
	assert.Equal(t, testIssuer, actual.Issuer.ClaimedIssuer)
	assert.Nil(t, actual.Issuer.Certificate)
	assert.Equal(t, MediaType, seen[0]["typ"])
	assert.Equal(t, testVCT, seen[1][ClaimVCT])
	assert.Empty(t, verifier.Anchors.(*testAnchors).requests)

	verifier.Policy.UseResolver = func(_, _ map[string]any) bool { return false }

	actual, err = verifier.Verify(t.Context(), issued.String(), nil)

	require.NoError(t, err)
	assert.Equal(t, 1, resolver.calls)
	assert.Equal(t, MechanismX5C, actual.Issuer.Mechanism)
}

func TestVerifyResolverSharedIdentity(t *testing.T) {
	pki := newTestPKI(t)

	shared := &IssuerIdentity{Mechanism: testMechanism, Key: pki.leaf.PublicKey}

	verifier := pki.verifier()
	verifier.Resolver = &testResolver{identity: shared}
	verifier.Policy.UseResolver = func(_, _ map[string]any) bool { return true }

	claims := pki.claims(t)
	delete(claims, "iss")

	withIss, err := verifier.Verify(t.Context(), issueTestCredential(t, pki).String(), nil)

	require.NoError(t, err)

	withoutIss, err := verifier.Verify(t.Context(), issueTestRaw(t, pki.leafKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), claims).String(), nil)

	require.NoError(t, err)
	assert.Equal(t, testIssuer, withIss.Issuer.ClaimedIssuer)
	assert.Empty(t, withoutIss.Issuer.ClaimedIssuer)
	assert.Empty(t, shared.ClaimedIssuer)
	assert.Equal(t, testMechanism, withoutIss.Issuer.Mechanism)
}

func TestVerifyAnchorRequest(t *testing.T) {
	pki := newTestPKI(t)
	anchors := &testAnchors{anchors: []*x509.Certificate{pki.root}}

	verifier := &Verifier{Anchors: anchors, Policy: Policy{AllowUncheckedStatus: true}}

	_, err := verifier.Verify(t.Context(), issueTestCredential(t, pki).String(), nil)

	require.NoError(t, err)
	require.Len(t, anchors.requests, 1)
	assert.Equal(t, &x5c.AnchorRequest{Purpose: x5c.PurposeCredentialIssuer, CredentialType: testVCT}, anchors.requests[0])

	forged := issueTestRaw(t, pki.selfSignedKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), pki.claims(t))

	actual, err := verifier.Verify(t.Context(), forged.String(), nil)

	assert.ErrorIs(t, err, sdjwt.ErrSignature)
	assert.Nil(t, actual)
}

func TestVerify_RevocationAfterSignature(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	testCases := []struct {
		name         string
		presentation string
		calls        int
		err          error
	}{
		{"ShouldNotCheckTampered", tamperTestSignature(t, issued.String()), 0, sdjwt.ErrSignature},
		{"ShouldCheckIntact", issued.String(), 1, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			revocation := &testCountingRevocation{}

			verifier := pki.verifier()
			verifier.Revocation = revocation

			actual, err := verifier.Verify(t.Context(), tc.presentation, nil)

			assert.Len(t, revocation.chains, tc.calls)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, revocation.chains[0])
			assert.Equal(t, pki.root, revocation.chains[0][len(revocation.chains[0])-1])
			assert.Equal(t, revocation.chains[0], actual.Issuer.Chain)
		})
	}
}

func TestVerify_Revoked(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	verifier := pki.verifier()
	verifier.Revocation = testRevocation{err: errors.New("revoked")}

	actual, err := verifier.Verify(t.Context(), issued.String(), nil)

	assert.ErrorIs(t, err, x5c.ErrRevoked)
	assert.ErrorIs(t, err, ErrIssuerKey)
	assert.ErrorContains(t, err, "revoked")
	assert.Nil(t, actual)
}

func TestVerifyNilVerifier(t *testing.T) {
	var verifier *Verifier

	actual, err := verifier.Verify(t.Context(), "", nil)

	assert.ErrorIs(t, err, ErrIssuerKey)
	assert.Nil(t, actual)
}

func TestNonDisclosableClaims(t *testing.T) {
	assert.Equal(t, []string{"iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"}, NonDisclosableClaims)
}

func TestVerify_Status(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	testCases := []struct {
		name     string
		status   uint8
		accepted []uint8
		err      error
	}{
		{name: "ShouldPassValid", status: 0x00},
		{name: "ShouldFailInvalid", status: 0x01, err: ErrStatusNotAccepted},
		{name: "ShouldFailSuspended", status: 0x02, err: ErrStatusNotAccepted},
		{name: "ShouldPassAcceptedSuspended", status: 0x02, accepted: []uint8{0x00, 0x02}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			checker := &testStatusChecker{status: tc.status}

			verifier := pki.statusVerifier(checker)
			verifier.Policy.AcceptedStatuses = tc.accepted

			actual, err := verifier.Verify(t.Context(), issued.String(), nil)

			require.Len(t, checker.references, 1)
			assert.Equal(t, &statuslist.Reference{URI: testStatusURI, Index: 7}, checker.references[0])

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.ErrorIs(t, err, statuslist.ErrNotAccepted)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.True(t, actual.StatusChecked)
			assert.Equal(t, tc.status, actual.StatusValue)
		})
	}
}

func TestVerify_StatusUnchecked(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	verifier := pki.statusVerifier(nil)

	actual, err := verifier.Verify(t.Context(), issued.String(), nil)

	assert.ErrorIs(t, err, ErrStatusUnchecked)
	assert.Nil(t, actual)

	verifier.Policy.AllowUncheckedStatus = true

	actual, err = verifier.Verify(t.Context(), issued.String(), nil)

	require.NoError(t, err)
	assert.False(t, actual.StatusChecked)
	assert.Zero(t, actual.StatusValue)
	assert.Equal(t, map[string]any{"idx": json.Number("7"), "uri": testStatusURI}, actual.Status["status_list"])

	verifier.Policy.AllowUncheckedStatus = false

	without := issueTestRaw(t, pki.leafKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), withoutStatus(pki.claims(t)))

	actual, err = verifier.Verify(t.Context(), without.String(), nil)

	require.NoError(t, err)
	assert.False(t, actual.StatusChecked)
	assert.Nil(t, actual.Status)
}

func TestVerify_StatusUnresolved(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)
	errCause := errors.New("status provider unavailable")

	testCases := []struct {
		name            string
		err             error
		allowUnresolved bool
		expected        []error
	}{
		{name: "ShouldFailCheckerError", err: errCause, expected: []error{ErrStatusUnresolved, errCause}},
		{name: "ShouldPassAllowUnresolved", err: errCause, allowUnresolved: true},
		{name: "ShouldFailOutOfBounds", err: statuslist.ErrIndexOutOfBounds, expected: []error{ErrStatusUnresolved, statuslist.ErrIndexOutOfBounds}},
		{name: "ShouldFailOutOfBoundsAllowUnresolved", err: statuslist.ErrIndexOutOfBounds, allowUnresolved: true, expected: []error{ErrStatusUnresolved, statuslist.ErrIndexOutOfBounds}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			verifier := pki.statusVerifier(&testStatusChecker{err: tc.err})
			verifier.Policy.AllowUnresolvedStatus = tc.allowUnresolved

			actual, err := verifier.Verify(t.Context(), issued.String(), nil)

			if len(tc.expected) != 0 {
				for _, expected := range tc.expected {
					assert.ErrorIs(t, err, expected)
				}

				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.False(t, actual.StatusChecked)
			assert.Zero(t, actual.StatusValue)
		})
	}
}

func TestVerify_StatusReference(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name string
		list map[string]any
	}{
		{name: "ShouldFailNegativeIndex", list: map[string]any{"idx": -1, "uri": testStatusURI}},
		{name: "ShouldFailMissingURI", list: map[string]any{"idx": 1}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := pki.claims(t)
			claims["status"] = map[string]any{"status_list": tc.list}

			presentation := issueTestRaw(t, pki.leafKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), claims).String()

			for _, checker := range []*testStatusChecker{nil, {}} {
				verifier := pki.statusVerifier(nil)
				verifier.Policy.AllowUncheckedStatus = true
				verifier.Policy.AllowUnresolvedStatus = true

				if checker != nil {
					verifier.Status = checker
				}

				actual, err := verifier.Verify(t.Context(), presentation, nil)

				assert.ErrorIs(t, err, ErrStatus)
				assert.ErrorIs(t, err, statuslist.ErrInvalidReference)
				assert.Nil(t, actual)

				if checker != nil {
					assert.Empty(t, checker.references)
				}
			}
		})
	}
}

func TestVerify_StatusOrder(t *testing.T) {
	pki := newTestPKI(t)
	issued := issueTestCredential(t, pki)

	expired := pki.claims(t)
	expired["exp"] = time.Now().Add(-time.Hour).Unix()

	testCases := []struct {
		name         string
		presentation string
		setup        func(verifier *Verifier)
		calls        int
	}{
		{name: "ShouldNotCheckForged", presentation: tamperTestSignature(t, issued.String())},
		{name: "ShouldNotCheckExpired", presentation: issueTestRaw(t, pki.leafKey, jose.ES256, testHeader(pki.leaf, pki.intermediate), expired).String()},
		{name: "ShouldNotCheckRevoked", presentation: issued.String(), setup: func(verifier *Verifier) {
			verifier.Revocation = testRevocation{err: errors.New("revoked")}
		}},
		{name: "ShouldNotCheckUnbound", presentation: issued.String(), setup: func(verifier *Verifier) {
			verifier.Binder = &testBinder{err: errors.New("unbound")}
		}},
		{name: "ShouldCheckValid", presentation: issued.String(), calls: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			checker := &testStatusChecker{}

			verifier := pki.statusVerifier(checker)

			if tc.setup != nil {
				tc.setup(verifier)
			}

			actual, err := verifier.Verify(t.Context(), tc.presentation, nil)

			assert.Len(t, checker.references, tc.calls)

			if tc.calls == 0 {
				assert.Error(t, err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.True(t, actual.StatusChecked)
		})
	}
}

type testCountingRevocation struct {
	chains [][]*x509.Certificate
}

func (r *testCountingRevocation) CheckRevocation(_ context.Context, chain []*x509.Certificate) error {
	r.chains = append(r.chains, chain)

	return nil
}

func tamperTestSignature(t *testing.T, presentation string) string {
	t.Helper()

	jws, rest, ok := strings.Cut(presentation, "~")
	require.True(t, ok)

	index := strings.LastIndex(jws, ".")

	signature, err := base64.RawURLEncoding.DecodeString(jws[index+1:])
	require.NoError(t, err)

	signature[0] ^= 0xff

	return jws[:index+1] + base64.RawURLEncoding.EncodeToString(signature) + "~" + rest
}
