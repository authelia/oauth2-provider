// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testProviderID = "https://op.example"
	testCritical   = "x_federation"
)

func TestSignEntityStatement(t *testing.T) {
	s := testNewSimple(t)

	zero, relying := 0, []string{federation.EntityTypeOpenIDRelyingParty}

	opts := s.f.Options()

	opts.CriticalClaims = []string{testCritical}

	mark := testSignTyped(t, s.im, federation.TypeTrustMark, map[string]any{"iss": testIntermediateID, "sub": testLeafID, "trust_mark_type": testMarkOpen, "iat": s.f.Now().Unix()})

	configuration := func() *federation.EntityStatement {
		statement := testStatement(s.f, s.rp, testLeafID)

		statement.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "a <b> & c", "n": json.Number("1.50")}, federation.EntityTypeFederationEntity: {}}
		statement.AuthorityHints = []string{testIntermediateID}

		return statement
	}

	subordinate := func() *federation.EntityStatement {
		statement := testStatement(s.f, s.rp, testLeafID)

		statement.Issuer = testIntermediateID

		return statement
	}

	request := func() *federation.EntityStatement {
		statement := configuration()

		statement.Audience = []string{testProviderID}

		return statement
	}

	response := func() *federation.EntityStatement {
		statement := request()

		statement.Issuer, statement.JWKS, statement.Audience, statement.TrustAnchor = testProviderID, nil, []string{testLeafID}, testAnchorID

		return statement
	}

	chain := s.rp.Chain(testAnchorID)

	accepted := []struct {
		name      string
		signer    *federationtest.Entity
		kind      federation.StatementKind
		statement func() *federation.EntityStatement
		parts     *federation.StatementSigning
	}{
		{"ShouldSignAnEntityConfiguration", s.rp, federation.KindEntityStatement, configuration, nil},
		{"ShouldSignAnEntityConfigurationWithEveryClaim", s.rp, federation.KindEntityStatement, func() *federation.EntityStatement {
			statement := configuration()

			statement.TrustAnchorHints = []string{testAnchorID}
			statement.TrustMarks = []federation.TrustMarkEntry{{Type: testMarkOpen, TrustMark: mark}}
			statement.TrustMarkIssuers = map[string][]string{testMarkOpen: nil, testMarkListed: {testMarkIssuerID}}
			statement.TrustMarkOwners = map[string]federation.TrustMarkOwner{testMarkOwned: {Subject: testMarkOwnerID, JWKS: s.im.TrustAnchor().Keys}, testMarkListed: {Subject: testMarkOwnerID}}
			statement.Crit = []string{testCritical}
			statement.Extra = map[string]json.RawMessage{testCritical: json.RawMessage(`{"a":[1,null]}`), "jti": json.RawMessage(`"a"`)}

			return statement
		}, nil},
		{"ShouldSignASubordinateStatement", s.im, federation.KindEntityStatement, subordinate, nil},
		{"ShouldSignASubordinateStatementWithEveryClaim", s.im, federation.KindEntityStatement, func() *federation.EntityStatement {
			statement := subordinate()

			statement.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"contacts": []any{"a@rp.example"}}}
			statement.MetadataPolicy = federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"scope": {"subset_of": json.RawMessage(`["openid","email"]`)}}}
			statement.Constraints = &federation.Constraints{MaxPathLength: &zero, NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example"}, Excluded: []string{}}, AllowedEntityTypes: &relying}
			statement.SourceEndpoint = testIntermediateID + federationtest.FetchPath

			return statement
		}, nil},
		{"ShouldSignAnExplicitRegistrationRequest", s.rp, federation.KindExplicitRegistrationRequest, request, nil},
		{"ShouldSignAnExplicitRegistrationRequestWithItsTrustChains", s.rp, federation.KindExplicitRegistrationRequest, request, &federation.StatementSigning{TrustChain: chain, PeerTrustChain: chain[1:]}},
		{"ShouldSignAnExplicitRegistrationResponse", s.im, federation.KindExplicitRegistrationResponse, response, nil},
		{"ShouldSignAnExplicitRegistrationResponseWithItsTrustChains", s.im, federation.KindExplicitRegistrationResponse, response, &federation.StatementSigning{TrustChain: chain, PeerTrustChain: chain}},
		{"ShouldSignAnExplicitRegistrationResponseWithTheKeysOfTheRequest", s.im, federation.KindExplicitRegistrationResponse, func() *federation.EntityStatement {
			statement := response()

			statement.JWKS = s.rp.TrustAnchor().Keys

			return statement
		}, nil},
	}

	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			statement := tc.statement()

			compact, err := federation.SignEntityStatement(t.Context(), tc.signer.Signer(), statement, tc.kind, tc.parts, opts)
			require.NoError(t, err)

			parsed, err := federation.ParseEntityStatement(compact, tc.kind, opts)
			require.NoError(t, err)

			assert.NoError(t, parsed.VerifySignature(tc.signer.TrustAnchor().Keys))

			if tc.parts == nil {
				tc.parts = &federation.StatementSigning{}
			}

			assert.Equal(t, tc.parts.TrustChain, parsed.TrustChainHeader())
			assert.Equal(t, tc.parts.PeerTrustChain, parsed.PeerTrustChainHeader())

			again, err := federation.SignEntityStatement(t.Context(), tc.signer.Signer(), parsed, tc.kind, tc.parts, opts)
			require.NoError(t, err)

			assert.JSONEq(t, testPayload(t, compact), testPayload(t, again))

			claims := testSegment(t, compact, 1)

			for name, value := range map[string]any{"metadata": statement.Metadata, "jwks": statement.JWKS, "constraints": statement.Constraints, "metadata_policy": statement.MetadataPolicy} {
				expected, err := json.Marshal(value)
				require.NoError(t, err)

				if string(expected) == "null" {
					assert.NotContains(t, claims, name)

					continue
				}

				actual, err := json.Marshal(claims[name])
				require.NoError(t, err)

				assert.JSONEq(t, string(expected), string(actual), name)
			}
		})
	}

	t.Run("ShouldSignConstraintsWhichATrustChainFulfills", func(t *testing.T) {
		constrained := func(c *federation.Constraints) []string {
			statement := testStatement(s.f, s.im, testIntermediateID)

			statement.Issuer, statement.Constraints = testAnchorID, c

			compact, err := federation.SignEntityStatement(t.Context(), s.ta.Signer(), statement, federation.KindEntityStatement, nil, opts)
			require.NoError(t, err)

			raw := s.rp.Chain(testAnchorID)

			raw[2] = compact

			return raw
		}

		anchors := []federation.TrustAnchor{s.ta.TrustAnchor()}

		one := 1

		_, err := federation.ValidateTrustChain(constrained(&federation.Constraints{MaxPathLength: &one}), anchors, opts)
		assert.NoError(t, err)

		_, err = federation.ValidateTrustChain(constrained(&federation.Constraints{MaxPathLength: &zero}), anchors, opts)
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		_, err = federation.ValidateTrustChain(constrained(&federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{testLeafHost}}}), anchors, opts)
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		_, err = federation.ValidateTrustChain(constrained(&federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{}}}), anchors, opts)
		testAssertError(t, err, federation.ErrInvalidTrustChain)

		_, err = federation.ValidateTrustChain(constrained(&federation.Constraints{NamingConstraints: &federation.NamingConstraints{}}), anchors, opts)
		assert.NoError(t, err)

		chain, err := federation.ValidateTrustChain(constrained(&federation.Constraints{AllowedEntityTypes: &[]string{}}), anchors, opts)
		require.NoError(t, err)

		assert.Empty(t, chain.Metadata)
	})

	t.Run("ShouldSignTheKeysOfTheRequestAsTheyWereReceived", func(t *testing.T) {
		keys, err := json.Marshal(s.rp.TrustAnchor().Keys.Keys[0])
		require.NoError(t, err)

		received := `{"keys":[` + string(keys) + `,{"kty":"XYZ","kid":"unknown","a":"<b>"}]}`

		claims := map[string]any{"iss": testLeafID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": json.RawMessage(received)}

		configuration, err := federation.ParseEntityStatement(testSign(t, s.rp, claims), federation.KindEntityStatement, opts)
		require.NoError(t, err)

		require.NoError(t, configuration.VerifySignature(configuration.JWKS))

		raw, ok := configuration.RawClaim("jwks")
		require.True(t, ok)

		compact, err := federation.SignEntityStatement(t.Context(), s.im.Signer(), response(), federation.KindExplicitRegistrationResponse, &federation.StatementSigning{JWKS: raw}, opts)
		require.NoError(t, err)

		signed, err := json.Marshal(testSegment(t, compact, 1)["jwks"])
		require.NoError(t, err)

		assert.JSONEq(t, received, string(signed))
	})

	t.Run("ShouldSignAtTheTimeOfTheOptions", func(t *testing.T) {
		past := time.Now().Add(-72 * time.Hour).Truncate(time.Second)

		statement := configuration()

		statement.IssuedAt, statement.ExpiresAt = past.Unix(), past.Add(time.Hour).Unix()

		_, err := federation.SignEntityStatement(t.Context(), s.rp.Signer(), statement, federation.KindEntityStatement, nil, nil)
		testAssertError(t, err, federation.ErrServerError)

		_, err = federation.SignEntityStatement(t.Context(), s.rp.Signer(), statement, federation.KindEntityStatement, nil, &federation.Options{Clock: testClockFunc(func() time.Time { return past })})
		assert.NoError(t, err)
	})

	now := s.f.Now().Unix()

	refused := []struct {
		name      string
		signer    federation.Signer
		kind      federation.StatementKind
		statement func() *federation.EntityStatement
		parts     *federation.StatementSigning
		opts      func(opts *federation.Options)
		text      string
	}{
		{name: "ShouldRefuseStatementWhichIsNil", statement: func() *federation.EntityStatement { return nil }, text: "nil"},
		{name: "ShouldRefuseSignerWhichIsNil", signer: testNoSigner{}, statement: configuration, text: "signer"},
		{name: "ShouldRefuseKindWhichIsNotKnown", kind: federation.StatementKind(9), statement: configuration, text: "kind"},
		{name: "ShouldRefuseEntityConfigurationWithAudience", statement: request, text: "'aud'"},
		{name: "ShouldRefuseEntityConfigurationWithTrustAnchor", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.TrustAnchor = testAnchorID

			return statement
		}, text: "'trust_anchor'"},
		{name: "ShouldRefuseEntityConfigurationWithTrustChainHeader", statement: configuration, parts: &federation.StatementSigning{TrustChain: chain}, text: "'trust_chain'"},
		{name: "ShouldRefuseSubordinateStatementWithPeerTrustChainHeader", signer: s.im.Signer(), statement: subordinate, parts: &federation.StatementSigning{PeerTrustChain: chain}, text: "'peer_trust_chain'"},
		{name: "ShouldRefuseEntityConfigurationWithConstraints", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Constraints = &federation.Constraints{MaxPathLength: &zero}

			return statement
		}, text: "'constraints'"},
		{name: "ShouldRefuseSubordinateStatementWithAuthorityHints", signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := subordinate()

			statement.AuthorityHints = []string{testAnchorID}

			return statement
		}, text: "'authority_hints'"},
		{name: "ShouldRefuseAuthorityHintsWhichAreEmpty", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.AuthorityHints = []string{}

			return statement
		}, text: "'authority_hints'"},
		{name: "ShouldRefuseIssuerWhichIsNotAnEntityIdentifier", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Issuer, statement.Subject = "rp", "rp"

			return statement
		}, text: "'iss'"},
		{name: "ShouldRefuseStatementWithoutKeys", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.JWKS = nil

			return statement
		}, text: "'jwks'"},
		{name: "ShouldRefuseStatementWithAPrivateKey", statement: func() *federation.EntityStatement {
			statement := configuration()

			key, err := s.rp.Signer().SigningKey(t.Context())
			require.NoError(t, err)

			statement.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*key}}

			return statement
		}, text: "'jwks'"},
		{name: "ShouldRefuseEntityConfigurationWhichAKeyOutsideItsKeysSigns", signer: s.im.Signer(), statement: configuration, text: "'jwks'"},
		{name: "ShouldRefuseMetadataParameterWhichIsNull", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": nil}}

			return statement
		}, text: "'metadata'"},
		{name: "ShouldRefuseConstraintsWhichAreNotValid", signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement, negative := subordinate(), -1

			statement.Constraints = &federation.Constraints{MaxPathLength: &negative}

			return statement
		}, text: "max_path_length"},
		{name: "ShouldRefuseIssuedAtInTheFuture", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.IssuedAt = now + 1

			return statement
		}, text: "'iat'"},
		{name: "ShouldRefuseIssuedAtInTheFutureWithinTheClockSkew", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.IssuedAt = now + 1

			return statement
		}, opts: func(opts *federation.Options) { opts.ClockSkew = time.Minute }, text: "'iat'"},
		{name: "ShouldRefuseIssuedAtWhichIsAbsent", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.IssuedAt = 0

			return statement
		}, text: "'iat'"},
		{name: "ShouldRefuseExpiresAtWhichIsNow", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.ExpiresAt = now

			return statement
		}, text: "'exp'"},
		{name: "ShouldRefuseExpiresAtWhichIsNowWithinTheClockSkew", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.ExpiresAt = now

			return statement
		}, opts: func(opts *federation.Options) { opts.ClockSkew = time.Minute }, text: "'exp'"},
		{name: "ShouldRefuseCriticalClaimWhichIsAbsent", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Crit = []string{testCritical}

			return statement
		}, text: "'crit'"},
		{name: "ShouldRefuseCriticalClaimWhichTheOptionsDoNotUnderstand", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Crit, statement.Extra = []string{testCritical}, map[string]json.RawMessage{testCritical: json.RawMessage(`1`)}

			return statement
		}, opts: func(opts *federation.Options) { opts.CriticalClaims = nil }, text: "'crit'"},
		{name: "ShouldRefuseCriticalClaimWhichTheSpecificationDefines", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Crit = []string{"metadata"}

			return statement
		}, text: "'crit'"},
		{name: "ShouldRefuseExtraClaimWhichTheSpecificationDefines", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Extra = map[string]json.RawMessage{"aud": json.RawMessage(`"https://evil.example"`)}

			return statement
		}, text: "'aud'"},
		{name: "ShouldRefuseExtraClaimWhichIsNotJSON", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Extra = map[string]json.RawMessage{"jti": json.RawMessage(`{`)}

			return statement
		}, text: "marshal"},
		{name: "ShouldRefuseStatementWhichIsLargerThanIsPermitted", statement: func() *federation.EntityStatement {
			statement := configuration()

			statement.Metadata[federation.EntityTypeOpenIDRelyingParty]["pad"] = strings.Repeat("a", int(federation.DefaultMaxBodyBytes))

			return statement
		}, text: "larger"},
		{name: "ShouldRefuseStatementWhichIsLargerThanTheOptionsPermit", statement: configuration, opts: func(opts *federation.Options) { opts.MaxStatementBytes = 256 }, text: "larger"},
		{name: "ShouldRefuseRequestWithoutAudience", kind: federation.KindExplicitRegistrationRequest, statement: configuration, text: "'aud'"},
		{name: "ShouldRefuseRequestWithTwoAudiences", kind: federation.KindExplicitRegistrationRequest, statement: func() *federation.EntityStatement {
			statement := request()

			statement.Audience = []string{testProviderID, testAnchorID}

			return statement
		}, text: "'aud'"},
		{name: "ShouldRefuseRequestWithoutAuthorityHints", kind: federation.KindExplicitRegistrationRequest, statement: func() *federation.EntityStatement {
			statement := request()

			statement.AuthorityHints = nil

			return statement
		}, text: "'authority_hints'"},
		{name: "ShouldRefuseRequestWithoutRelyingPartyMetadata", kind: federation.KindExplicitRegistrationRequest, statement: func() *federation.EntityStatement {
			statement := request()

			statement.Metadata = federation.Metadata{federation.EntityTypeFederationEntity: {}}

			return statement
		}, text: "'metadata'"},
		{name: "ShouldRefuseRequestWhichIsNotAnEntityConfiguration", kind: federation.KindExplicitRegistrationRequest, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := request()

			statement.Issuer = testIntermediateID

			return statement
		}, text: "'iss'"},
		{name: "ShouldRefuseRequestWithTrustAnchor", kind: federation.KindExplicitRegistrationRequest, statement: func() *federation.EntityStatement {
			statement := request()

			statement.TrustAnchor = testAnchorID

			return statement
		}, text: "'trust_anchor'"},
		{name: "ShouldRefuseRequestWhichAKeyOutsideItsKeysSigns", kind: federation.KindExplicitRegistrationRequest, signer: s.im.Signer(), statement: request, text: "'jwks'"},
		{name: "ShouldRefuseRequestWithTrustChainHeaderWithAnEmptyValue", kind: federation.KindExplicitRegistrationRequest, statement: request, parts: &federation.StatementSigning{TrustChain: []string{chain[0], ""}}, text: "'trust_chain'"},
		{name: "ShouldRefuseRequestWithMoreStatementsInAHeaderThanATrustChainHas", kind: federation.KindExplicitRegistrationRequest, statement: request, parts: &federation.StatementSigning{PeerTrustChain: testRepeat("a.b.c", 14)}, text: "'peer_trust_chain'"},
		{name: "ShouldRefuseRequestWithKeysWhichAreNotAJWKSet", kind: federation.KindExplicitRegistrationRequest, statement: request, parts: &federation.StatementSigning{JWKS: json.RawMessage(`{"keys":"a"}`)}, text: "'jwks'"},
		{name: "ShouldRefuseResponseWithoutTrustAnchor", kind: federation.KindExplicitRegistrationResponse, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := response()

			statement.TrustAnchor = ""

			return statement
		}, text: "'trust_anchor'"},
		{name: "ShouldRefuseResponseWhoseAudienceIsNotItsSubject", kind: federation.KindExplicitRegistrationResponse, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := response()

			statement.Audience = []string{testProviderID}

			return statement
		}, text: "'aud'"},
		{name: "ShouldRefuseResponseWithTwoAuthorityHints", kind: federation.KindExplicitRegistrationResponse, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := response()

			statement.AuthorityHints = []string{testIntermediateID, testAnchorID}

			return statement
		}, text: "'authority_hints'"},
		{name: "ShouldRefuseResponseWithMetadataPolicy", kind: federation.KindExplicitRegistrationResponse, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := response()

			statement.MetadataPolicy = federation.MetadataPolicy{}

			return statement
		}, text: "'metadata_policy'"},
		{name: "ShouldRefuseResponseWithTrustMarks", kind: federation.KindExplicitRegistrationResponse, signer: s.im.Signer(), statement: func() *federation.EntityStatement {
			statement := response()

			statement.TrustMarks = []federation.TrustMarkEntry{}

			return statement
		}, text: "'trust_marks'"},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			switch tc.signer.(type) {
			case nil:
				tc.signer = s.rp.Signer()
			case testNoSigner:
				tc.signer = nil
			}

			options := *opts

			if tc.opts != nil {
				tc.opts(&options)
			}

			compact, err := federation.SignEntityStatement(t.Context(), tc.signer, tc.statement(), tc.kind, tc.parts, &options)

			testAssertError(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, tc.text)
			assert.Empty(t, compact)
		})
	}
}

// TestSignEntityStatementSize has a statement which is larger than is permitted when the characters of HTML are escaped.
func TestSignEntityStatementSize(t *testing.T) {
	s := testNewSimple(t)

	name := strings.Repeat("<&>", 4000)

	statement := testStatement(s.f, s.rp, testLeafID)
	statement.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": name}}
	statement.AuthorityHints = []string{testIntermediateID}

	compact, err := federation.SignEntityStatement(t.Context(), s.rp.Signer(), statement, federation.KindEntityStatement, nil, s.f.Options())
	require.NoError(t, err)

	assert.Contains(t, testPayload(t, compact), name)

	parsed, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, s.f.Options())
	require.NoError(t, err)
	assert.Equal(t, statement.Metadata, parsed.Metadata)
}

func TestSignEntityStatementKeys(t *testing.T) {
	s := testNewSimple(t)

	public, err := json.Marshal(s.rp.TrustAnchor().Keys.Keys[0])
	require.NoError(t, err)

	key := func(change func(members map[string]any)) (data string) {
		members := map[string]any{}

		require.NoError(t, json.Unmarshal(public, &members))

		change(members)

		changed, err := json.Marshal(members)
		require.NoError(t, err)

		return string(changed)
	}

	plain := string(public)

	set := func(keys ...string) *federation.StatementSigning {
		return &federation.StatementSigning{JWKS: json.RawMessage(`{"keys":[` + strings.Join(keys, ",") + `]}`)}
	}

	with := func(name string, value any) string {
		return key(func(members map[string]any) { members[name] = value })
	}

	other := func(change func(members map[string]any)) string {
		return key(func(members map[string]any) {
			members["kid"] = "other"

			change(members)
		})
	}

	testCases := []struct {
		name  string
		parts *federation.StatementSigning
		text  string
	}{
		{"ShouldSignAKeyWithoutAUse", set(plain), ""},
		{"ShouldSignASignatureKey", set(with("use", "sig")), ""},
		{"ShouldSignAKeyWhichVerifies", set(with("key_ops", []string{"verify"})), ""},
		{"ShouldSignAKeyWithASignatureAlgorithm", set(with("alg", "EdDSA")), ""},
		{"ShouldSignAKeyWithAFullySpecifiedSignatureAlgorithm", set(with("alg", "Ed25519")), ""},
		{"ShouldSignAnEncryptionKeyBesideASignatureKey", set(other(func(m map[string]any) { m["use"] = "enc" }), with("use", "sig")), ""},
		{"ShouldSignAKeyOfAnUnknownTypeBesideAKey", set(`{"kty":"FUTURE","kid":"future","pub":"AAAA"}`, plain), ""},
		{"ShouldRefuseAnEncryptionKeyOnly", set(with("use", "enc")), "verifies a signature"},
		{"ShouldRefuseAKeyWithAnotherUseOnly", set(with("use", "other")), "verifies a signature"},
		{"ShouldRefuseAKeyWhichOnlyEncrypts", set(with("key_ops", []string{"encrypt"})), "verifies a signature"},
		{"ShouldRefuseAKeyWhichOnlySigns", set(with("key_ops", []string{"sign"})), "verifies a signature"},
		{"ShouldRefuseAKeyWithTheAlgorithmNoneOnly", set(with("alg", "none")), "verifies a signature"},
		{"ShouldRefuseAKeyWithASymmetricAlgorithmOnly", set(with("alg", "HS256")), "verifies a signature"},
		{"ShouldRefuseAKeyWithAnEncryptionAlgorithmOnly", set(with("alg", "ECDH-ES")), "verifies a signature"},
		{"ShouldRefuseAKeyWhichVerifiesAndExpiredBesideAnEncryptionKey", set(other(func(m map[string]any) { m["exp"] = 1 }), with("use", "enc")), "verifies a signature"},
		{"ShouldRefuseAKeyWhichVerifiesOfAnUnknownTypeBesideAnEncryptionKey", set(`{"kty":"FUTURE","kid":"future","use":"sig"}`, with("use", "enc")), "verifies a signature"},
		{"ShouldRefuseAPrivateMemberOfAKeyOfAnUnknownType", set(`{"kty":"FUTURE","kid":"future","d":"AAAA"}`, plain), "private"},
		{"ShouldRefuseASymmetricMemberOfAKeyOfAnUnknownType", set(`{"kty":"FUTURE","kid":"future","k":"AAAA"}`, plain), "private"},
		{"ShouldRefuseAPrivateMemberOfAKeyWithoutAType", set(`{"kid":"future","priv":"AAAA"}`, plain), "private"},
		{"ShouldRefuseAPrivateMemberOfAKeyWhichExpired", set(other(func(m map[string]any) { m["exp"], m["qi"] = 1, "AAAA" }), plain), "private"},
		{"ShouldRefuseAPrivateMemberOfAKeyWhichIsRevoked", set(other(func(m map[string]any) { m["revoked"], m["oth"] = map[string]any{"revoked_at": 1}, []any{} }), plain), "private"},
	}

	for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
		t.Run("ShouldRefuseTheMember_"+member, func(t *testing.T) {
			statement := testStatement(s.f, s.rp, testLeafID)

			statement.Issuer, statement.JWKS = testIntermediateID, nil

			_, err := federation.SignEntityStatement(t.Context(), s.im.Signer(), statement, federation.KindEntityStatement, set(`{"kty":"FUTURE","kid":"future","`+member+`":"AAAA"}`, plain), s.f.Options())

			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "'"+member+"' of a private or symmetric key")
		})
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			statement := testStatement(s.f, s.rp, testLeafID)

			statement.Issuer, statement.JWKS = testIntermediateID, nil

			compact, err := federation.SignEntityStatement(t.Context(), s.im.Signer(), statement, federation.KindEntityStatement, tc.parts, s.f.Options())

			if tc.text == "" {
				require.NoError(t, err)

				_, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, s.f.Options())
				require.NoError(t, err)

				return
			}

			assert.Empty(t, compact)
			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, tc.text)
		})
	}

	// Section 3.1.1: what another Entity signed is parsed as before.
	for _, parts := range []*federation.StatementSigning{set(`{"kty":"FUTURE","kid":"future","d":"AAAA"}`, plain), set(with("use", "enc"))} {
		claims := map[string]any{"iss": testIntermediateID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": parts.JWKS}

		compact := testSignTyped(t, s.im, federation.TypeEntityStatement, claims)

		_, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, s.f.Options())
		require.NoError(t, err)
	}
}

func TestParseRegistrationResponseKeys(t *testing.T) {
	s := testNewSimple(t)

	now := s.f.Now()

	key, err := json.Marshal(s.rp.TrustAnchor().Keys.Keys[0])
	require.NoError(t, err)

	expired := `{"keys":[` + strings.Replace(string(key), "{", `{"exp":`+testNumber(now.Unix())+`,`, 1) + `]}`

	// Keys which the response can not have a copy of.
	private := `{"keys":[` + string(key) + `,{"kty":"XYZ","kid":"a","d":"AAAA"}]}`
	signs := `{"keys":[` + strings.Replace(string(key), "{", `{"key_ops":["sign"],`, 1) + `]}`

	claims := func(kind federation.StatementKind, jwks string) (compact string) {
		claims := map[string]any{"iss": testLeafID, "sub": testLeafID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jwks": json.RawMessage(jwks), "authority_hints": []string{testIntermediateID}, "metadata": map[string]any{"openid_relying_party": map[string]any{}}}

		typ := federation.TypeEntityStatement

		switch kind {
		case federation.KindExplicitRegistrationRequest:
			claims["aud"] = testProviderID
		case federation.KindExplicitRegistrationResponse:
			claims["iss"], claims["aud"], claims["trust_anchor"], typ = testProviderID, testLeafID, testAnchorID, federation.TypeExplicitRegistrationResponse
		}

		return testSignTyped(t, s.rp, typ, claims)
	}

	testCases := []struct {
		name string
		kind federation.StatementKind
		jwks string
		keys int
		err  string
	}{
		{"ShouldKeepResponseWhoseOnlyKeyExpired", federation.KindExplicitRegistrationResponse, expired, 0, ""},
		{"ShouldKeepResponseWithoutAKey", federation.KindExplicitRegistrationResponse, `{"keys":[]}`, 0, ""},
		{"ShouldKeepResponseWhoseOnlyKeyIsOfATypeWhichIsNotKnown", federation.KindExplicitRegistrationResponse, `{"keys":[{"kty":"XYZ","kid":"a"}]}`, 0, ""},
		{"ShouldKeepTheKeysOfAResponse", federation.KindExplicitRegistrationResponse, `{"keys":[` + string(key) + `]}`, 1, ""},
		{"ShouldRefuseResponseWhoseKeysAreNotAJWKSet", federation.KindExplicitRegistrationResponse, `{"keys":"a"}`, 0, "is not a JWK Set"},
		{"ShouldRefuseResponseWithTwoKeysWithOneKeyIdentifier", federation.KindExplicitRegistrationResponse, `{"keys":[` + string(key) + `,` + string(key) + `]}`, 0, "is not a JWK Set"},
		{"ShouldRefuseRequestWhoseOnlyKeyExpired", federation.KindExplicitRegistrationRequest, expired, 0, "has no key which is usable"},
		{"ShouldKeepTheKeysOfARequest", federation.KindExplicitRegistrationRequest, `{"keys":[` + string(key) + `]}`, 1, ""},
		{"ShouldKeepRequestWithAKeyOfATypeWhichIsNotKnown", federation.KindExplicitRegistrationRequest, `{"keys":[` + string(key) + `,{"kty":"XYZ","kid":"a"}]}`, 1, ""},
		{"ShouldRefuseRequestWithAPrivateMemberOfATypeWhichIsNotKnown", federation.KindExplicitRegistrationRequest, private, 0, "no key which verifies a signature"},
		{"ShouldRefuseRequestWithoutAKeyWhichVerifies", federation.KindExplicitRegistrationRequest, signs, 0, "no key which verifies a signature"},
		{"ShouldKeepResponseWithAPrivateMemberOfATypeWhichIsNotKnown", federation.KindExplicitRegistrationResponse, private, 1, ""},
		{"ShouldKeepEntityConfigurationWithAPrivateMemberOfATypeWhichIsNotKnown", federation.KindEntityStatement, private, 1, ""},
		{"ShouldKeepEntityConfigurationWithoutAKeyWhichVerifies", federation.KindEntityStatement, signs, 1, ""},
		{"ShouldRefuseEntityConfigurationWhoseOnlyKeyExpired", federation.KindEntityStatement, expired, 0, "has no key which is usable"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			statement, err := federation.ParseEntityStatement(claims(tc.kind, tc.jwks), tc.kind, s.f.Options())

			if tc.err != "" {
				testAssertError(t, err, federation.ErrInvalidTrustChain)
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, statement)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, statement.JWKS)

			assert.Len(t, statement.JWKS.Keys, tc.keys)
		})
	}
}

func TestConstraintsJSON(t *testing.T) {
	s := testNewSimple(t)

	zero, two, negative := 0, 2, -1

	var absent []string

	testCases := []struct {
		name     string
		have     federation.Constraints
		expected string
		parsed   *federation.Constraints
	}{
		{"ShouldMarshalNoConstraint", federation.Constraints{}, `{}`, nil},
		{"ShouldMarshalMaxPathLengthOfZero", federation.Constraints{MaxPathLength: &zero}, `{"max_path_length":0}`, nil},
		{"ShouldMarshalMaxPathLength", federation.Constraints{MaxPathLength: &two}, `{"max_path_length":2}`, nil},
		{"ShouldMarshalNamingConstraintsWithoutALists", federation.Constraints{NamingConstraints: &federation.NamingConstraints{}}, `{"naming_constraints":{}}`, nil},
		{"ShouldMarshalPermittedWhichIsEmpty", federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{}}}, `{"naming_constraints":{"permitted":[]}}`, nil},
		{"ShouldMarshalExcludedWhichIsEmpty", federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{}}}, `{"naming_constraints":{"excluded":[]}}`, nil},
		{"ShouldMarshalNamingConstraints", federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example.com"}, Excluded: []string{"a.example.com", ".b.example.com"}}}, `{"naming_constraints":{"permitted":[".example.com"],"excluded":["a.example.com",".b.example.com"]}}`, nil},
		{"ShouldMarshalAllowedEntityTypesWhichAreEmpty", federation.Constraints{AllowedEntityTypes: &[]string{}}, `{"allowed_entity_types":[]}`, nil},
		{"ShouldMarshalAllowedEntityTypesWhichAreANilSlice", federation.Constraints{AllowedEntityTypes: &absent}, `{"allowed_entity_types":[]}`, &federation.Constraints{AllowedEntityTypes: &[]string{}}},
		{"ShouldMarshalAllowedEntityTypes", federation.Constraints{AllowedEntityTypes: &[]string{"openid_provider", "openid_relying_party"}}, `{"allowed_entity_types":["openid_provider","openid_relying_party"]}`, nil},
		{"ShouldMarshalEveryConstraint", federation.Constraints{MaxPathLength: &zero, NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example.com"}}, AllowedEntityTypes: &[]string{"openid_provider"}}, `{"max_path_length":0,"naming_constraints":{"permitted":[".example.com"]},"allowed_entity_types":["openid_provider"]}`, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, value := range []any{tc.have, &tc.have} {
				data, err := json.Marshal(value)
				require.NoError(t, err)

				assert.JSONEq(t, tc.expected, string(data))
			}

			claims := map[string]any{"iss": testIntermediateID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys, "constraints": &tc.have}

			statement, err := federation.ParseEntityStatement(testSign(t, s.im, claims), federation.KindEntityStatement, s.f.Options())
			require.NoError(t, err)

			if tc.parsed == nil {
				tc.parsed = &tc.have
			}

			assert.Equal(t, tc.parsed, statement.Constraints)
		})
	}

	refused := []struct {
		name string
		have any
	}{
		{"ShouldRefuseMaxPathLengthWhichIsNegative", federation.Constraints{MaxPathLength: &negative}},
		{"ShouldRefuseAllowedEntityTypesWithFederationEntity", &federation.Constraints{AllowedEntityTypes: &[]string{federation.EntityTypeFederationEntity}}},
		{"ShouldRefuseAllowedEntityTypesWithAnEmptyValue", federation.Constraints{AllowedEntityTypes: &[]string{""}}},
		{"ShouldRefuseNameWhichIsNotAHostName", federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{"https://example.com"}}}},
		{"ShouldRefuseNameOfNamingConstraintsWhichIsNotAHostName", &federation.NamingConstraints{Excluded: []string{"..example.com"}}},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.have)

			assert.Error(t, err)
			assert.Empty(t, data)
		})
	}

	t.Run("ShouldMarshalNamingConstraintsOnTheirOwn", func(t *testing.T) {
		data, err := json.Marshal(federation.NamingConstraints{Permitted: []string{}, Excluded: []string{".example.com"}})
		require.NoError(t, err)

		assert.JSONEq(t, `{"permitted":[],"excluded":[".example.com"]}`, string(data))
	})
}

func TestTrustMarkOwnerJSON(t *testing.T) {
	s := testNewSimple(t)

	keys := s.im.TrustAnchor().Keys

	expected, err := json.Marshal(keys)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     federation.TrustMarkOwner
		expected string
	}{
		{"ShouldMarshalOwner", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: keys}, `{"sub":"https://tmo.example","jwks":` + string(expected) + `}`},
		{"ShouldMarshalOwnerWithoutKeys", federation.TrustMarkOwner{Subject: testMarkOwnerID}, `{"sub":"https://tmo.example","jwks":{"keys":[]}}`},
		{"ShouldMarshalOwnerWithAnEmptySetOfKeys", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: &jose.JSONWebKeySet{}}, `{"sub":"https://tmo.example","jwks":{"keys":[]}}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(map[string]federation.TrustMarkOwner{testMarkOwned: tc.have})
			require.NoError(t, err)

			assert.JSONEq(t, `{"`+testMarkOwned+`":`+tc.expected+`}`, string(data))

			claims := map[string]any{"iss": testAnchorID, "sub": testAnchorID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.ta.TrustAnchor().Keys, "trust_mark_owners": json.RawMessage(data)}

			statement, err := federation.ParseEntityStatement(testSign(t, s.ta, claims), federation.KindEntityStatement, s.f.Options())
			require.NoError(t, err)

			owner := statement.TrustMarkOwners[testMarkOwned]

			assert.Equal(t, tc.have.Subject, owner.Subject)
			require.NotNil(t, owner.JWKS)

			if tc.have.JWKS == nil {
				assert.Empty(t, owner.JWKS.Keys)
			} else {
				assert.Len(t, owner.JWKS.Keys, len(tc.have.JWKS.Keys))
			}
		})
	}

	private, err := s.im.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	refused := []struct {
		name string
		have federation.TrustMarkOwner
	}{
		{"ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", federation.TrustMarkOwner{Subject: "tmo", JWKS: keys}},
		{"ShouldRefusePrivateKey", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*private}}}},
		{"ShouldRefuseKeysWithTheSameKeyIdentifier", federation.TrustMarkOwner{Subject: testMarkOwnerID, JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys.Keys[0], keys.Keys[0]}}}},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.have)

			assert.Error(t, err)
			assert.Empty(t, data)
		})
	}
}

func TestRawClaim(t *testing.T) {
	s := testNewSimple(t)

	keys, err := json.Marshal(s.rp.TrustAnchor().Keys.Keys[0])
	require.NoError(t, err)

	received := `{ "keys": [` + string(keys) + `, {"kty":"XYZ","kid":"unknown"}] }`

	claims := map[string]any{"iss": testLeafID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": json.RawMessage(received), "authority_hints": []string{testIntermediateID}}

	compact := testSign(t, s.rp, claims)

	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, s.f.Options())
	require.NoError(t, err)

	t.Run("ShouldReturnNothingBeforeTheSignatureIsVerified", func(t *testing.T) {
		raw, ok := statement.RawClaim("jwks")

		assert.False(t, ok)
		assert.Nil(t, raw)

		require.Error(t, statement.VerifySignature(s.im.TrustAnchor().Keys))

		raw, ok = statement.RawClaim("jwks")

		assert.False(t, ok)
		assert.Nil(t, raw)

		raw, ok = (*federation.EntityStatement)(nil).RawClaim("jwks")

		assert.False(t, ok)
		assert.Nil(t, raw)

		raw, ok = (&federation.EntityStatement{Issuer: testLeafID}).RawClaim("iss")

		assert.False(t, ok)
		assert.Nil(t, raw)
	})

	t.Run("ShouldReturnACopyOfTheClaimOfAStatementOfATrustChain", func(t *testing.T) {
		raw := s.rp.Chain(testAnchorID)

		raw[0] = compact

		chain, err := federation.ValidateTrustChain(raw, []federation.TrustAnchor{s.ta.TrustAnchor()}, s.f.Options())
		require.NoError(t, err)

		require.Len(t, chain.Statements[0].JWKS.Keys, 1)

		jwks, ok := chain.Statements[0].RawClaim("jwks")
		require.True(t, ok)

		assert.JSONEq(t, received, string(jwks))
		assert.Contains(t, string(jwks), "unknown")

		for i := range jwks {
			jwks[i] = 'x'
		}

		again, ok := chain.Statements[0].RawClaim("jwks")
		require.True(t, ok)

		assert.JSONEq(t, received, string(again))

		absent, ok := chain.Statements[0].RawClaim("metadata")

		assert.False(t, ok)
		assert.Nil(t, absent)

		for _, statement := range chain.Statements {
			issuer, ok := statement.RawClaim("iss")

			assert.True(t, ok)
			assert.JSONEq(t, `"`+statement.Issuer+`"`, string(issuer))
		}
	})
}

func TestRawClaimDoesNotShareMemoryWithExtra(t *testing.T) {
	s := testNewSimple(t)

	compact := testSign(t, s.rp, map[string]any{"iss": testLeafID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys, "authority_hints": []string{testIntermediateID}, "x_a": "Hello"})

	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, s.f.Options())
	require.NoError(t, err)
	require.NoError(t, statement.VerifySignature(s.rp.TrustAnchor().Keys))

	statement.Extra["x_a"][1] = 'Y'

	raw, ok := statement.RawClaim("x_a")
	require.True(t, ok)

	assert.JSONEq(t, `"Hello"`, string(raw))
}

func TestVerifySignatureKeepsEarlierSuccess(t *testing.T) {
	s := testNewSimple(t)

	chain, err := federation.ValidateTrustChain(s.im.Chain(testAnchorID), []federation.TrustAnchor{s.ta.TrustAnchor()}, s.f.Options())
	require.NoError(t, err)

	status := &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: s.f.HTTPClient()}}

	validated := func() error {
		_, err := status.TrustMarkStatus(t.Context(), chain, "a.b.c", s.f.Options())

		return err
	}

	testAssertError(t, validated(), federation.ErrInvalidMetadata)

	t.Run("ShouldKeepStatementVerifiedAfterACheckWithOtherKeysFails", func(t *testing.T) {
		testAssertError(t, chain.Statements[0].VerifySignature(s.rp.TrustAnchor().Keys), federation.ErrInvalidTrustChain)

		testAssertError(t, validated(), federation.ErrInvalidMetadata)
	})

	t.Run("ShouldReadValidatedTrustChainConcurrently", func(t *testing.T) {
		var wg sync.WaitGroup

		failures := make(chan error, 96)

		for i := range 32 {
			wg.Go(func() {
				keys := s.im.TrustAnchor().Keys

				if i%2 == 1 {
					keys = s.rp.TrustAnchor().Keys
				}

				if err := chain.Statements[0].VerifySignature(keys); (err == nil) != (i%2 == 0) {
					failures <- err
				}

				if err := validated(); !errors.Is(err, federation.ErrInvalidMetadata) {
					failures <- err
				}

				if _, ok := chain.Statements[0].RawClaim("jwks"); !ok {
					failures <- errors.New("the Claim is not returned")
				}
			})
		}

		wg.Wait()
		close(failures)

		assert.Empty(t, failures)
	})
}

func testStatement(f *federationtest.Federation, subject *federationtest.Entity, issuer string) (statement *federation.EntityStatement) {
	return &federation.EntityStatement{
		Issuer:    issuer,
		Subject:   subject.ID(),
		IssuedAt:  f.Now().Unix(),
		ExpiresAt: f.Now().Add(time.Hour).Unix(),
		JWKS:      subject.TrustAnchor().Keys,
	}
}

func testRepeat(value string, count int) (values []string) {
	for range count {
		values = append(values, value)
	}

	return values
}
