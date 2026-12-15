// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestVerifyTrustMark(t *testing.T) {
	m := testNewMarks(t)

	keys := m.tmi.TrustAnchor().Keys

	now := m.f.Now().Unix()

	testCases := []struct {
		name    string
		compact string
		keys    *jose.JSONWebKeySet
		skew    time.Duration
		err     *federation.Error
		expired bool
	}{
		{name: "ShouldAcceptTrustMark", compact: m.mark(t, m.tmi, testLeafID, testMarkListed)},
		{name: "ShouldAcceptTrustMarkWhichDoesNotExpire", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))},
		{name: "ShouldAcceptTrustMarkOfATypeWhichNoTrustAnchorLists", compact: m.mark(t, m.tmi, testLeafID, testMarkUnlisted)},
		{name: "ShouldAcceptTrustMarkWithADelegationWhichIsNotValidated", compact: m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", "a.b.c"))},
		{name: "ShouldAcceptTrustMarkWhichExpiredWithinTheClockSkew", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now-59)), skew: time.Minute},
		{name: "ShouldReportTrustMarkWhichIsExpired", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now)), err: federation.ErrInvalidTrustChain, expired: true},
		{name: "ShouldReportTrustMarkWhichExpiredBeforeTheClockSkew", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now-60)), skew: time.Minute, err: federation.ErrInvalidTrustChain, expired: true},
		{name: "ShouldRefuseTrustMarkWhichIsExpiredAndIsNotSignedByTheKeysAsInvalid", compact: m.mark(t, m.evil, testLeafID, testMarkListed, testPut("exp", now)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichIsExpiredAndIsIssuedInTheFutureAsInvalid", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", now), testPut("iat", now+11)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichAnotherEntitySigns", compact: m.mark(t, m.evil, testLeafID, testMarkListed), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWithASignatureWhichIsChanged", compact: testChangeSignature(t, m.mark(t, m.tmi, testLeafID, testMarkListed)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWhichIsIssuedInTheFuture", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", now+11)), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTrustMarkWithoutASubject", compact: m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("sub")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseJWTWhichIsNotATrustMark", compact: m.tmi.Configuration(), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseKeysWhichAreNil", compact: m.mark(t, m.tmi, testLeafID, testMarkListed), keys: nil, err: federation.ErrServerError},
		{name: "ShouldRefuseKeysWhichAreEmpty", compact: m.mark(t, m.tmi, testLeafID, testMarkListed), keys: &jose.JSONWebKeySet{}, err: federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.keys == nil && tc.name != "ShouldRefuseKeysWhichAreNil" {
				tc.keys = keys
			}

			opts := m.f.Options()

			opts.ClockSkew = tc.skew

			mark, err := federation.VerifyTrustMark(tc.compact, tc.keys, opts)

			assert.Equal(t, tc.expired, errors.Is(err, federation.ErrTrustMarkExpired))
			assert.Equal(t, 0, m.f.Requests(""))

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			parsed, err := federation.ParseTrustMark(tc.compact, opts)
			require.NoError(t, err)

			assert.Equal(t, parsed, mark)
			assert.True(t, mark.ValidUntil.IsZero())
		})
	}
}

func TestParseTrustMarkDelegation(t *testing.T) {
	m := testNewMarks(t)

	now := m.f.Now().Unix()

	sign := func(mutate ...func(claims map[string]any)) string {
		return testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned, mutate...))
	}

	t.Run("ShouldReturnTheClaims", func(t *testing.T) {
		delegation, err := federation.ParseTrustMarkDelegation(sign(testPut("exp", now+3600)), m.f.Options())
		require.NoError(t, err)

		assert.Equal(t, &federation.TrustMarkDelegation{Issuer: testMarkOwnerID, Subject: testMarkIssuerID, Type: testMarkOwned, IssuedAt: now, ExpiresAt: now + 3600}, delegation)
	})

	t.Run("ShouldReturnNoExpiryOfADelegationWhichDoesNotExpire", func(t *testing.T) {
		delegation, err := federation.ParseTrustMarkDelegation(sign(), nil)
		require.NoError(t, err)

		assert.Equal(t, int64(0), delegation.ExpiresAt)
	})

	t.Run("ShouldNotCompareTheTimes", func(t *testing.T) {
		delegation, err := federation.ParseTrustMarkDelegation(sign(testPut("iat", now+60), testPut("exp", now-60)), m.f.Options())
		require.NoError(t, err)

		assert.Equal(t, now+60, delegation.IssuedAt)
		assert.Equal(t, now-60, delegation.ExpiresAt)
	})

	t.Run("ShouldNotVerifyTheSignature", func(t *testing.T) {
		_, err := federation.ParseTrustMarkDelegation(testChangeSignature(t, sign()), nil)

		assert.NoError(t, err)
	})

	testCases := []struct {
		name    string
		compact string
		opts    *federation.Options
		err     *federation.Error
	}{
		{name: "ShouldRefuseATrustMark", compact: m.mark(t, m.tmi, testLeafID, testMarkOwned), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseAnEntityConfiguration", compact: m.owner.Configuration(), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTextWhichIsNotAJWT", compact: "a.b.c", err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseTheEmptyString", err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseADelegationWithoutASubject", compact: sign(testDelete("sub")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseADelegationWithoutAType", compact: sign(testDelete("trust_mark_type")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseADelegationOfAnIssuerWhichIsNotAnEntityIdentifier", compact: sign(testPut("iss", "owner")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseADelegationForASubjectWhichIsNotAnEntityIdentifier", compact: sign(testPut("sub", "issuer")), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseADelegationWhichIsLargerThanIsPermitted", compact: sign() + strings.Repeat("A", 65536), err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseOptionsWithoutAnAlgorithm", compact: sign(), opts: &federation.Options{Algorithms: []jose.SignatureAlgorithm{"none"}}, err: federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			delegation, err := federation.ParseTrustMarkDelegation(tc.compact, tc.opts)

			testAssertError(t, err, tc.err)
			assert.Nil(t, delegation)
		})
	}
}

func TestCheckTrustMark(t *testing.T) {
	m := testNewMarks(t)

	delegate := func(issuer, markType string) string {
		delegation, err := federation.SignTrustMarkDelegation(t.Context(), m.owner.Signer(), testMarkOwnerID, issuer, markType, 0, m.f.Options())
		require.NoError(t, err)

		return delegation
	}

	valid := func(mutate ...func(mark *federation.TrustMark)) *federation.TrustMark {
		mark := &federation.TrustMark{Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkOwned, IssuedAt: m.f.Now().Unix()}

		for _, change := range mutate {
			change(mark)
		}

		return mark
	}

	testCases := []struct {
		name string
		mark *federation.TrustMark
		typ  string
		err  bool
	}{
		{name: "ShouldAcceptATrustMark", mark: valid()},
		{name: "ShouldAcceptEveryClaim", mark: valid(func(mark *federation.TrustMark) {
			mark.ExpiresAt, mark.LogoURI, mark.Ref, mark.Delegation = mark.IssuedAt+1, "https://tmi.example/logo.svg", "http://tmi.example/ref", delegate(testMarkIssuerID, testMarkOwned)
		})},
		{name: "ShouldAcceptATypeOfTheFederation", mark: valid(), typ: "member-trust-mark+jwt"},
		{name: "ShouldRefuseNil", err: true},
		{name: "ShouldRefuseAnEmptyType", mark: valid(func(mark *federation.TrustMark) { mark.Type = "" }), err: true},
		{name: "ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", mark: valid(func(mark *federation.TrustMark) { mark.Issuer = "tmi" }), err: true},
		{name: "ShouldRefuseALogoWhichIsNotAURL", mark: valid(func(mark *federation.TrustMark) { mark.LogoURI = "logo.svg" }), err: true},
		{name: "ShouldRefuseAReferenceWithAnotherScheme", mark: valid(func(mark *federation.TrustMark) { mark.Ref = "ftp://tmi.example/ref" }), err: true},
		{name: "ShouldRefuseTheTypeOfAnEntityStatement", mark: valid(), typ: federation.TypeEntityStatement, err: true},
		{name: "ShouldRefuseTheMediaTypeOfADelegationInAnotherCase", mark: valid(), typ: "Application/Trust-Mark-Delegation+JWT", err: true},
		{name: "ShouldAcceptATypeOfTheFederationAsAMediaType", mark: valid(), typ: "application/member-trust-mark+jwt"},
		{name: "ShouldRefuseTheTypeOfAnAccessToken", mark: valid(), typ: "at+jwt", err: true},
		{name: "ShouldRefuseTheTypeOfALogoutToken", mark: valid(), typ: "logout+jwt", err: true},
		{name: "ShouldRefuseTheMediaTypeOfADPoPProofInAnotherCase", mark: valid(), typ: "Application/DPoP+JWT", err: true},
		{name: "ShouldRefuseTheTypeOfAnyJWT", mark: valid(), typ: "JWT", err: true},
		{name: "ShouldRefuseATypeWhichIsASpace", mark: valid(), typ: " ", err: true},
		{name: "ShouldRefuseATypeWithALineFeed", mark: valid(), typ: "a\nb+jwt", err: true},
		{name: "ShouldRefuseATypeWithASpace", mark: valid(), typ: "member trust-mark+jwt", err: true},
		{name: "ShouldRefuseATypeWhichDoesNotEndInJWT", mark: valid(), typ: "member-trust-mark", err: true},
		{name: "ShouldRefuseATypeWhichIsOnlyTheSuffix", mark: valid(), typ: "+jwt", err: true},
		{name: "ShouldRefuseATypeWithAParameter", mark: valid(), typ: "member+jwt; charset=utf-8", err: true},
		{name: "ShouldRefuseATypeWithTwoSlashes", mark: valid(), typ: "application/x/member+jwt", err: true},
		{name: "ShouldRefuseATypeWhichIsNotASCII", mark: valid(), typ: "m\u00e9mber+jwt", err: true},
		{name: "ShouldRefuseATypeWhichIsLongerThanAMediaTypeName", mark: valid(), typ: strings.Repeat("a", 124) + "+jwt", err: true},
		{name: "ShouldRefuseADelegationWhichIsNotOne", mark: valid(func(mark *federation.TrustMark) { mark.Delegation = "a.b.c" }), err: true},
		{name: "ShouldRefuseADelegationForAnotherIssuer", mark: valid(func(mark *federation.TrustMark) { mark.Delegation = delegate(testEvilID, testMarkOwned) }), err: true},
		{name: "ShouldRefuseADelegationForAnotherType", mark: valid(func(mark *federation.TrustMark) { mark.Delegation = delegate(testMarkIssuerID, testMarkListed) }), err: true},
		{name: "ShouldRefuseAnExtraClaimWhichIsDefined", mark: valid(func(mark *federation.TrustMark) {
			mark.Extra = map[string]json.RawMessage{"iss": json.RawMessage(`"x"`)}
		}), err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := federation.CheckTrustMark(tc.mark, tc.typ, nil)

			_, signErr := federation.SignTrustMark(t.Context(), m.tmi.Signer(), tc.mark, tc.typ, nil)

			if !tc.err {
				assert.NoError(t, err)
				assert.NoError(t, signErr)

				return
			}

			testAssertError(t, err, federation.ErrServerError)
			testAssertError(t, signErr, federation.ErrServerError)
		})
	}
}

func TestCheckTrustMarkTypesOfTheModule(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../internal/consts/jwt.go", nil, 0)
	require.NoError(t, err)

	var types []string

	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 || !strings.HasPrefix(spec.Names[0].Name, "JSONWebTokenType") {
			return true
		}

		if literal, ok := spec.Values[0].(*ast.BasicLit); ok && literal.Kind == token.STRING {
			value, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)

			types = append(types, value)
		}

		return true
	})

	require.Contains(t, types, "at+jwt")
	require.GreaterOrEqual(t, len(types), 12)

	mark := &federation.TrustMark{Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkListed, IssuedAt: 1}

	for _, typ := range types {
		testAssertError(t, federation.CheckTrustMark(mark, typ, nil), federation.ErrServerError)
		testAssertError(t, federation.CheckTrustMark(mark, "application/"+strings.ToUpper(typ), nil), federation.ErrServerError)
	}
}

func TestTrustMarkTypesOfTheOptions(t *testing.T) {
	m := testNewMarks(t)

	compact := m.mark(t, m.tmi, testLeafID, testMarkListed)

	testCases := []struct {
		name string
		typ  string
		err  *federation.Error
	}{
		{"ShouldAcceptAType", "member+jwt", nil},
		{"ShouldAcceptAMediaType", "application/member+jwt", nil},
		{"ShouldAcceptTheTypeOfAnotherSpecificationWhichTheDeploymentChose", "at+jwt", nil},
		{"ShouldRefuseTheTypeOfAnEntityStatement", federation.TypeEntityStatement, federation.ErrServerError},
		{"ShouldRefuseAnEmptyType", "", federation.ErrServerError},
		{"ShouldRefuseASpace", " ", federation.ErrServerError},
		{"ShouldRefuseALineFeed", "a\nb+jwt", federation.ErrServerError},
		{"ShouldRefuseATypeWhichDoesNotEndInJWT", "member", federation.ErrServerError},
		{"ShouldRefuseATypeWithAParameter", "member+jwt;a=b", federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := federation.ParseTrustMark(compact, &federation.Options{TrustMarkTypes: map[string][]string{testMarkListed: {tc.typ}}})

			if tc.err == nil {
				assert.NoError(t, err)

				return
			}

			testAssertError(t, err, tc.err)
		})
	}
}

func TestUnverifiedTrustMarkIssuer(t *testing.T) {
	m := testNewMarks(t)

	forge := func(payload string) string {
		return testEncodeSegment(`{"alg":"none"}`) + "." + testEncodeSegment(payload) + ".AA"
	}

	t.Run("ShouldReturnTheIssuerWhichIsClaimed", func(t *testing.T) {
		for compact, expected := range map[string]string{
			m.mark(t, m.tmi, testLeafID, testMarkListed):               testMarkIssuerID,
			testChangeSignature(t, m.mark(t, m.evil, testLeafID, "a")): testEvilID,
			m.ta.Configuration():                 testAnchorID,
			forge(`{"iss":"not an identifier"}`): "not an identifier",
		} {
			issuer, err := federation.UnverifiedTrustMarkIssuer(compact)
			require.NoError(t, err)

			assert.Equal(t, expected, issuer)
		}
	})

	testCases := []struct {
		name    string
		compact string
	}{
		{"ShouldRefuseTheEmptyString", ""},
		{"ShouldRefuseTwoSegments", "a.b"},
		{"ShouldRefuseFourSegments", "a.b.c.d"},
		{"ShouldRefuseAPayloadWhichIsNotEncoded", "a.!.c"},
		{"ShouldRefuseAPayloadWhichIsNotAnObject", forge(`["iss"]`)},
		{"ShouldRefuseAPayloadWithoutAnIssuer", forge(`{"sub":"https://rp.example"}`)},
		{"ShouldRefuseAnIssuerWhichIsNotAString", forge(`{"iss":1}`)},
		{"ShouldRefuseAnIssuerWhichIsEmpty", forge(`{"iss":""}`)},
		{"ShouldRefuseAnIssuerWhichIsNamedTwice", forge(`{"iss":"https://tmi.example","iss":"https://evil.example"}`)},
		{"ShouldRefuseAJWTWhichIsLargerThanIsPermitted", forge(`{"iss":"https://tmi.example","pad":"` + strings.Repeat("a", 65536) + `"}`)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issuer, err := federation.UnverifiedTrustMarkIssuer(tc.compact)

			testAssertError(t, err, federation.ErrInvalidRequest)
			assert.Empty(t, issuer)
		})
	}
}

func TestTrustMarkValidUntil(t *testing.T) {
	testCases := []struct {
		name       string
		mark       time.Duration
		delegation time.Duration
		chain      time.Duration
		key        time.Duration
		anchor     time.Duration
		expected   time.Duration
	}{
		{name: "ShouldBeTheExpirationOfTheTrustMark", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheDelegation", mark: 20 * time.Minute, delegation: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustChainOfTheIssuer", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustChainOfTheIssuerWhenNothingElseExpires", chain: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheDelegationWhenTheTrustMarkDoesNotExpire", delegation: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustMarkWhenTheDelegationDoesNotExpire", mark: 10 * time.Minute, chain: 30 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheKeyOfTheOwnerWhichVerifiedTheDelegation", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 40 * time.Minute, key: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldNotBeTheExpirationOfAKeyOfTheOwnerWhichExpiresLater", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, key: 40 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldBeTheExpirationOfTheTrustAnchorWhichWasGiven", mark: 20 * time.Minute, delegation: 30 * time.Minute, chain: 40 * time.Minute, anchor: 10 * time.Minute, expected: 10 * time.Minute},
		{name: "ShouldNotBeTheExpirationOfATrustAnchorWhichExpiresLater", mark: 10 * time.Minute, delegation: 20 * time.Minute, chain: 30 * time.Minute, anchor: 40 * time.Minute, expected: 10 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			m.tmi.SetLifetime(tc.chain)

			now := m.f.Now()

			if tc.key != 0 {
				m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": testMarkOwnerID, "jwks": testKeysWhichExpire(t, m.owner.TrustAnchor().Keys, now.Add(tc.key))}})
			}

			claims := m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned)

			if tc.delegation != 0 {
				claims["exp"] = now.Add(tc.delegation).Unix()
			}

			mutate := []func(claims map[string]any){testPut("delegation", testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, claims)), testDelete("exp")}

			if tc.mark != 0 {
				mutate = append(mutate, testPut("exp", now.Add(tc.mark).Unix()))
			}

			if tc.anchor != 0 {
				m.ta.SetLifetime(tc.anchor)
			}

			compact, anchor := m.mark(t, m.tmi, testLeafID, testMarkOwned, mutate...), m.anchor(t)

			m.ta.SetLifetime(federationtest.DefaultLifetime)

			mark, err := m.validator.Validate(t.Context(), compact, testLeafID, anchor)
			require.NoError(t, err)

			chain, err := m.validator.Chains.Resolve(t.Context(), testMarkIssuerID)
			require.NoError(t, err)

			_, before := m.validator.Validate(t.Context(), compact, testLeafID, anchor, federation.WithTrustMarkClock(testClockFunc(func() time.Time { return mark.ValidUntil.Add(-time.Second) })))
			_, after := m.validator.Validate(t.Context(), compact, testLeafID, anchor, federation.WithTrustMarkClock(testClockFunc(func() time.Time { return mark.ValidUntil })))

			assert.True(t, mark.ValidUntil.Equal(now.Add(tc.expected)), "%s is not %s", mark.ValidUntil, now.Add(tc.expected))
			assert.False(t, mark.ValidUntil.After(chain.ExpiresAt))
			assert.NoError(t, before)
			assert.Error(t, after)
		})
	}
}

func TestValidateStatusWithTheOptionsOfTheValidator(t *testing.T) {
	t.Run("ShouldGiveStatusClientACopyOfTheOptionsOfTheValidator", func(t *testing.T) {
		m := testNewMarks(t)

		status := &testStatus{status: federation.StatusActive}

		m.validator.Status = status
		m.validator.Options.ClockSkew = 7 * time.Second
		m.validator.Options.Algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA, jose.RS256, jose.PS256}

		_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))
		require.NoError(t, err)

		require.NotNil(t, status.opts)

		assert.NotSame(t, m.validator.Options, status.opts)
		assert.Equal(t, m.validator.Options.ClockSkew, status.opts.ClockSkew)
		assert.Equal(t, m.validator.Options.Algorithms, status.opts.Algorithms)
		assert.Equal(t, m.f.Now(), status.opts.Clock.Now())

		status.opts.ClockSkew = time.Hour

		assert.Equal(t, 7*time.Second, m.validator.Options.ClockSkew)
	})

	t.Run("ShouldGiveStatusClientTheOptionsOfTheChainResolverWithoutOptions", func(t *testing.T) {
		m := testNewMarks(t)

		status := &testStatus{status: federation.StatusActive}

		m.validator.Status, m.validator.Options = status, nil

		_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))
		require.NoError(t, err)

		require.NotNil(t, status.opts)
		require.NotNil(t, status.opts.Clock)

		assert.Equal(t, m.f.Now(), status.opts.Clock.Now())
	})

	testCases := []struct {
		name   string
		issued time.Duration
		skew   time.Duration
		err    *federation.Error
	}{
		{name: "ShouldAcceptStatusResponseAtTheTimeOfTheValidator"},
		{name: "ShouldRefuseStatusResponseWhichIsIssuedAfterTheTimeOfTheValidator", issued: 30 * time.Second, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldAcceptStatusResponseWhichIsIssuedWithinTheClockSkewOfTheValidator", issued: 30 * time.Second, skew: time.Minute},
		{name: "ShouldRefuseStatusResponseWhichIsIssuedAfterTheClockSkewOfTheValidator", issued: 61 * time.Second, skew: time.Minute, err: federation.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			m.f.SetNow(m.f.Now().Add(-time.Hour))

			m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {federation.MetadataTrustMarkStatusEndpoint: testStatusEndpoint}})

			m.f.Handle(testStatusHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()

				response, err := federation.SignTrustMarkStatusResponse(r.Context(), m.tmi.Signer(), testMarkIssuerID, r.PostForm.Get("trust_mark"), federation.StatusActive, &federation.Options{Clock: testClockFunc(func() time.Time { return m.f.Now().Add(tc.issued) })})
				if err != nil {
					rw.WriteHeader(http.StatusInternalServerError)

					return
				}

				rw.Header().Set("Content-Type", federation.MediaTypeTrustMarkStatusResponse)

				_, _ = rw.Write([]byte(response))
			}))

			m.validator.Status = &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: m.f.HTTPClient()}}
			m.validator.Options.ClockSkew = tc.skew

			mark, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))

			assert.Equal(t, 1, m.f.Requests(testStatusHost))

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, testMarkListed, mark.Type)
		})
	}
}

func TestSignAtTheTimeOfTheOptions(t *testing.T) {
	m := testNewMarks(t)

	past := m.f.Now().Add(-30 * 24 * time.Hour)

	m.f.SetNow(past)

	opts, keys := m.f.Options(), m.tmi.TrustAnchor().Keys

	issued := func(t *testing.T, compact string) {
		t.Helper()

		assert.Equal(t, past.Unix(), testInteger(t, testSegment(t, compact, 1)["iat"]))
	}

	t.Run("ShouldSignJWKS", func(t *testing.T) {
		compact, err := federation.SignJWKS(t.Context(), m.tmi.Signer(), testMarkIssuerID, keys, time.Hour, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, expires, err := federation.VerifySignedJWKS(compact, testMarkIssuerID, keys, opts)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Hour).Unix(), expires.Unix())

		_, _, err = federation.VerifySignedJWKS(compact, testMarkIssuerID, keys, nil)
		testAssertError(t, err, federation.ErrInvalidMetadata)
	})

	t.Run("ShouldSignHistoricalKeys", func(t *testing.T) {
		historical := []federation.HistoricalKey{{Key: keys.Keys[0], ExpiresAt: past.Add(-time.Hour).Unix()}}

		compact, err := federation.SignHistoricalKeys(t.Context(), m.tmi.Signer(), testMarkIssuerID, historical, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyHistoricalKeys(compact, testMarkIssuerID, keys, opts)
		require.NoError(t, err)
	})

	t.Run("ShouldSignResolveResponse", func(t *testing.T) {
		chain, err := federation.ValidateTrustChain(m.rp.Chain(testAnchorID), []federation.TrustAnchor{m.ta.TrustAnchor()}, opts)
		require.NoError(t, err)

		response := &federation.ResolveResponse{Issuer: testMarkIssuerID, Subject: testLeafID, IssuedAt: past.Unix(), ExpiresAt: past.Add(time.Minute).Unix(), Metadata: chain.Metadata, TrustChain: chain.Raw()}

		compact, err := federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyResolveResponse(compact, testMarkIssuerID, testLeafID, "", keys, opts)
		require.NoError(t, err)

		_, err = federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, nil)
		testAssertError(t, err, federation.ErrServerError)

		response.IssuedAt++

		_, err = federation.SignResolveResponse(t.Context(), m.tmi.Signer(), response, &federation.Options{Clock: opts.Clock, ClockSkew: time.Hour})
		testAssertError(t, err, federation.ErrServerError)
	})

	t.Run("ShouldSignTrustMarkStatusResponse", func(t *testing.T) {
		mark := m.mark(t, m.tmi, testLeafID, testMarkListed)

		compact, err := federation.SignTrustMarkStatusResponse(t.Context(), m.tmi.Signer(), testMarkIssuerID, mark, federation.StatusActive, opts)
		require.NoError(t, err)

		issued(t, compact)

		_, err = federation.VerifyTrustMarkStatusResponse(compact, testMarkIssuerID, mark, keys, opts)
		require.NoError(t, err)
	})

	t.Run("ShouldSignTrustMarkWithItsDelegation", func(t *testing.T) {
		delegation, err := federation.SignTrustMarkDelegation(t.Context(), m.owner.Signer(), testMarkOwnerID, testMarkIssuerID, testMarkOwned, time.Hour, opts)
		require.NoError(t, err)

		issued(t, delegation)

		assert.Equal(t, past.Add(time.Hour).Unix(), testInteger(t, testSegment(t, delegation, 1)["exp"]))

		mark := &federation.TrustMark{Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkOwned, IssuedAt: past.Unix(), ExpiresAt: past.Add(time.Minute).Unix(), Delegation: delegation}

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, "", opts)
		require.NoError(t, err)

		validated, err := m.validate(t, compact)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Minute).Unix(), validated.ValidUntil.Unix())
	})

	t.Run("ShouldSignEndpointClientAssertion", func(t *testing.T) {
		assertion, err := federation.NewEndpointClientAssertion(t.Context(), m.rp.Signer(), testLeafID, testMarkIssuerID, time.Minute, opts)
		require.NoError(t, err)

		issued(t, assertion)

		_, _, expires, err := federation.VerifyEndpointClientAssertion(assertion, testMarkIssuerID, m.rp.TrustAnchor().Keys, opts)
		require.NoError(t, err)

		assert.Equal(t, past.Add(time.Minute).Unix(), expires.Unix())
	})

	t.Run("ShouldSignWithAnyAlgorithmWhateverTheOptionsAccept", func(t *testing.T) {
		narrow := &federation.Options{Clock: opts.Clock, Algorithms: []jose.SignatureAlgorithm{jose.PS512}}

		compact, err := federation.SignJWKS(t.Context(), m.tmi.Signer(), testMarkIssuerID, keys, 0, narrow)
		require.NoError(t, err)

		issued(t, compact)
	})
}

func TestFederationEntityMetadataNames(t *testing.T) {
	names := []string{
		federation.MetadataFetchEndpoint, federation.MetadataListEndpoint, federation.MetadataResolveEndpoint, federation.MetadataTrustMarkStatusEndpoint,
		federation.MetadataTrustMarkListEndpoint, federation.MetadataTrustMarkEndpoint, federation.MetadataHistoricalKeysEndpoint,
		federation.MetadataEndpointAuthSigningAlgValuesSupported, federation.MetadataFetchEndpoint + federation.MetadataAuthMethodsSuffix,
		federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT,
	}

	assert.Equal(t, []string{
		"federation_fetch_endpoint", "federation_list_endpoint", "federation_resolve_endpoint", "federation_trust_mark_status_endpoint",
		"federation_trust_mark_list_endpoint", "federation_trust_mark_endpoint", "federation_historical_keys_endpoint",
		"endpoint_auth_signing_alg_values_supported", "federation_fetch_endpoint_auth_methods",
		"none", "private_key_jwt",
	}, names)

	s := testNewSimple(t)

	chain, err := federation.ValidateTrustChain(s.rp.Chain(testAnchorID), []federation.TrustAnchor{s.ta.TrustAnchor()}, s.f.Options())
	require.NoError(t, err)

	last := chain.Statements[len(chain.Statements)-1]

	assert.Equal(t, testAnchorID+federationtest.FetchPath, last.Metadata[federation.EntityTypeFederationEntity][federation.MetadataFetchEndpoint])
}
