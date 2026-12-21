// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
)

func TestIssue(t *testing.T) {
	pki := newTestPKI(t)
	provider := pki.provider()

	issued, err := Issue(t.Context(), provider, &Credential{
		Type:        testVCT,
		AlsoKnownAs: []string{testVCTGeneral},
		Claims:      map[string]any{"iss": testIssuer, "given_name": "Arthur", "family_name": "Dent"},
		Disclosable: []claimspath.Pointer{{claimspath.Key("given_name")}},
		HolderKey:   pki.holderJWK(),
	})

	require.NoError(t, err)

	header := decodeTestSegment(t, issued.IssuerSignedJWT, 0)
	payload := decodeTestSegment(t, issued.IssuerSignedJWT, 1)

	assert.Equal(t, MediaType, header["typ"])
	assert.Equal(t, "ES256", header["alg"])
	assert.Equal(t, encodeTestChain(pki.leaf, pki.intermediate), header["x5c"])
	assert.Equal(t, testVCT, payload[ClaimVCT])
	assert.Equal(t, []any{testVCTGeneral}, payload[ClaimAKAVCTs])
	assert.Equal(t, testIssuer, payload["iss"])
	assert.Equal(t, "Dent", payload["family_name"])
	assert.NotContains(t, payload, "given_name")
	assert.Contains(t, payload, sdjwt.ClaimSD)
	assert.Len(t, issued.Disclosures, 1)
	assert.Equal(t, "given_name", issued.Disclosures[0].Name)
	assert.Equal(t, []string{testVCT}, provider.requests)

	jwk := payload["cnf"].(map[string]any)["jwk"].(map[string]any)

	assert.Equal(t, "EC", jwk["kty"])
	assert.Equal(t, "P-256", jwk["crv"])
	assert.NotContains(t, jwk, "d")
}

func TestIssueWithoutDisclosable(t *testing.T) {
	pki := newTestPKI(t)

	issued, err := Issue(t.Context(), pki.provider(), &Credential{
		Type:   testVCT,
		Claims: map[string]any{"given_name": "Arthur"},
	})

	require.NoError(t, err)

	payload := decodeTestSegment(t, issued.IssuerSignedJWT, 1)

	assert.Equal(t, map[string]any{ClaimVCT: testVCT, "given_name": "Arthur"}, payload)
	assert.Empty(t, issued.Disclosures)
	assert.Equal(t, issued.IssuerSignedJWT+"~", issued.String())
}

func TestIssueErrors(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name     string
		setup    func(credential *Credential, provider *testKeyProvider)
		nil      bool
		expected error
	}{
		{"ShouldFailNilCredential", nil, true, sdjwt.ErrMalformed},
		{"ShouldFailEmptyType", func(c *Credential, _ *testKeyProvider) { c.Type = "" }, false, ErrMissingVCT},
		{"ShouldFailEmptyAlsoKnownAs", func(c *Credential, _ *testKeyProvider) { c.AlsoKnownAs = []string{} }, false, ErrInvalidAKAVCTs},
		{"ShouldFailAlsoKnownAsContainsType", func(c *Credential, _ *testKeyProvider) { c.AlsoKnownAs = []string{testVCTGeneral, testVCT} }, false, ErrInvalidAKAVCTs},
		{"ShouldFailAlsoKnownAsEmptyValue", func(c *Credential, _ *testKeyProvider) { c.AlsoKnownAs = []string{""} }, false, ErrInvalidAKAVCTs},
		{"ShouldFailDisclosableIss", func(c *Credential, _ *testKeyProvider) { c.Disclosable = []claimspath.Pointer{{claimspath.Key("iss")}} }, false, ErrDisclosedProtectedClaim},
		{"ShouldFailDisclosableExp", func(c *Credential, _ *testKeyProvider) { c.Disclosable = []claimspath.Pointer{{claimspath.Key("exp")}} }, false, ErrDisclosedProtectedClaim},
		{"ShouldFailDisclosableCNFJWK", func(c *Credential, _ *testKeyProvider) {
			c.Disclosable = []claimspath.Pointer{{claimspath.Key("cnf"), claimspath.Key("jwk")}}
		}, false, ErrDisclosedProtectedClaim},
		{"ShouldFailDisclosableStatus", func(c *Credential, _ *testKeyProvider) {
			c.Disclosable = []claimspath.Pointer{{claimspath.Key("status"), claimspath.Key("status_list")}}
		}, false, ErrDisclosedProtectedClaim},
		{"ShouldFailDisclosableVCT", func(c *Credential, _ *testKeyProvider) { c.Disclosable = []claimspath.Pointer{{claimspath.Key("vct")}} }, false, ErrDisclosedProtectedClaim},
		{"ShouldFailDisclosableMissing", func(c *Credential, _ *testKeyProvider) {
			c.Disclosable = []claimspath.Pointer{{claimspath.Key("missing")}}
		}, false, sdjwt.ErrNotSelectable},
		{"ShouldFailPrivateHolderKey", func(c *Credential, _ *testKeyProvider) { c.HolderKey = &jose.JSONWebKey{Key: pki.holder} }, false, ErrHolderBinding},
		{"ShouldFailInvalidHolderKey", func(c *Credential, _ *testKeyProvider) { c.HolderKey = &jose.JSONWebKey{} }, false, ErrHolderBinding},
		{"ShouldFailClaimsVCT", func(c *Credential, _ *testKeyProvider) { c.Claims[ClaimVCT] = testVCT }, false, ErrReservedClaim},
		{"ShouldFailClaimsAKAVCTs", func(c *Credential, _ *testKeyProvider) { c.Claims[ClaimAKAVCTs] = []any{1} }, false, ErrReservedClaim},
		{"ShouldFailClaimsCNF", func(c *Credential, _ *testKeyProvider) { c.Claims["cnf"] = map[string]any{} }, false, ErrReservedClaim},
		{"ShouldFailStatusWithoutStatusList", func(c *Credential, _ *testKeyProvider) { c.Claims[ClaimStatus] = map[string]any{"other": true} }, false, ErrStatus},
		{"ShouldFailStatusNotObject", func(c *Credential, _ *testKeyProvider) { c.Claims[ClaimStatus] = "revoked" }, false, ErrStatus},
		{"ShouldFailProviderError", func(_ *Credential, p *testKeyProvider) { p.err = errors.New("unavailable") }, false, ErrIssuerKey},
		{"ShouldFailProviderEmptyChain", func(_ *Credential, p *testKeyProvider) { p.chain = nil }, false, ErrIssuerKey},
		{"ShouldFailProviderNilKey", func(_ *Credential, p *testKeyProvider) { p.key = nil }, false, sdjwt.ErrSignature},
		{"ShouldFailProviderHMAC", func(_ *Credential, p *testKeyProvider) { p.alg = jose.HS256 }, false, sdjwt.ErrSignature},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := pki.provider()

			credential := &Credential{
				Type:      testVCT,
				Claims:    map[string]any{"iss": testIssuer, "exp": 4102444800, "given_name": "Arthur"},
				HolderKey: pki.holderJWK(),
			}

			if tc.setup != nil {
				tc.setup(credential, provider)
			}

			if tc.nil {
				credential = nil
			}

			actual, err := Issue(t.Context(), provider, credential)

			assert.ErrorIs(t, err, tc.expected)
			assert.Nil(t, actual)
		})
	}
}

func TestIssueStatusWithoutStatusList(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name     string
		allow    bool
		expected error
	}{
		{"ShouldFailWithoutOptOut", false, ErrStatus},
		{"ShouldIssueWithOptOut", true, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issued, err := Issue(t.Context(), pki.provider(), &Credential{
				Type:                   testVCT,
				Claims:                 map[string]any{ClaimStatus: map[string]any{"other": true}},
				AllowMissingStatusList: tc.allow,
			})

			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)
				assert.Nil(t, issued)

				return
			}

			require.NoError(t, err)

			payload := decodeTestSegment(t, issued.IssuerSignedJWT, 1)

			assert.Equal(t, map[string]any{"other": true}, payload[ClaimStatus])
		})
	}
}

func TestIssueIssuerKeyMismatch(t *testing.T) {
	pki := newTestPKI(t)

	provider := pki.provider()
	provider.key = pki.selfSignedKey

	issued, err := Issue(t.Context(), provider, &Credential{Type: testVCT})

	assert.ErrorIs(t, err, ErrIssuerKey)
	assert.Nil(t, issued)
}

func TestIssueNilLeaf(t *testing.T) {
	pki := newTestPKI(t)

	provider := pki.provider()
	provider.chain = []*x509.Certificate{nil}

	issued, err := Issue(t.Context(), provider, &Credential{Type: testVCT})

	assert.ErrorIs(t, err, ErrIssuerKey)
	assert.Nil(t, issued)
}

func TestIssueIssuerKeyForms(t *testing.T) {
	forms := []struct {
		name string
		alg  jose.SignatureAlgorithm
		make func(t *testing.T) (key any, signer crypto.Signer)
	}{
		{"ECDSASigner", jose.ES256, func(t *testing.T) (any, crypto.Signer) { k := newTestECDSA(t); return k, k }},
		{"Ed25519", jose.EdDSA, func(t *testing.T) (any, crypto.Signer) { k := newTestEd25519(t); return k, k }},
		{"RSA", jose.RS256, func(t *testing.T) (any, crypto.Signer) { k := newTestRSA(t); return k, k }},
		{"JWKPointer", jose.ES256, func(t *testing.T) (any, crypto.Signer) {
			k := newTestECDSA(t)

			return &jose.JSONWebKey{Key: k}, k
		}},
		{"JWKValue", jose.ES256, func(t *testing.T) (any, crypto.Signer) {
			k := newTestECDSA(t)

			return jose.JSONWebKey{Key: k}, k
		}},
		{"OpaqueSigner", jose.ES256, func(t *testing.T) (any, crypto.Signer) {
			k := newTestECDSA(t)

			return &testOpaqueSigner{key: k}, k
		}},
		{"JWKWrappedOpaqueSigner", jose.ES256, func(t *testing.T) (any, crypto.Signer) {
			k := newTestECDSA(t)

			return &jose.JSONWebKey{Key: &testOpaqueSigner{key: k}}, k
		}},
	}

	for _, form := range forms {
		for _, match := range []bool{true, false} {
			name := "ShouldIssue" + form.name

			if !match {
				name = "ShouldFailMismatch" + form.name
			}

			t.Run(name, func(t *testing.T) {
				key, signer := form.make(t)

				certKey := signer

				if !match {
					_, certKey = form.make(t)
				}

				provider := &testKeyProvider{key: key, alg: form.alg, chain: []*x509.Certificate{newTestSelfSigned(t, certKey)}}

				issued, err := Issue(t.Context(), provider, &Credential{Type: testVCT, AllowSelfSignedChain: true})

				if match {
					require.NoError(t, err)
					assert.NotNil(t, issued)

					return
				}

				assert.ErrorIs(t, err, ErrIssuerKey)
				assert.Nil(t, issued)
			})
		}
	}
}

func TestIssueIssuerKeyNil(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name  string
		key   any
		chain []*x509.Certificate
	}{
		{"ShouldFailNilJWK", (*jose.JSONWebKey)(nil), []*x509.Certificate{pki.leaf}},
		{"ShouldFailNilECDSA", (*ecdsa.PrivateKey)(nil), []*x509.Certificate{pki.leaf}},
		{"ShouldFailNilRSA", (*rsa.PrivateKey)(nil), []*x509.Certificate{pki.leaf}},
		{"ShouldFailNilChainMember", pki.leafKey, []*x509.Certificate{pki.leaf, nil}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &testKeyProvider{key: tc.key, alg: jose.ES256, chain: tc.chain}

			issued, err := Issue(t.Context(), provider, &Credential{Type: testVCT})

			assert.ErrorIs(t, err, ErrIssuerKey)
			assert.Nil(t, issued)
		})
	}
}

func TestIssueNilProvider(t *testing.T) {
	actual, err := Issue(t.Context(), nil, &Credential{Type: testVCT})

	assert.ErrorIs(t, err, ErrIssuerKey)
	assert.Nil(t, actual)
}

func TestIssueDoesNotMutateClaims(t *testing.T) {
	pki := newTestPKI(t)

	claims := map[string]any{"given_name": "Arthur"}

	_, err := Issue(t.Context(), pki.provider(), &Credential{Type: testVCT, Claims: claims, HolderKey: pki.holderJWK()})

	require.NoError(t, err)
	assert.Equal(t, map[string]any{"given_name": "Arthur"}, claims)
}

func TestIssueCertificateChain(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name     string
		key      any
		chain    []*x509.Certificate
		allow    bool
		at       time.Time
		expected error
	}{
		{"ShouldIssueLeafAndIntermediate", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate}, false, time.Time{}, nil},
		{"ShouldFailSelfSignedLeaf", pki.selfSignedKey, []*x509.Certificate{pki.selfSigned}, false, time.Time{}, ErrIssuerKey},
		{"ShouldFailRootInChain", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, false, time.Time{}, ErrIssuerKey},
		{"ShouldIssueSelfSignedLeafWithOptOut", pki.selfSignedKey, []*x509.Certificate{pki.selfSigned}, true, time.Time{}, nil},
		{"ShouldIssueRootInChainWithOptOut", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, true, time.Time{}, nil},
		{"ShouldIssueAtNotBefore", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate}, false, pki.leaf.NotBefore, nil},
		{"ShouldIssueAtNotAfter", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate}, false, pki.leaf.NotAfter, nil},
		{"ShouldFailLeafNotYetValid", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate}, false, pki.leaf.NotBefore.Add(-time.Second), ErrIssuerKey},
		{"ShouldFailLeafExpired", pki.leafKey, []*x509.Certificate{pki.leaf, pki.intermediate}, false, pki.leaf.NotAfter.Add(time.Second), ErrIssuerKey},
		{"ShouldFailLeafExpiredWithOptOut", pki.selfSignedKey, []*x509.Certificate{pki.selfSigned}, true, pki.selfSigned.NotAfter.Add(time.Second), ErrIssuerKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			credential := &Credential{Type: testVCT, AllowSelfSignedChain: tc.allow}

			if !tc.at.IsZero() {
				credential.Clock = testClock{now: tc.at}
			}

			issued, err := Issue(t.Context(), &testKeyProvider{key: tc.key, alg: jose.ES256, chain: tc.chain}, credential)

			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)
				assert.Nil(t, issued)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, encodeTestChain(tc.chain...), decodeTestSegment(t, issued.IssuerSignedJWT, 0)["x5c"])
		})
	}
}

type testOpaqueSigner struct {
	key *ecdsa.PrivateKey
}

func (s *testOpaqueSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: s.key.Public()}
}

func (s *testOpaqueSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.ES256}
}

func (s *testOpaqueSigner) SignPayload(payload []byte, _ jose.SignatureAlgorithm) ([]byte, error) {
	digest := sha256.Sum256(payload)

	r, ss, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, err
	}

	signature := make([]byte, 64)

	r.FillBytes(signature[:32])
	ss.FillBytes(signature[32:])

	return signature, nil
}

func newTestECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newTestEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	return key
}

func newTestRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key
}

func newTestSelfSigned(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}
