// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatch_AKI(t *testing.T) {
	anchor, intermediate, leaf := testChain(t)

	leafAKI := base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId)
	intermediateAKI := base64.RawURLEncoding.EncodeToString(intermediate.AuthorityKeyId)
	other := base64.RawURLEncoding.EncodeToString([]byte("other key identifier"))
	errMatcher := errors.New("matcher failed")

	testCases := []struct {
		name         string
		authorities  []TrustedAuthoritiesQuery
		certificates []*x509.Certificate
		matchers     map[string]AuthorityMatcher
		err          error
		wrapped      error
	}{
		{"ShouldMatchLeafAKI", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, []*x509.Certificate{leaf}, nil, nil, nil},
		{"ShouldMatchIntermediateAKI", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{intermediateAKI}}}, []*x509.Certificate{leaf, intermediate}, nil, nil, nil},
		{"ShouldFailIntermediateAKIWithoutIntermediate", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{intermediateAKI}}}, []*x509.Certificate{leaf}, nil, ErrAuthorityMismatch, nil},
		{"ShouldFailOtherBytes", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{other}}}, []*x509.Certificate{leaf, intermediate}, nil, ErrAuthorityMismatch, nil},
		{"ShouldMatchSecondValue", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{other, leafAKI}}}, []*x509.Certificate{leaf}, nil, nil, nil},
		{"ShouldMatchSecondEntry", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{other}}, {Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, []*x509.Certificate{leaf}, nil, nil, nil},
		{"ShouldFailNoCertificates", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, nil, nil, ErrAuthorityMismatch, nil},
		{"ShouldFailSelfSignedAnchorOnly", []TrustedAuthoritiesQuery{{Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, []*x509.Certificate{anchor}, nil, ErrAuthorityMismatch, nil},
		{"ShouldFailUnsupportedTypeWithoutMatcher", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}}, []*x509.Certificate{leaf}, nil, ErrAuthorityMismatch, nil},
		{"ShouldMatchApplicationMatcher", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}}, []*x509.Certificate{leaf}, map[string]AuthorityMatcher{"etsi_tl": &testAuthorityMatcher{matched: true}}, nil, nil},
		{"ShouldFailApplicationMatcherFalse", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}}, []*x509.Certificate{leaf}, map[string]AuthorityMatcher{"etsi_tl": &testAuthorityMatcher{}}, ErrAuthorityMismatch, nil},
		{"ShouldFailApplicationMatcherError", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}}, []*x509.Certificate{leaf}, map[string]AuthorityMatcher{"etsi_tl": &testAuthorityMatcher{err: errMatcher}}, ErrAuthorityMismatch, errMatcher},
		{"ShouldMatchAfterMatcherError", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}, {Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, []*x509.Certificate{leaf}, map[string]AuthorityMatcher{"etsi_tl": &testAuthorityMatcher{err: errMatcher}}, nil, nil},
		{"ShouldMatchAfterUnsupportedType", []TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example.com"}}, {Type: AuthorityTypeAKI, Values: []string{leafAKI}}}, []*x509.Certificate{leaf}, nil, nil, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			query := &CredentialQuery{ID: "pid", Format: FormatSDJWTVC, Meta: map[string]any{MetaVCTValues: []any{testVCT}}, TrustedAuthorities: tc.authorities}
			credential := &Credential{Format: FormatSDJWTVC, Types: []string{testVCT}, Certificates: tc.certificates, HolderBound: true}

			actual, err := query.Match(context.Background(), credential, &MatchOptions{Authorities: tc.matchers})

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

func TestAKIMatcher(t *testing.T) {
	_, _, leaf := testChain(t)

	leafAKI := base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId)
	matcher := &akiMatcher{}

	matched, err := matcher.MatchAuthority(context.Background(), []string{"not base64url!", leafAKI}, &Credential{Certificates: []*x509.Certificate{nil, {}, leaf}})
	matchedEmpty, errEmpty := matcher.MatchAuthority(context.Background(), []string{""}, &Credential{Certificates: []*x509.Certificate{{}}})
	matchedNil, errNil := matcher.MatchAuthority(context.Background(), []string{leafAKI}, nil)

	require.NoError(t, err)
	assert.True(t, matched)
	require.NoError(t, errEmpty)
	assert.False(t, matchedEmpty)
	require.NoError(t, errNil)
	assert.False(t, matchedNil)
}

func testChain(t *testing.T) (anchor, intermediate, leaf *x509.Certificate) {
	t.Helper()

	anchorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	intermediateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	anchor = testCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "anchor"}, NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, &anchorKey.PublicKey, anchorKey)
	intermediate = testCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "intermediate"}, NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, anchor, &intermediateKey.PublicKey, anchorKey)
	leaf = testCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: now, NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, intermediate, &leafKey.PublicKey, intermediateKey)

	require.NotEmpty(t, intermediate.AuthorityKeyId)
	require.NotEmpty(t, leaf.AuthorityKeyId)
	require.Empty(t, anchor.AuthorityKeyId)

	return anchor, intermediate, leaf
}

func testCertificate(t *testing.T, template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()

	if parent == nil {
		parent = template
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

type testAuthorityMatcher struct {
	matched bool
	err     error
}

func (m *testAuthorityMatcher) MatchAuthority(_ context.Context, _ []string, _ *Credential) (bool, error) {
	return m.matched, m.err
}
