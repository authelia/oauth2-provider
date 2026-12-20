// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
)

func TestClientIdentity_ClientID_X509Hash(t *testing.T) {
	pki := newTestPKI(t)
	digest := sha256.Sum256(pki.Leaf.Raw)

	testCases := []struct {
		name     string
		identity *openid4vp.ClientIdentity
		expected string
	}{
		{"ShouldHashLeaf", pki.Identity(openid4vp.PrefixX509Hash), "x509_hash:" + base64.RawURLEncoding.EncodeToString(digest[:])},
		{"ShouldRejectEmptyChain", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash}, ""},
		{"ShouldRejectNilLeaf", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Chain: []*x509.Certificate{nil}}, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clientID, err := tc.identity.ClientID("https://rp.example/vp/response")

			if tc.expected == "" {
				assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
				assert.Empty(t, clientID)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expected, clientID)
				assert.True(t, tc.identity.Signed())
			}
		})
	}
}

func TestClientIdentity_ClientID_X509SANDNS(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name        string
		dnsName     string
		responseURI string
		expected    string
	}{
		{"ShouldMatchSAN", "rp.example", "https://rp.example/vp/response", "x509_san_dns:rp.example"},
		{"ShouldIgnorePort", "rp.example", "https://rp.example:8443/vp/response", "x509_san_dns:rp.example"},
		{"ShouldRejectNameNotInSAN", "other.example", "https://other.example/vp/response", ""},
		{"ShouldRejectResponseHostMismatch", "rp.example", "https://api.rp.example/vp/response", ""},
		{"ShouldRejectEmptyName", "", "https://rp.example/vp/response", ""},
		{"ShouldRejectRelativeResponseURI", "rp.example", "/vp/response", ""},
		{"ShouldRejectUnparsableResponseURI", "rp.example", "https://rp.example/%zz", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			identity := pki.Identity(openid4vp.PrefixX509SANDNS)
			identity.DNSName = tc.dnsName

			clientID, err := identity.ClientID(tc.responseURI)

			if tc.expected == "" {
				require.ErrorIs(t, err, openid4vp.ErrClientIdentity)
				assert.Empty(t, clientID)
				assert.NotContains(t, err.Error(), "example")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, clientID)
			assert.True(t, identity.Signed())
		})
	}
}

func TestClientIdentity_ClientID_RedirectURI(t *testing.T) {
	testCases := []struct {
		name        string
		responseURI string
		expected    string
	}{
		{"ShouldUseResponseURI", "https://rp.example/vp/response", "redirect_uri:https://rp.example/vp/response"},
		{"ShouldRejectRelativeResponseURI", "/vp/response", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			identity := &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixRedirectURI}

			clientID, err := identity.ClientID(tc.responseURI)

			if tc.expected == "" {
				assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
				assert.Empty(t, clientID)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expected, clientID)
				assert.False(t, identity.Signed())
			}
		})
	}
}

func TestClientIdentity_ClientID_Invalid(t *testing.T) {
	testCases := []struct {
		name     string
		identity *openid4vp.ClientIdentity
	}{
		{"ShouldRejectNilIdentity", nil},
		{"ShouldRejectDecentralizedIdentifier", &openid4vp.ClientIdentity{Prefix: "did"}},
		{"ShouldRejectOrigin", &openid4vp.ClientIdentity{Prefix: "origin"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clientID, err := tc.identity.ClientID("https://rp.example/vp/response")

			assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
			assert.Empty(t, clientID)
		})
	}
}

func TestClientIdentity_Validate(t *testing.T) {
	pki := newTestPKI(t)

	leafOfRoot := newTestCertificate(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, pki.Root, pki.RootKey)
	selfSigned := newTestCertificate(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, nil, nil)

	uncheckableLeaf := *selfSigned
	uncheckableLeaf.SignatureAlgorithm = x509.MD5WithRSA

	uncheckableRoot := *pki.Root
	uncheckableRoot.SignatureAlgorithm = x509.MD5WithRSA

	subKey := newTestKey(t)
	sub := newTestCertificate(t, subKey, testCertificate{Name: "Sub", CA: true, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, pki.Intermediate, pki.IntermediateKey)
	leafOfSub := newTestCertificate(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, sub, subKey)

	impostor := newTestCertificate(t, newTestKey(t), testCertificate{Name: "Intermediate", CA: true, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, pki.Root, pki.RootKey)

	expired := pki.NewLeaf(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-48 * time.Hour), NotAfter: testNow.Add(-time.Second)})
	future := pki.NewLeaf(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(time.Second), NotAfter: testNow.Add(48 * time.Hour)})

	noDigitalSignature := pki.NewLeaf(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment})
	noKeyUsage := pki.NewLeaf(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour), OmitKeyUsage: true})

	expiredIntermediateKey := newTestKey(t)
	expiredIntermediate := newTestCertificate(t, expiredIntermediateKey, testCertificate{Name: "Expired Intermediate", CA: true, NotBefore: testNow.Add(-72 * time.Hour), NotAfter: testNow.Add(-time.Second)}, pki.Root, pki.RootKey)
	leafOfExpired := newTestCertificate(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, expiredIntermediate, expiredIntermediateKey)

	futureIntermediateKey := newTestKey(t)
	futureIntermediate := newTestCertificate(t, futureIntermediateKey, testCertificate{Name: "Future Intermediate", CA: true, NotBefore: testNow.Add(time.Second), NotAfter: testNow.Add(72 * time.Hour)}, pki.Root, pki.RootKey)
	leafOfFuture := newTestCertificate(t, pki.LeafKey, testCertificate{Name: "Verifier", NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}, futureIntermediate, futureIntermediateKey)

	testCases := []struct {
		name     string
		identity *openid4vp.ClientIdentity
		valid    bool
	}{
		{"ShouldPassLeafWithoutKeyUsage", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{noKeyUsage, pki.Intermediate}}, true},
		{"ShouldRejectLeafWithoutDigitalSignature", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{noDigitalSignature, pki.Intermediate}}, false},
		{"ShouldRejectExpiredIntermediate", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfExpired, expiredIntermediate}}, false},
		{"ShouldRejectIntermediateNotYetValid", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfFuture, futureIntermediate}}, false},
		{"ShouldPassLeafAndIntermediate", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: pki.Chain()}, true},
		{"ShouldPassLeafOnly", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{pki.Leaf}}, true},
		{"ShouldPassThreeLevels", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfSub, sub, pki.Intermediate}}, true},
		{"ShouldPassSANDNS", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509SANDNS, Key: newTestJWK(pki.LeafKey), Chain: pki.Chain(), DNSName: "rp.example"}, true},
		{"ShouldPassRedirectURIWithoutKey", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixRedirectURI}, true},
		{"ShouldRejectNilIdentity", nil, false},
		{"ShouldRejectNilKey", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Chain: pki.Chain()}, false},
		{"ShouldRejectNilKeyMaterial", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(nil), Chain: pki.Chain()}, false},
		{"ShouldRejectPublicKey", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: &jose.JSONWebKey{Key: pki.LeafKey.Public(), Algorithm: string(jose.ES256)}, Chain: pki.Chain()}, false},
		{"ShouldRejectSymmetricKey", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: &jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), Algorithm: string(jose.HS256)}, Chain: pki.Chain()}, false},
		{"ShouldRejectKeyMismatch", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509SANDNS, Key: newTestJWK(newTestKey(t)), Chain: pki.Chain(), DNSName: "rp.example"}, false},
		{"ShouldRejectEmptyChain", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey)}, false},
		{"ShouldRejectSelfSignedLeaf", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{selfSigned}}, false},
		{"ShouldRejectUncheckableSelfIssuedLeaf", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{&uncheckableLeaf}}, false},
		{"ShouldRejectUncheckableSelfIssuedAnchorInChain", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfRoot, &uncheckableRoot}}, false},
		{"ShouldRejectTrustAnchorInChain", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfRoot, pki.Root}}, false},
		{"ShouldRejectChainOutOfOrder", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{leafOfSub, pki.Intermediate, sub}}, false},
		{"ShouldRejectIssuerSignatureMismatch", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{pki.Leaf, impostor}}, false},
		{"ShouldRejectNilLeaf", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{nil, pki.Intermediate}}, false},
		{"ShouldRejectNilCertificateInChain", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{pki.Leaf, nil}}, false},
		{"ShouldRejectExpiredLeaf", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{expired, pki.Intermediate}}, false},
		{"ShouldRejectLeafNotYetValid", &openid4vp.ClientIdentity{Prefix: openid4vp.PrefixX509Hash, Key: newTestJWK(pki.LeafKey), Chain: []*x509.Certificate{future, pki.Intermediate}}, false},
		{"ShouldRejectUnknownPrefix", &openid4vp.ClientIdentity{Prefix: "did", Key: newTestJWK(pki.LeafKey), Chain: pki.Chain()}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.identity.ValidateForTest(testNow)

			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
			}
		})
	}
}

func TestClientIDPrefix(t *testing.T) {
	assert.Equal(t, openid4vp.ClientIDPrefix("x509_hash"), openid4vp.PrefixX509Hash)
	assert.Equal(t, openid4vp.ClientIDPrefix("x509_san_dns"), openid4vp.PrefixX509SANDNS)
	assert.Equal(t, openid4vp.ClientIDPrefix("redirect_uri"), openid4vp.PrefixRedirectURI)
}
