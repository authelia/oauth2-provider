// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerify(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name     string
		chain    []*x509.Certificate
		policy   *Policy
		expected []*x509.Certificate
		err      error
	}{
		{"ShouldPassChain", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}}, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, nil},
		{"ShouldPassWithUnusedAnchor", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.otherRoot, pki.root}}}, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, nil},
		{"ShouldPassExpiredLeafInsideValidity", []*x509.Certificate{pki.leafExpired, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}, Clock: testClock{now: pki.now.Add(-36 * time.Hour)}}, []*x509.Certificate{pki.leafExpired, pki.intermediate, pki.root}, nil},
		{"ShouldFailNoAnchors", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{}}, nil, ErrNoAnchors},
		{"ShouldFailNilProvider", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{}, nil, ErrNoAnchors},
		{"ShouldFailNilPolicy", []*x509.Certificate{pki.leaf, pki.intermediate}, nil, nil, ErrNoAnchors},
		{"ShouldFailProviderError", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{err: errors.New("boom")}}, nil, ErrNoAnchors},
		{"ShouldFailEmptyChain", nil, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}}, nil, ErrMissingChain},
		{"ShouldFailWrongAnchor", []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.otherRoot}}}, nil, ErrChainInvalid},
		{"ShouldFailExpiredLeaf", []*x509.Certificate{pki.leafExpired, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}, Clock: testClock{now: pki.now}}, nil, ErrChainInvalid},
		{"ShouldFailExpiredLeafRealClock", []*x509.Certificate{pki.leafExpired, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}}, nil, ErrChainInvalid},
		{"ShouldFailMissingIntermediate", []*x509.Certificate{pki.leaf}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}}, nil, ErrChainInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), tc.chain, tc.policy)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual.Chain)
			assert.Equal(t, tc.chain[0], actual.Leaf)
			assert.Equal(t, tc.expected[len(tc.expected)-1], actual.Anchor)
		})
	}
}

func TestVerifyOrder(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name  string
		chain []*x509.Certificate
	}{
		{"ShouldFailReversed", []*x509.Certificate{pki.intermediate, pki.leaf}},
		{"ShouldFailPadded", []*x509.Certificate{pki.leaf, pki.unrelated, pki.intermediate}},
		{"ShouldFailTrailingUnrelated", []*x509.Certificate{pki.leaf, pki.intermediate, pki.unrelated}},
		{"ShouldFailDuplicateIntermediate", []*x509.Certificate{pki.leaf, pki.intermediate, pki.intermediate}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), tc.chain, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}})

			assert.ErrorIs(t, err, ErrChainOrder)
			assert.Nil(t, actual)
		})
	}
}

func TestVerifyHAIP(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name     string
		chain    []*x509.Certificate
		anchors  []*x509.Certificate
		policy   Policy
		expected []*x509.Certificate
		err      error
	}{
		{"ShouldFailAnchorInChain", []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, []*x509.Certificate{pki.root}, Policy{}, nil, ErrAnchorInChain},
		{"ShouldPassAnchorInChainAllowed", []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, []*x509.Certificate{pki.root}, Policy{AllowAnchorInChain: true}, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, nil},
		{"ShouldFailIntermediateAnchorInChain", []*x509.Certificate{pki.leaf, pki.intermediate}, []*x509.Certificate{pki.intermediate}, Policy{}, nil, ErrAnchorInChain},
		{"ShouldPassIntermediateAnchorAllowed", []*x509.Certificate{pki.leaf, pki.intermediate}, []*x509.Certificate{pki.intermediate}, Policy{AllowAnchorInChain: true}, []*x509.Certificate{pki.leaf, pki.intermediate}, nil},
		{"ShouldFailSelfSignedLeaf", []*x509.Certificate{pki.selfSigned}, []*x509.Certificate{pki.selfSigned}, Policy{AllowAnchorInChain: true}, nil, ErrSelfSignedLeaf},
		{"ShouldFailSelfSignedLeafAnchorInChain", []*x509.Certificate{pki.selfSigned}, []*x509.Certificate{pki.selfSigned}, Policy{AllowSelfSignedLeaf: true}, nil, ErrAnchorInChain},
		{"ShouldPassSelfSignedLeafAllowed", []*x509.Certificate{pki.selfSigned}, []*x509.Certificate{pki.selfSigned}, Policy{AllowSelfSignedLeaf: true, AllowAnchorInChain: true}, []*x509.Certificate{pki.selfSigned}, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy := tc.policy
			policy.Anchors = &testAnchors{anchors: tc.anchors}

			actual, err := Verify(t.Context(), tc.chain, &policy)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual.Chain)
			assert.Equal(t, tc.expected[len(tc.expected)-1], actual.Anchor)
		})
	}
}

func TestVerifyKeyUsages(t *testing.T) {
	pki := newTestPKI(t)

	testCases := []struct {
		name   string
		leaf   *x509.Certificate
		usages []x509.ExtKeyUsage
		err    error
	}{
		{"ShouldPassCodeSigningAnyUsage", pki.leafCodeSigning, nil, nil},
		{"ShouldPassNoEKUAnyUsage", pki.leaf, nil, nil},
		{"ShouldPassCodeSigningRequired", pki.leafCodeSigning, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, nil},
		{"ShouldFailCodeSigningServerAuth", pki.leafCodeSigning, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ErrChainInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), []*x509.Certificate{tc.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}, KeyUsages: tc.usages})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.leaf, actual.Leaf)
		})
	}
}

func TestVerifyRevocation(t *testing.T) {
	pki := newTestPKI(t)

	revocation := &testRevocation{}

	actual, err := Verify(t.Context(), []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}, Revocation: revocation})

	require.NoError(t, err)
	require.Len(t, revocation.chains, 1)
	assert.Equal(t, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, revocation.chains[0])
	assert.Equal(t, revocation.chains[0], actual.Chain)

	revocation = &testRevocation{err: errors.New("revoked by test")}

	actual, err = Verify(t.Context(), []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.root}}, Revocation: revocation})

	assert.ErrorIs(t, err, ErrRevoked)
	assert.ErrorContains(t, err, "revoked by test")
	assert.Nil(t, actual)
}

func TestVerifyAnchorRequest(t *testing.T) {
	pki := newTestPKI(t)

	anchors := &testAnchors{anchors: []*x509.Certificate{pki.root}}

	_, err := Verify(t.Context(), []*x509.Certificate{pki.leaf, pki.intermediate}, &Policy{Anchors: anchors, Purpose: PurposeCredentialIssuer, CredentialType: "urn:example:pid"})

	require.NoError(t, err)
	require.Len(t, anchors.requests, 1)
	assert.Equal(t, &AnchorRequest{Purpose: PurposeCredentialIssuer, CredentialType: "urn:example:pid"}, anchors.requests[0])
	assert.Equal(t, Purpose("credential_issuer"), PurposeCredentialIssuer)
	assert.Equal(t, Purpose("status_list"), PurposeStatusList)
	assert.Equal(t, Purpose("key_attestation"), PurposeKeyAttestation)
	assert.Equal(t, Purpose("wallet_attestation"), PurposeWalletAttestation)
	assert.Equal(t, Purpose("verifier_client_id"), PurposeVerifierClientID)
}
