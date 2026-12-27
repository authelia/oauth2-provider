// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/oauth2/clock"
)

// Verify validates a certificate chain, the signing certificate first, against the trust anchors of the policy. The
// path must follow the chain in order and end at a trust anchor (RFC 7515 Section 4.1.6); a certificate is not a
// trust anchor by appearing in the chain (SD-JWT VC Section 2.5). Path validation is RFC 5280 Section 6.1 at the
// current time of the policy clock.
func Verify(ctx context.Context, chain []*x509.Certificate, policy *Policy) (result *Result, err error) {
	if len(chain) == 0 {
		return nil, ErrMissingChain
	}

	for _, certificate := range chain {
		if certificate == nil {
			return nil, ErrMalformedChain
		}
	}

	anchors, err := trustAnchors(ctx, policy)
	if err != nil {
		return nil, err
	}

	if err = restrict(chain, anchors, policy); err != nil {
		return nil, err
	}

	leaf := chain[0]

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The chain must be valid, at this time, up to a configured
	// trust anchor.
	candidates, err := leaf.Verify(verifyOptions(chain, anchors, policy))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChainInvalid, err)
	}

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The path must be the chain in its order and end at a
	// configured trust anchor.
	if result = ordered(chain, candidates, anchors); result == nil {
		return nil, ErrChainOrder
	}

	// RFC 5280 Section 4.2.1.3.
	// ASVS v5.0.0-9.1.3: Keys are used for their purpose. The certificate must permit digital signatures.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrKeyUsage
	}

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. A revoked certificate is refused when Revocation is set,
	// which is not the default.
	if policy.Revocation != nil {
		if err = policy.Revocation.CheckRevocation(ctx, result.Chain); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRevoked, err)
		}
	}

	return result, nil
}

// restrict applies the HAIP 1.0 Section 6.1.1 restrictions the policy does not allow.
func restrict(chain, anchors []*x509.Certificate, policy *Policy) (err error) {
	if !policy.AllowSelfSignedLeaf {
		var selfSigned bool

		if selfSigned, err = isSelfSigned(chain[0]); err != nil {
			return err
		}

		// ASVS v5.0.0-9.1.3: Trust comes from a configured anchor. A self-signed certificate is refused unless
		// AllowSelfSignedLeaf is set, which is not the default.
		if selfSigned {
			return ErrSelfSignedLeaf
		}
	}

	if !policy.AllowAnchorInChain && containsAny(chain, anchors) {
		return ErrAnchorInChain
	}

	return nil
}

func trustAnchors(ctx context.Context, policy *Policy) (anchors []*x509.Certificate, err error) {
	// ASVS v5.0.0-9.1.3, v5.0.0-16.5.3: Fail closed. Without trust anchors no certificate is trusted, and the roots of
	// the system are not used.
	if policy == nil || policy.Anchors == nil {
		return nil, ErrNoAnchors
	}

	if anchors, err = policy.Anchors.GetTrustAnchors(ctx, &AnchorRequest{Purpose: policy.Purpose, CredentialType: policy.CredentialType, Subject: policy.Subject}); err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrNoAnchors, ErrAnchorProvider, err)
	}

	// ASVS v5.0.0-9.1.3, v5.0.0-16.5.3: Fail closed. An empty list of trust anchors trusts no certificate, and the
	// roots of the system are not used.
	if len(anchors) == 0 {
		return nil, ErrNoAnchors
	}

	return anchors, nil
}

func verifyOptions(chain, anchors []*x509.Certificate, policy *Policy) x509.VerifyOptions {
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now(policy.Clock),
		KeyUsages:     policy.KeyUsages,
	}

	if len(opts.KeyUsages) == 0 {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. Only the configured anchors are roots, and the certificates a
	// token brings are only intermediates.
	for _, anchor := range anchors {
		opts.Roots.AddCert(anchor)
	}

	for _, intermediate := range chain[1:] {
		opts.Intermediates.AddCert(intermediate)
	}

	return opts
}

// ordered returns the first candidate path that is the chain in order followed by a trust anchor, or that is the
// chain itself ending at a trust anchor. RFC 7515 Section 4.1.6.
func ordered(chain []*x509.Certificate, candidates [][]*x509.Certificate, anchors []*x509.Certificate) *Result {
	for _, candidate := range candidates {
		if !hasPrefix(candidate, chain) {
			continue
		}

		switch len(candidate) {
		case len(chain) + 1:
			if contains(anchors, candidate[len(chain)]) {
				return &Result{Leaf: chain[0], Chain: candidate, Anchor: candidate[len(chain)]}
			}
		case len(chain):
			if contains(anchors, candidate[len(chain)-1]) {
				return &Result{Leaf: chain[0], Chain: candidate, Anchor: candidate[len(chain)-1]}
			}
		}
	}

	return nil
}

// isSelfSigned reports whether the certificate signature verifies under its own public key, whatever its basic
// constraints. A self-issued certificate whose signature algorithm cannot be checked gives ErrChainInvalid.
func isSelfSigned(certificate *x509.Certificate) (selfSigned bool, err error) {
	if err = certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature); err == nil {
		return true, nil
	}

	_, insecure := errors.AsType[x509.InsecureAlgorithmError](err)

	if bytes.Equal(certificate.RawSubject, certificate.RawIssuer) && (insecure || errors.Is(err, x509.ErrUnsupportedAlgorithm)) {
		return false, fmt.Errorf("%w: %w", ErrChainInvalid, err)
	}

	return false, nil
}

// IsSelfSigned reports whether the certificate signature verifies under its own public key, whatever its basic
// constraints. A self-issued certificate whose signature algorithm cannot be checked is reported as self-signed.
func IsSelfSigned(certificate *x509.Certificate) bool {
	selfSigned, err := isSelfSigned(certificate)

	return selfSigned || err != nil
}

func hasPrefix(candidate, chain []*x509.Certificate) bool {
	if len(candidate) < len(chain) {
		return false
	}

	for i, certificate := range chain {
		if !candidate[i].Equal(certificate) {
			return false
		}
	}

	return true
}

func contains(certificates []*x509.Certificate, certificate *x509.Certificate) bool {
	for _, c := range certificates {
		if c.Equal(certificate) {
			return true
		}
	}

	return false
}

func containsAny(chain, anchors []*x509.Certificate) bool {
	for _, certificate := range chain {
		if contains(anchors, certificate) {
			return true
		}
	}

	return false
}

func now(c clock.Clock) (t time.Time) {
	if c == nil {
		c = clock.Real{}
	}

	return c.Now()
}
