// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

// Verifier verifies SD-JWT VCs.
type Verifier struct {
	// Anchors supplies the trust anchors for the x5c mechanism.
	Anchors x5c.TrustAnchorProvider

	// Resolver resolves the Issuer key when Policy.UseResolver selects it.
	Resolver IssuerKeyResolver

	// Binder optionally binds the Issuer identity, such as iss to the end-entity certificate.
	Binder IssuerBinder

	// Revocation optionally checks the x5c chain for revocation, after the Issuer signature verifies.
	Revocation x5c.RevocationChecker

	// Status checks the Status List entry a credential references, after every other check passes. A credential that
	// references a Status List is rejected while it is nil unless Policy.AllowUncheckedStatus. Token Status List
	// Section 8.3.
	Status statuslist.Checker

	// Policy is the verifier policy.
	Policy Policy

	// Clock supplies the current time. Nil uses the system time.
	Clock clock.Clock
}

// VerifiedCredential is a verified SD-JWT VC.
type VerifiedCredential struct {
	// Issuer is the Issuer as determined by the key discovery and validation mechanism.
	Issuer *IssuerIdentity

	// Type is the vct value.
	Type string

	// AlsoKnownAs is the aka_vcts value.
	AlsoKnownAs []string

	// Payload is the Processed SD-JWT Payload.
	Payload map[string]any

	// Status is the status claim. Section 2.2.2.3.
	Status map[string]any

	// StatusChecked reports whether the Status List entry was determined and accepted.
	StatusChecked bool

	// StatusValue is the Status List entry value when StatusChecked is set. Token Status List Section 7.
	StatusValue uint8

	// HolderKey is the cnf key that verified the Key Binding JWT.
	HolderKey *jose.JSONWebKey

	// KeyBinding is the Key Binding JWT claims.
	KeyBinding map[string]any

	// Disclosures are the presented Disclosures, each with the claims path where it was inserted into Payload. RFC 9901
	// Section 7.1.
	Disclosures []*sdjwt.Disclosure
}

// IsType reports whether the credential is of the type vct, through its vct or aka_vcts claim. Section 2.2.2.2.
func (c *VerifiedCredential) IsType(vct string) bool {
	return vct != "" && (c.Type == vct || slices.Contains(c.AlsoKnownAs, vct))
}

// Verify verifies and processes an SD-JWT VC presentation. A nil kb expects an SD-JWT without Key Binding; otherwise
// the Key Binding JWT is required and verified with the cnf key. Section 2.4 and RFC 9901 Section 7.
func (v *Verifier) Verify(ctx context.Context, presentation string, kb *sdjwt.KeyBindingPolicy) (credential *VerifiedCredential, err error) {
	if v == nil {
		return nil, fmt.Errorf("%w: no verifier", ErrIssuerKey)
	}

	var (
		identity   *IssuerIdentity
		resolveErr error
	)

	opts := &sdjwt.VerifyOptions{
		SignatureAlgorithms: v.Policy.SignatureAlgorithms,
		HashAlgorithms:      v.Policy.HashAlgorithms,
		IssuerKey: func(ctx context.Context, header, payload map[string]any) (any, error) {
			if identity, resolveErr = v.resolve(ctx, header, payload); resolveErr != nil {
				return nil, resolveErr
			}

			return identity.Key, nil
		},
		RequiredClaims: v.Policy.RequiredClaims,
		Audience:       v.Policy.Audience,
		Clock:          v.Clock,
		ClockSkew:      v.Policy.ClockSkew,
	}

	// Section 2.4: the cnf claim must be used to verify the Key Binding JWT.
	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The key of the holder is always the one the issuer signed in
	// 'cnf', whatever the policy of the caller has.
	if kb != nil {
		policy := *kb
		policy.HolderKey = sdjwt.HolderKeyFromConfirmation
		opts.KeyBinding = &policy
	}

	verified, err := sdjwt.Verify(ctx, presentation, opts)
	if err != nil {
		if resolveErr != nil {
			return nil, resolveErr
		}

		return nil, err
	}

	// The chain is checked for revocation only once its leaf key has verified the Issuer-signed JWT.
	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. A revoked certificate is refused when Revocation is set,
	// which is not the default.
	if v.Revocation != nil && identity.Mechanism == MechanismX5C {
		if err = v.Revocation.CheckRevocation(ctx, identity.Chain); err != nil {
			return nil, fmt.Errorf("%w: %w: %w", ErrIssuerKey, x5c.ErrRevoked, err)
		}
	}

	if credential, err = v.credential(verified, identity); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.3: Keys come from a source trusted for the issuer. The identity is bound to the 'iss' claim when
	// Binder is set, which is not the default. The issuer is otherwise the subject of the certificate.
	if v.Binder != nil {
		if err = v.Binder.BindIssuer(ctx, identity, credential.Payload); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrIssuerBinding, err)
		}
	}

	// Token Status List Section 8.3: the status is evaluated only once the token is otherwise valid.
	// ASVS v5.0.0-2.2.1, v5.0.0-16.5.3: Fail closed. A credential which is revoked or suspended is refused, and so is
	// one whose status is not known unless the policy permits it.
	if credential.StatusValue, credential.StatusChecked, err = v.checkStatus(ctx, credential.Status); err != nil {
		return nil, err
	}

	return credential, nil
}

// checkStatus evaluates the Status List entry the status claim references. Token Status List Section 8.3.
func (v *Verifier) checkStatus(ctx context.Context, status map[string]any) (value uint8, checked bool, err error) {
	return CheckStatus(ctx, v.Status, status, v.Policy)
}

// CheckStatus evaluates the Status List entry the status claim of a credential references with checker under the
// status options of policy, as Verifier.Verify does as its last step. A caller that verifies with a nil
// Verifier.Status and Policy.AllowUncheckedStatus calls it once its own checks of the credential pass. The errors
// wrap ErrStatusUnchecked, ErrStatusUnresolved, ErrStatusNotAccepted or ErrStatus. Token Status List Section 8.3.
func CheckStatus(ctx context.Context, checker statuslist.Checker, status map[string]any, policy Policy) (value uint8, checked bool, err error) {
	if value, checked, err = statuslist.Check(ctx, checker, status, policy.AllowUncheckedStatus, policy.AllowUnresolvedStatus, policy.AcceptedStatuses); err == nil {
		return value, checked, nil
	}

	switch {
	case errors.Is(err, statuslist.ErrUnchecked):
		return 0, false, fmt.Errorf("%w: %w", ErrStatusUnchecked, err)
	case errors.Is(err, statuslist.ErrUnresolved):
		return 0, false, fmt.Errorf("%w: %w", ErrStatusUnresolved, err)
	case errors.Is(err, statuslist.ErrNotAccepted):
		return 0, false, fmt.Errorf("%w: %w", ErrStatusNotAccepted, err)
	default:
		return 0, false, fmt.Errorf("%w: %w", ErrStatus, err)
	}
}

// resolve determines and validates the Issuer key with the mechanism the policy selects. Section 2.5 and Section 7.3.
func (v *Verifier) resolve(ctx context.Context, header, payload map[string]any) (identity *IssuerIdentity, err error) {
	// Section 2.2.1.
	// ASVS v5.0.0-9.2.2: The type of a token is checked. Only 'dc+sd-jwt' is a credential.
	if !jwt.IsTokenType(header[headerType], MediaType) {
		return nil, fmt.Errorf("%w: %v", ErrType, header[headerType])
	}

	if v.Policy.UseResolver != nil && v.Policy.UseResolver(header, payload) {
		// ASVS v5.0.0-16.5.3: Fail closed. A policy which selects a resolver that does not exist is an error.
		if v.Resolver == nil {
			return nil, fmt.Errorf("%w: the policy selects a resolver and none is configured", ErrIssuerKey)
		}

		if identity, err = v.Resolver.ResolveIssuerKey(ctx, header, payload); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrIssuerKey, err)
		}

		// ASVS v5.0.0-16.5.3: Fail closed. A resolver which returns no key is an error.
		if identity == nil || identity.Key == nil {
			return nil, fmt.Errorf("%w: the resolver returned no key", ErrIssuerKey)
		}

		resolved := *identity
		resolved.ClaimedIssuer = ""

		return &resolved, nil
	}

	chain, err := x5c.ChainFromHeader(header)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIssuerKey, err)
	}

	vct, _ := payload[ClaimVCT].(string)

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The key in the 'x5c' header is only used when its chain ends
	// at a trust anchor for credential issuers.
	result, err := x5c.Verify(ctx, chain, &x5c.Policy{
		Anchors:             v.Anchors,
		Purpose:             x5c.PurposeCredentialIssuer,
		CredentialType:      vct,
		KeyUsages:           v.Policy.KeyUsages,
		Clock:               v.Clock,
		AllowAnchorInChain:  v.Policy.AllowAnchorInChain,
		AllowSelfSignedLeaf: v.Policy.AllowSelfSignedLeaf,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIssuerKey, err)
	}

	return &IssuerIdentity{Mechanism: MechanismX5C, Certificate: result.Leaf, Chain: result.Chain, Key: result.Leaf.PublicKey}, nil
}

// credential applies the SD-JWT VC claim rules to the processed payload. Section 2.2.2 and HAIP Section 6.1.
func (v *Verifier) credential(verified *sdjwt.Verified, identity *IssuerIdentity) (credential *VerifiedCredential, err error) {
	// Section 2.2.2.3.
	for _, disclosure := range verified.Disclosures {
		// ASVS v5.0.0-9.2.1: The validity period can be verified. A claim such as 'exp', 'vct' or 'status' which was
		// withheld by a disclosure is refused.
		if err = checkDisclosable(disclosure.Path); err != nil {
			return nil, err
		}
	}

	payload := verified.Payload

	credential = &VerifiedCredential{
		Issuer:      identity,
		Payload:     payload,
		HolderKey:   verified.HolderKey,
		KeyBinding:  verified.KeyBinding,
		Disclosures: verified.Disclosures,
	}

	var ok bool

	// ASVS v5.0.0-9.2.2: The type of a credential is known. One without a 'vct' is refused.
	if credential.Type, ok = payload[ClaimVCT].(string); !ok || credential.Type == "" {
		return nil, ErrMissingVCT
	}

	if raw, ok := payload[ClaimAKAVCTs]; ok {
		if err = validateAlsoKnownAs(raw, credential.Type); err != nil {
			return nil, err
		}

		for _, value := range raw.([]any) {
			credential.AlsoKnownAs = append(credential.AlsoKnownAs, value.(string))
		}
	}

	if raw, ok := payload[ClaimStatus]; ok {
		if err = validateStatus(raw, v.Policy.AllowMissingStatusList); err != nil {
			return nil, err
		}

		credential.Status = raw.(map[string]any)
	}

	if raw, ok := payload[claimIssuer]; ok {
		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The issuer is a string.
		if identity.ClaimedIssuer, ok = raw.(string); !ok {
			return nil, fmt.Errorf("%w: iss is not a string", sdjwt.ErrClaimsInvalid)
		}
	}

	return credential, nil
}
