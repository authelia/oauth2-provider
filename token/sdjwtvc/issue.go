// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/x5c"
)

// Credential is an SD-JWT VC to issue.
type Credential struct {
	// Type is the vct value. Section 2.2.2.1.
	Type string

	// AlsoKnownAs is the aka_vcts value. Nil omits the claim. Section 2.2.2.2.
	AlsoKnownAs []string

	// Claims are the other claims. They must not carry vct, aka_vcts or cnf, which come from the other fields.
	Claims map[string]any

	// Disclosable selects the selectively disclosable claims. None of them may be in NonDisclosableClaims.
	Disclosable []claimspath.Pointer

	// HolderKey is the Holder public key conveyed as cnf.jwk. Nil issues a credential without Holder binding. HAIP
	// Section 6.1.
	HolderKey *jose.JSONWebKey

	// Decoys is the decoy digest policy.
	Decoys sdjwt.DecoyPolicy

	// AllowMissingStatusList permits a status claim without status_list. HAIP Section 6.1.
	AllowMissingStatusList bool

	// AllowSelfSignedChain permits a self-signed certificate in the x5c chain. HAIP Section 6.1.1.
	AllowSelfSignedChain bool

	// Clock supplies the time the leaf certificate must be valid at. Nil uses the system time.
	Clock clock.Clock
}

// Issue issues an SD-JWT VC signed with the key from keys and carrying its certificate chain in x5c. No certificate in
// the chain may be self-signed unless AllowSelfSignedChain is set, and the leaf must be within its validity period.
// HAIP Section 6.1.1.
func Issue(ctx context.Context, keys IssuerKeyProvider, credential *Credential) (issued *sdjwt.SDJWT, err error) {
	if credential == nil {
		return nil, fmt.Errorf("%w: no credential", sdjwt.ErrMalformed)
	}

	claims, err := credential.claims()
	if err != nil {
		return nil, err
	}

	if keys == nil {
		return nil, fmt.Errorf("%w: no issuer key provider", ErrIssuerKey)
	}

	key, alg, chain, err := keys.GetCredentialSigningKey(ctx, credential.Type)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIssuerKey, err)
	}

	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: no certificate chain", ErrIssuerKey)
	}

	if chain[0] == nil {
		return nil, fmt.Errorf("%w: nil leaf certificate", ErrIssuerKey)
	}

	// ASVS v5.0.0-9.1.3: Keys belong to the issuer. The signing key must match the certificate, unless its public key
	// cannot be derived.
	if err = checkIssuerKey(key, chain[0]); err != nil {
		return nil, err
	}

	encoded := make([]string, len(chain))

	for i, certificate := range chain {
		if certificate == nil {
			return nil, fmt.Errorf("%w: nil certificate in chain", ErrIssuerKey)
		}

		if !credential.AllowSelfSignedChain && x5c.IsSelfSigned(certificate) {
			return nil, fmt.Errorf("%w: self-signed certificate in chain", ErrIssuerKey)
		}

		encoded[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	c := credential.Clock
	if c == nil {
		c = clock.Real{}
	}

	// ASVS v5.0.0-9.1.3: Only a trusted key is used. The certificate of the issuer must be within its validity period.
	if at := c.Now(); at.Before(chain[0].NotBefore) || at.After(chain[0].NotAfter) {
		return nil, fmt.Errorf("%w: leaf certificate is not valid at %s", ErrIssuerKey, at.Format(time.RFC3339))
	}

	return sdjwt.Issue(ctx, &sdjwt.IssueOptions{
		Claims:      claims,
		Disclosable: credential.Disclosable,
		Decoys:      credential.Decoys,
		Header:      map[string]any{headerType: MediaType, headerX5C: encoded},
		Key:         key,
		Algorithm:   alg,
	})
}

// checkIssuerKey requires the signing key to match the leaf certificate public key. HAIP Section 6.1.1.
func checkIssuerKey(key any, leaf *x509.Certificate) error {
	public, derivable := issuerPublicKey(key)
	if !derivable {
		return nil
	}

	if equal, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); public == nil || !ok || !equal.Equal(public) {
		return fmt.Errorf("%w: key does not match the leaf certificate", ErrIssuerKey)
	}

	return nil
}

// issuerPublicKey derives the public key of a signing key, reporting false when none is derivable. A nil public key
// is derivable and never matches.
func issuerPublicKey(key any) (public crypto.PublicKey, derivable bool) {
	switch k := key.(type) {
	case *jose.JSONWebKey:
		if k == nil {
			return nil, true
		}

		switch k.Key.(type) {
		case jose.OpaqueSigner, crypto.Signer:
			return issuerPublicKey(k.Key)
		}

		return k.Public().Key, true
	case jose.JSONWebKey:
		return issuerPublicKey(&k)
	case jose.OpaqueSigner:
		if public := k.Public(); public != nil {
			return public.Key, true
		}

		return nil, true
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, true
		}

		return k.Public(), true
	case *rsa.PrivateKey:
		if k == nil {
			return nil, true
		}

		return k.Public(), true
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, true
		}

		return k.Public(), true
	case crypto.Signer:
		return k.Public(), true
	}

	return nil, false
}

func (c *Credential) claims() (claims map[string]any, err error) {
	if c.Type == "" {
		return nil, ErrMissingVCT
	}

	for _, name := range []string{ClaimVCT, ClaimAKAVCTs, claimCNF} {
		if _, ok := c.Claims[name]; ok {
			return nil, fmt.Errorf("%w: %q", ErrReservedClaim, name)
		}
	}

	for _, pointer := range c.Disclosable {
		// ASVS v5.0.0-9.2.1: The validity period can be verified. A claim such as 'exp', 'vct' or 'status' cannot be
		// made one the holder may withhold.
		if err = checkDisclosable(pointer); err != nil {
			return nil, err
		}
	}

	if status, ok := c.Claims[ClaimStatus]; ok {
		if err = validateStatus(status, c.AllowMissingStatusList); err != nil {
			return nil, err
		}
	}

	claims = maps.Clone(c.Claims)
	if claims == nil {
		claims = map[string]any{}
	}

	claims[ClaimVCT] = c.Type

	if c.AlsoKnownAs != nil {
		values := make([]any, len(c.AlsoKnownAs))

		for i, value := range c.AlsoKnownAs {
			values[i] = value
		}

		if err = validateAlsoKnownAs(values, c.Type); err != nil {
			return nil, err
		}

		claims[ClaimAKAVCTs] = values
	}

	if c.HolderKey != nil {
		if claims[claimCNF], err = confirmation(c.HolderKey); err != nil {
			return nil, err
		}
	}

	return claims, nil
}

// confirmation returns the cnf claim conveying the Holder public key as a JWK. RFC 7800 Section 3.2.
func confirmation(key *jose.JSONWebKey) (cnf map[string]any, err error) {
	if !key.Valid() || !key.IsPublic() {
		return nil, fmt.Errorf("%w: not a valid public key", ErrHolderBinding)
	}

	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHolderBinding, err)
	}

	var jwk map[string]any

	if err = json.Unmarshal(raw, &jwk); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHolderBinding, err)
	}

	return map[string]any{claimJWK: jwk}, nil
}

// checkDisclosable rejects a pointer into a claim that must not be selectively disclosed. Section 2.2.2.3.
func checkDisclosable(pointer claimspath.Pointer) error {
	if len(pointer) != 0 && pointer[0].IsKey() && slices.Contains(NonDisclosableClaims, pointer[0].KeyName()) {
		return fmt.Errorf("%w: %q", ErrDisclosedProtectedClaim, pointer[0].KeyName())
	}

	return nil
}

// validateAlsoKnownAs checks aka_vcts is a non-empty array of strings without the vct value. Section 2.2.2.2.
func validateAlsoKnownAs(raw any, vct string) error {
	values, ok := raw.([]any)
	if !ok || len(values) == 0 {
		return fmt.Errorf("%w: not a non-empty array", ErrInvalidAKAVCTs)
	}

	for _, value := range values {
		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. Each type is a string which is not empty.
		switch s, ok := value.(string); {
		case !ok || s == "":
			return fmt.Errorf("%w: value is not a non-empty string", ErrInvalidAKAVCTs)
		case s == vct:
			return fmt.Errorf("%w: contains the vct value", ErrInvalidAKAVCTs)
		}
	}

	return nil
}

// validateStatus checks the status claim is an object containing a status_list object. HAIP Section 6.1.
func validateStatus(raw any, allowMissingStatusList bool) error {
	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The status is an object.
	status, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: not an object", ErrStatus)
	}

	list, ok := status[claimStatusList]
	if !ok {
		if allowMissingStatusList {
			return nil
		}

		return fmt.Errorf("%w: %s is missing", ErrStatus, claimStatusList)
	}

	if _, ok = list.(map[string]any); !ok {
		return fmt.Errorf("%w: %s is not an object", ErrStatus, claimStatusList)
	}

	return nil
}
