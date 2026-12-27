// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Present assembles a presentation of the selected Disclosures, appending a Key Binding JWT when kb is not nil. Each
// selected Disclosure must have been issued, must not repeat, and must be referenced by the Issuer-signed JWT or by
// another selected Disclosure. RFC 9901 Section 7.2.
func (s *SDJWT) Present(selected []*Disclosure, kb *KeyBindingOptions) (presentation string, err error) {
	// RFC 9901 Section 7.2.
	// ASVS v5.0.0-9.2.2: A token is used for its purpose. An SD-JWT which already has a key binding JWT is not
	// presented again.
	if s.KeyBindingJWT != "" {
		return "", ErrKeyBindingUnexpected
	}

	payload, hashAlgorithm, err := decodeIssuerPayload(s.IssuerSignedJWT)
	if err != nil {
		return "", err
	}

	issued, err := s.issuedByDigest(hashAlgorithm)
	if err != nil {
		return "", err
	}

	referenced := map[string]struct{}{}
	collectDigests(payload, referenced)

	digests := make(map[string]struct{}, len(selected))
	presented := &SDJWT{IssuerSignedJWT: s.IssuerSignedJWT, Disclosures: make([]*Disclosure, 0, len(selected))}

	for _, disclosure := range selected {
		if disclosure == nil {
			return "", fmt.Errorf("%w: nil selected disclosure", ErrInvalidDisclosure)
		}

		digest, err := Digest(hashAlgorithm, disclosure.Encoded)
		if err != nil {
			return "", err
		}

		original, ok := issued[digest]
		if !ok {
			return "", fmt.Errorf("%w: disclosure %q was not issued", ErrUnreferencedDisclosure, digest)
		}

		if _, ok = digests[digest]; ok {
			return "", fmt.Errorf("%w: disclosure %q is selected more than once", ErrDuplicateDigest, digest)
		}

		digests[digest] = struct{}{}

		// RFC 9901 Section 7.2 step 2.b: references are read from the Disclosure as it is sent.
		decoded, err := DecodeDisclosure(original.Encoded)
		if err != nil {
			return "", err
		}

		collectDigests(decoded.Value, referenced)

		presented.Disclosures = append(presented.Disclosures, original)
	}

	for digest := range digests {
		if _, ok := referenced[digest]; !ok {
			return "", fmt.Errorf("%w: disclosure %q is not referenced by the issuer-signed JWT or another selected disclosure", ErrUnreferencedDisclosure, digest)
		}
	}

	presentation = presented.Compact()

	if kb == nil {
		return presentation, nil
	}

	token, err := CreateKeyBinding(presentation, kb)
	if err != nil {
		return "", err
	}

	return presentation + token, nil
}

// issuedByDigest maps the digest of each issued Disclosure to it.
func (s *SDJWT) issuedByDigest(hashAlgorithm string) (issued map[string]*Disclosure, err error) {
	issued = make(map[string]*Disclosure, len(s.Disclosures))

	for _, disclosure := range s.Disclosures {
		if disclosure == nil {
			return nil, fmt.Errorf("%w: nil issued disclosure", ErrInvalidDisclosure)
		}

		digest, err := Digest(hashAlgorithm, disclosure.Encoded)
		if err != nil {
			return nil, err
		}

		issued[digest] = disclosure
	}

	return issued, nil
}

// decodeIssuerPayload decodes the Issuer-signed JWT payload and returns it with its Disclosure hash algorithm. RFC 9901
// Section 4.1.1.
func decodeIssuerPayload(issuerSignedJWT string) (payload map[string]any, hashAlgorithm string, err error) {
	segments := strings.Split(issuerSignedJWT, ".")
	if len(segments) != 3 {
		return nil, "", fmt.Errorf("%w: issuer-signed JWT is not a compact JWS", ErrMalformed)
	}

	if payload, err = decodeSegment(segments[1]); err != nil {
		return nil, "", fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}

	if hashAlgorithm, err = hashAlgorithmFromPayload(payload, slices.Collect(maps.Keys(hashAlgorithms))); err != nil {
		return nil, "", err
	}

	return payload, hashAlgorithm, nil
}

// collectDigests adds every digest embedded in value through _sd arrays and array element digests.
func collectDigests(value any, digests map[string]struct{}) {
	switch v := value.(type) {
	case map[string]any:
		if list, ok := v[ClaimSD].([]any); ok {
			for _, item := range list {
				if digest, ok := item.(string); ok {
					digests[digest] = struct{}{}
				}
			}
		}

		if digest, ok := v[ArrayElementKey].(string); ok && len(v) == 1 {
			digests[digest] = struct{}{}
		}

		for _, child := range v {
			collectDigests(child, digests)
		}
	case []any:
		for _, child := range v {
			collectDigests(child, digests)
		}
	}
}
