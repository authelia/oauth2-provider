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
	if s.KeyBindingJWT != "" {
		return "", ErrKeyBindingUnexpected
	}

	segments := strings.Split(s.IssuerSignedJWT, ".")
	if len(segments) != 3 {
		return "", fmt.Errorf("%w: issuer-signed JWT is not a compact JWS", ErrMalformed)
	}

	payload, err := decodeSegment(segments[1])
	if err != nil {
		return "", fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}

	hashAlgorithm, err := hashAlgorithmFromPayload(payload, slices.Collect(maps.Keys(hashAlgorithms)))
	if err != nil {
		return "", err
	}

	issued := map[string]struct{}{}

	for _, disclosure := range s.Disclosures {
		digest, err := Digest(hashAlgorithm, disclosure.Encoded)
		if err != nil {
			return "", err
		}

		issued[digest] = struct{}{}
	}

	referenced := map[string]struct{}{}
	collectDigests(payload, referenced)

	digests := make(map[string]struct{}, len(selected))

	for _, disclosure := range selected {
		digest, err := Digest(hashAlgorithm, disclosure.Encoded)
		if err != nil {
			return "", err
		}

		if _, ok := issued[digest]; !ok {
			return "", fmt.Errorf("%w: disclosure %q was not issued", ErrUnreferencedDisclosure, digest)
		}

		if _, ok := digests[digest]; ok {
			return "", fmt.Errorf("%w: disclosure %q is selected more than once", ErrDuplicateDigest, digest)
		}

		digests[digest] = struct{}{}

		collectDigests(disclosure.Value, referenced)
	}

	for digest := range digests {
		if _, ok := referenced[digest]; !ok {
			return "", fmt.Errorf("%w: disclosure %q is not referenced by the issuer-signed JWT or another selected disclosure", ErrUnreferencedDisclosure, digest)
		}
	}

	presented := &SDJWT{IssuerSignedJWT: s.IssuerSignedJWT, Disclosures: selected}
	presentation = presented.Compact()

	if kb == nil {
		return presentation, nil
	}

	token, err := CreateKeyBinding(presentation, hashAlgorithm, kb)
	if err != nil {
		return "", err
	}

	return presentation + token, nil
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
