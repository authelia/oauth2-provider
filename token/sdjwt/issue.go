// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
)

// DecoyPolicy sets how many decoy digests are added to each _sd array and each array with a disclosable element.
// The zero value adds between 1 and 4. RFC 9901 Section 4.2.5.
type DecoyPolicy struct {
	// Min is the minimum number of decoys per container.
	Min int

	// Max is the maximum number of decoys per container. It must not exceed 64.
	Max int

	// Disabled adds no decoys.
	Disabled bool
}

func (p DecoyPolicy) bounds() (lower, upper int, err error) {
	switch {
	case p.Disabled:
		return 0, 0, nil
	case p.Min == 0 && p.Max == 0:
		return defaultDecoyMin, defaultDecoyMax, nil
	case p.Min < 0 || p.Max < p.Min || p.Max > maxDecoys:
		return 0, 0, fmt.Errorf("%w: min %d max %d", ErrInvalidDecoyPolicy, p.Min, p.Max)
	default:
		return p.Min, p.Max, nil
	}
}

// IssueOptions configures issuance of an SD-JWT.
type IssueOptions struct {
	// Claims is the JWT Claims Set before selective disclosure.
	Claims map[string]any

	// Disclosable selects the claims made selectively disclosable. A pointer ending in a key discloses that object
	// property, one ending in an index discloses that array element and one ending in null discloses each element.
	// Selecting a claim and claims within it creates recursive Disclosures. RFC 9901 Section 4.2.6.
	Disclosable []claimspath.Pointer

	// Decoys is the decoy digest policy.
	Decoys DecoyPolicy

	// HashAlgorithm is the _sd_alg value. Empty uses sha-256.
	HashAlgorithm string

	// Header is the additional protected header of the Issuer-signed JWT, such as typ, kid or x5c.
	Header map[string]any

	// Key is the Issuer private key, in any form the jose module accepts for signing.
	Key any

	// Algorithm is the digital signature algorithm.
	Algorithm jose.SignatureAlgorithm

	// Rand is the source of salts and decoys. Nil uses crypto/rand.
	Rand io.Reader
}

// Issue creates an SD-JWT. RFC 9901 Section 4.1 and Section 4.2.
func Issue(_ context.Context, opts *IssueOptions) (sdjwt *SDJWT, err error) {
	if opts == nil {
		return nil, fmt.Errorf("%w: no options", ErrMalformed)
	}

	hashAlgorithm := opts.HashAlgorithm
	if hashAlgorithm == "" {
		hashAlgorithm = HashSHA256
	}

	// ASVS v5.0.0-11.4.1: Only approved hash functions are used. One which is not listed is refused.
	if _, ok := hashAlgorithms[hashAlgorithm]; !ok {
		return nil, fmt.Errorf("%w: %q", ErrHashAlgorithm, hashAlgorithm)
	}

	// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted, and neither is a symmetric one.
	if isSymmetricOrNone(opts.Algorithm) {
		return nil, fmt.Errorf("%w: algorithm %q is not a digital signature algorithm", ErrSignature, opts.Algorithm)
	}

	lower, upper, err := opts.Decoys.bounds()
	if err != nil {
		return nil, err
	}

	claims, err := normalizeClaims(opts.Claims)
	if err != nil {
		return nil, err
	}

	marks, err := newMarks(claims, opts.Disclosable)
	if err != nil {
		return nil, err
	}

	i := &issuer{hashAlgorithm: hashAlgorithm, random: opts.Rand, decoysMin: lower, decoysMax: upper}

	if i.random == nil {
		// ASVS v5.0.0-11.5.1: Values which must not be guessed come from a cryptographically secure random number
		// generator, unless Rand is set.
		i.random = rand.Reader
	}

	payload, err := i.object(claims, marks)
	if err != nil {
		return nil, err
	}

	if len(i.disclosures) != 0 {
		payload[ClaimSDAlg] = hashAlgorithm
	}

	token, err := sign(opts.Key, opts.Algorithm, opts.Header, payload)
	if err != nil {
		return nil, err
	}

	return &SDJWT{IssuerSignedJWT: token, Disclosures: i.disclosures}, nil
}

// normalizeClaims deep copies the claims into JSON values, rejects the reserved claim names and rejects nesting
// deeper than MaxDepth. RFC 9901 Section 4.1 rule 7 and Section 4.1.1.
func normalizeClaims(claims map[string]any) (normalized map[string]any, err error) {
	raw, err := marshalJSON(claims)
	if err != nil {
		return nil, fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}

	value, err := unmarshalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}

	if normalized, err = asObject(value); err != nil {
		return nil, fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}

	if err = checkReserved(normalized, 0); err != nil {
		return nil, err
	}

	return normalized, nil
}

func checkReserved(value any, depth int) error {
	switch v := value.(type) {
	case map[string]any:
		// ASVS v5.0.0-15.2.2: Recursion is bounded. Claims nested deeper than the limit are refused.
		if depth >= MaxDepth {
			return errDepth()
		}

		for name, child := range v {
			if isReservedName(name) || name == ClaimSDAlg {
				return fmt.Errorf("%w: %q", ErrReservedClaimName, name)
			}

			if err := checkReserved(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		// ASVS v5.0.0-15.2.2: Recursion is bounded. Claims nested deeper than the limit are refused.
		if depth >= MaxDepth {
			return errDepth()
		}

		for _, child := range v {
			if err := checkReserved(child, depth+1); err != nil {
				return err
			}
		}
	}

	return nil
}

// mark records which claims below a node are disclosable.
type mark struct {
	disclose bool
	keys     map[string]*mark
	indexes  map[int]*mark
	all      *mark
}

func newMarks(claims map[string]any, pointers []claimspath.Pointer) (root *mark, err error) {
	root = &mark{}

	for _, pointer := range pointers {
		if err = pointer.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotSelectable, err)
		}

		for _, component := range pointer {
			if component.IsKey() && (isReservedName(component.KeyName()) || component.KeyName() == ClaimSDAlg) {
				return nil, fmt.Errorf("%w: %q", ErrReservedClaimName, component.KeyName())
			}
		}

		// ASVS v5.0.0-9.2.1: The validity period can be verified. A claim such as 'exp' cannot be made one the holder
		// may withhold.
		if err = checkProtected(pointer); err != nil {
			return nil, err
		}

		if _, err = pointer.Select(claims); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrNotSelectable, pointer, err)
		}

		node := root

		for _, component := range pointer {
			node = node.child(component)
		}

		node.disclose = true
	}

	return root, nil
}

// checkProtected rejects a pointer into iss, exp, nbf or cnf, or to the whole aud claim; entries of an aud array may
// be disclosable. RFC 9901 Section 9.7.
func checkProtected(pointer claimspath.Pointer) error {
	if !pointer[0].IsKey() {
		return nil
	}

	switch name := pointer[0].KeyName(); {
	case slices.Contains(protectedClaims, name), name == claimAudience && len(pointer) == 1:
		return fmt.Errorf("%w: %q", ErrProtectedClaim, name)
	}

	return nil
}

func (m *mark) child(component claimspath.Component) (child *mark) {
	switch {
	case component.IsKey():
		if m.keys == nil {
			m.keys = map[string]*mark{}
		}

		if child = m.keys[component.KeyName()]; child == nil {
			child = &mark{}
			m.keys[component.KeyName()] = child
		}
	case component.IsIndex():
		if m.indexes == nil {
			m.indexes = map[int]*mark{}
		}

		if child = m.indexes[component.IndexValue()]; child == nil {
			child = &mark{}
			m.indexes[component.IndexValue()] = child
		}
	default:
		if m.all == nil {
			m.all = &mark{}
		}

		child = m.all
	}

	return child
}

func (m *mark) key(name string) *mark {
	if m == nil {
		return nil
	}

	return m.keys[name]
}

func (m *mark) index(i int) *mark {
	if m == nil {
		return nil
	}

	return mergeMarks(m.indexes[i], m.all)
}

func mergeMarks(a, b *mark) *mark {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}

	merged := &mark{disclose: a.disclose || b.disclose, all: mergeMarks(a.all, b.all)}

	for name := range unionKeys(a.keys, b.keys) {
		if merged.keys == nil {
			merged.keys = map[string]*mark{}
		}

		merged.keys[name] = mergeMarks(a.keys[name], b.keys[name])
	}

	for i := range unionKeys(a.indexes, b.indexes) {
		if merged.indexes == nil {
			merged.indexes = map[int]*mark{}
		}

		merged.indexes[i] = mergeMarks(a.indexes[i], b.indexes[i])
	}

	return merged
}

func unionKeys[K comparable](a, b map[K]*mark) map[K]struct{} {
	keys := make(map[K]struct{}, len(a)+len(b))

	for k := range a {
		keys[k] = struct{}{}
	}

	for k := range b {
		keys[k] = struct{}{}
	}

	return keys
}

// issuer replaces disclosable claims with digests, depth first, so a Disclosure carries the digests of the claims
// within it. RFC 9901 Section 4.2.4 and Section 4.2.6.
type issuer struct {
	hashAlgorithm string
	random        io.Reader
	decoysMin     int
	decoysMax     int
	disclosures   []*Disclosure
}

func (i *issuer) value(value any, node *mark) (any, error) {
	if node == nil {
		return value, nil
	}

	switch v := value.(type) {
	case map[string]any:
		return i.object(v, node)
	case []any:
		return i.array(v, node)
	default:
		return value, nil
	}
}

// object embeds object property digests in _sd, adds decoys and sorts the digests to hide the claim order. RFC 9901
// Section 4.2.4.1.
func (i *issuer) object(object map[string]any, node *mark) (out map[string]any, err error) {
	out = make(map[string]any, len(object))

	var digests []string

	for _, name := range slices.Sorted(maps.Keys(object)) {
		child := node.key(name)

		value, err := i.value(object[name], child)
		if err != nil {
			return nil, err
		}

		if child == nil || !child.disclose {
			out[name] = value

			continue
		}

		disclosure, err := i.disclose(&name, value)
		if err != nil {
			return nil, err
		}

		digests = append(digests, disclosure.Digest)
	}

	if len(digests) == 0 {
		return out, nil
	}

	decoys, err := i.decoys()
	if err != nil {
		return nil, err
	}

	digests = append(digests, decoys...)
	slices.Sort(digests)

	sd := make([]any, len(digests))
	for j, digest := range digests {
		sd[j] = digest
	}

	out[ClaimSD] = sd

	return out, nil
}

// array replaces disclosable elements with {"...": digest} in place and inserts decoys at random positions. RFC 9901
// Section 4.2.4.2.
func (i *issuer) array(array []any, node *mark) (out []any, err error) {
	out = make([]any, 0, len(array))

	disclosed := false

	for j, element := range array {
		child := node.index(j)

		value, err := i.value(element, child)
		if err != nil {
			return nil, err
		}

		if child == nil || !child.disclose {
			out = append(out, value)

			continue
		}

		disclosure, err := i.disclose(nil, value)
		if err != nil {
			return nil, err
		}

		out = append(out, map[string]any{ArrayElementKey: disclosure.Digest})
		disclosed = true
	}

	if !disclosed {
		return out, nil
	}

	decoys, err := i.decoys()
	if err != nil {
		return nil, err
	}

	for _, decoy := range decoys {
		position, err := i.intn(len(out) + 1)
		if err != nil {
			return nil, err
		}

		out = slices.Insert(out, position, any(map[string]any{ArrayElementKey: decoy}))
	}

	return out, nil
}

// disclose creates a Disclosure with a fresh 128-bit salt. RFC 9901 Section 4.2.1 and Section 9.3.
func (i *issuer) disclose(name *string, value any) (disclosure *Disclosure, err error) {
	// ASVS v5.0.0-11.5.1: Values which must not be guessed have at least 128 bits of entropy. Each disclosure has its
	// own salt of 16 random bytes.
	salt, err := i.randomString(saltBytes)
	if err != nil {
		return nil, err
	}

	if disclosure, err = NewDisclosure(salt, name, value); err != nil {
		return nil, err
	}

	if disclosure.Digest, err = Digest(i.hashAlgorithm, disclosure.Encoded); err != nil {
		return nil, err
	}

	i.disclosures = append(i.disclosures, disclosure)

	return disclosure, nil
}

// decoys returns decoy digests, each the digest of random data with the Disclosure hash algorithm. RFC 9901 Section
// 4.2.5.
func (i *issuer) decoys() (decoys []string, err error) {
	count := i.decoysMin

	if i.decoysMax > i.decoysMin {
		extra, err := i.intn(i.decoysMax - i.decoysMin + 1)
		if err != nil {
			return nil, err
		}

		count += extra
	}

	decoys = make([]string, count)

	for j := range decoys {
		value, err := i.randomString(decoyBytes)
		if err != nil {
			return nil, err
		}

		if decoys[j], err = Digest(i.hashAlgorithm, value); err != nil {
			return nil, err
		}
	}

	return decoys, nil
}

func (i *issuer) randomString(size int) (string, error) {
	value := make([]byte, size)

	// ASVS v5.0.0-11.5.1, v5.0.0-16.5.3: Random values come from a secure generator, and a failed read is an error and
	// not a weak value.
	if _, err := io.ReadFull(i.random, value); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (i *issuer) intn(n int) (int, error) {
	value, err := rand.Int(i.random, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}

	return int(value.Int64()), nil
}
