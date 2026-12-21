// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
)

// VerifyOptions configures verification of an SD-JWT or SD-JWT+KB.
type VerifyOptions struct {
	// SignatureAlgorithms are the algorithms permitted for the Issuer-signed JWT. Empty permits ES256. MAC algorithms
	// and none are refused. RFC 9901 Section 7.1 step 2.a.
	SignatureAlgorithms []jose.SignatureAlgorithm

	// HashAlgorithms are the _sd_alg values permitted. Empty permits sha-256. RFC 9901 Section 7.1 step 2.d.
	HashAlgorithms []string

	// Types are the accepted typ header values. Empty skips the check. RFC 9901 Section 9.11.
	Types []string

	// IssuerKey returns the key verifying the Issuer-signed JWT, after validating that it belongs to the Issuer. It
	// receives the protected header and the payload before the signature is verified; they are validated afterwards
	// and must not be modified. Nil, or an error, gives ErrIssuerKey. RFC 9901 Section 7.1 step 2.c.
	IssuerKey func(ctx context.Context, header, payload map[string]any) (key any, err error)

	// KeyBinding is the Key Binding policy. Nil expects an SD-JWT and rejects an SD-JWT+KB; non-nil requires an
	// SD-JWT+KB. RFC 9901 Section 4 and Section 7.3 steps 1 and 2.
	KeyBinding *KeyBindingPolicy

	// RequiredClaims are claims that must be present in the processed payload. RFC 9901 Section 7.1 step 6.
	RequiredClaims []string

	// Audience is the identifier the verifier accepts in an aud claim of the processed payload. An aud claim is
	// rejected when this is empty. RFC 7519 Section 4.1.3.
	Audience string

	// Clock supplies the current time. Nil uses the system time.
	Clock clock.Clock

	// ClockSkew is the tolerance for time claims. Zero uses DefaultClockSkew and a negative value disables it.
	ClockSkew time.Duration
}

// KeyBindingPolicy configures Key Binding JWT verification. RFC 9901 Section 7.3 step 5.
type KeyBindingPolicy struct {
	// Audience is an accepted aud value. Audience and Audiences together must name at least one value.
	Audience string

	// Audiences are further accepted aud values; aud must equal one of them or Audience.
	Audiences []string

	// Nonce is the required nonce value. It must not be empty.
	Nonce string

	// SignatureAlgorithms are the algorithms permitted for the Key Binding JWT. Empty permits ES256.
	SignatureAlgorithms []jose.SignatureAlgorithm

	// MaxAge is the maximum age of the iat claim. Zero uses DefaultKeyBindingMaxAge.
	MaxAge time.Duration

	// ClockSkew is the tolerance for the time claims. Zero uses the VerifyOptions value.
	ClockSkew time.Duration

	// HolderKey returns the Holder public key from the processed payload. Nil uses HolderKeyFromConfirmation.
	HolderKey func(ctx context.Context, payload map[string]any) (key *jose.JSONWebKey, err error)
}

// Verified is a verified SD-JWT or SD-JWT+KB.
type Verified struct {
	// Header is the protected header of the Issuer-signed JWT.
	Header map[string]any

	// Payload is the Processed SD-JWT Payload. RFC 9901 Section 7.1.
	Payload map[string]any

	// Disclosures are the Disclosures with their digests and paths.
	Disclosures []*Disclosure

	// HolderKey is the key that verified the Key Binding JWT.
	HolderKey *jose.JSONWebKey

	// KeyBinding is the Key Binding JWT claims.
	KeyBinding map[string]any

	// SDJWT is the parsed input.
	SDJWT *SDJWT
}

// Verify verifies and processes an SD-JWT or SD-JWT+KB in the compact serialization. RFC 9901 Section 7.1 and
// Section 7.3. A payload nested deeper than MaxDepth, counting recursive Disclosures, is rejected with ErrMalformed.
func Verify(ctx context.Context, compact string, opts *VerifyOptions) (verified *Verified, err error) {
	if opts == nil {
		opts = &VerifyOptions{}
	}

	sdjwt, err := Parse(compact)
	if err != nil {
		return nil, err
	}

	// RFC 9901 Section 4 and Section 7.3 step 2.
	switch {
	case opts.KeyBinding == nil && sdjwt.KeyBindingJWT != "":
		return nil, ErrKeyBindingUnexpected
	case opts.KeyBinding != nil && sdjwt.KeyBindingJWT == "":
		return nil, ErrKeyBindingRequired
	}

	header, raw, err := verifyIssuerSigned(ctx, sdjwt.IssuerSignedJWT, opts)
	if err != nil {
		return nil, err
	}

	hashAlgorithm, err := hashAlgorithmFromPayload(raw, opts.HashAlgorithms)
	if err != nil {
		return nil, err
	}

	payload, err := process(raw, sdjwt.Disclosures, hashAlgorithm)
	if err != nil {
		return nil, err
	}

	t, skew := now(opts.Clock), skewOrDefault(opts.ClockSkew)

	if err = validatePayload(payload, opts, t, skew); err != nil {
		return nil, err
	}

	verified = &Verified{Header: header, Payload: payload, Disclosures: sdjwt.Disclosures, SDJWT: sdjwt}

	if opts.KeyBinding != nil {
		if opts.KeyBinding.ClockSkew != 0 {
			skew = skewOrDefault(opts.KeyBinding.ClockSkew)
		}

		if verified.HolderKey, verified.KeyBinding, err = verifyKeyBinding(ctx, sdjwt, payload, hashAlgorithm, opts.KeyBinding, t, skew); err != nil {
			return nil, err
		}
	}

	return verified, nil
}

// verifyIssuerSigned validates the Issuer-signed JWT. RFC 9901 Section 7.1 step 2 and Section 9.1.
func verifyIssuerSigned(ctx context.Context, token string, opts *VerifyOptions) (header, payload map[string]any, err error) {
	algorithms, err := signatureAlgorithms(opts.SignatureAlgorithms)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	jws, header, payload, err := parseSigned(token, algorithms)
	if err != nil {
		return nil, nil, err
	}

	// RFC 9901 Section 7.1 step 2.c.
	if opts.IssuerKey == nil {
		return nil, nil, fmt.Errorf("%w: no issuer key resolver", ErrIssuerKey)
	}

	key, err := opts.IssuerKey(ctx, header, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrIssuerKey, err)
	}

	if _, err = jws.Verify(key); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	if len(opts.Types) != 0 && !jwt.IsTokenType(header[headerType], opts.Types...) {
		return nil, nil, fmt.Errorf("%w: %v", ErrType, header[headerType])
	}

	return header, payload, nil
}

// validatePayload checks the validity-controlling and required claims. RFC 9901 Section 7.1 step 6 and Section 9.7.
func validatePayload(payload map[string]any, opts *VerifyOptions, t time.Time, skew time.Duration) error {
	if err := validateClaims(payload, t, skew, opts.Audience); err != nil {
		return err
	}

	for _, claim := range opts.RequiredClaims {
		if _, ok := payload[claim]; !ok {
			return fmt.Errorf("%w: %q", ErrRequiredClaim, claim)
		}
	}

	return nil
}

// validateClaims checks the validity-controlling claims of the processed payload. RFC 9901 Section 7.1 step 6.
func validateClaims(payload map[string]any, t time.Time, skew time.Duration, audience string) error {
	if err := validateTimes(payload, t, skew); err != nil {
		return fmt.Errorf("%w: %w", ErrClaimsInvalid, err)
	}

	raw, ok := payload[claimAudience]
	if !ok {
		return nil
	}

	if audience == "" {
		return fmt.Errorf("%w: aud is present and no audience is accepted", ErrClaimsInvalid)
	}

	switch value := raw.(type) {
	case string:
		if value == audience {
			return nil
		}
	case []any:
		for _, entry := range value {
			if _, ok := entry.(string); !ok {
				return fmt.Errorf("%w: aud is not an array of strings", ErrClaimsInvalid)
			}
		}

		if slices.Contains(value, any(audience)) {
			return nil
		}
	}

	return fmt.Errorf("%w: aud does not contain %q", ErrClaimsInvalid, audience)
}

// validateTimes checks exp, nbf and iat when present. RFC 7519 Section 4.1.4, 4.1.5 and 4.1.6.
func validateTimes(claims map[string]any, t time.Time, skew time.Duration) error {
	for _, name := range []string{claimExpires, claimNotBefore, claimIssuedAt} {
		raw, ok := claims[name]
		if !ok {
			continue
		}

		value, ok := numericDate(raw)
		if !ok {
			return fmt.Errorf("%s is not a NumericDate", name)
		}

		switch name {
		case claimExpires:
			if !t.Before(value.Add(skew)) {
				return fmt.Errorf("expired at %s", value)
			}
		default:
			if t.Add(skew).Before(value) {
				return fmt.Errorf("%s %s is in the future", name, value)
			}
		}
	}

	return nil
}

func numericDate(raw any) (value time.Time, ok bool) {
	var seconds float64

	switch v := raw.(type) {
	case json.Number:
		var err error

		if seconds, err = v.Float64(); err != nil {
			return time.Time{}, false
		}
	case float64:
		seconds = v
	case int64:
		seconds = float64(v)
	case int:
		seconds = float64(v)
	default:
		return time.Time{}, false
	}

	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || math.Abs(seconds) > 1<<52 {
		return time.Time{}, false
	}

	whole, fraction := math.Modf(seconds)

	return time.Unix(int64(whole), int64(fraction*1e9)), true
}

// processor resolves embedded digests against the Disclosures. RFC 9901 Section 7.1 step 3.
type processor struct {
	disclosures map[string]*Disclosure
	seen        map[string]struct{}
	used        map[string]struct{}
}

// process returns the Processed SD-JWT Payload. RFC 9901 Section 7.1 steps 3 to 5.
func process(raw map[string]any, disclosures []*Disclosure, hashAlgorithm string) (payload map[string]any, err error) {
	p := &processor{
		disclosures: make(map[string]*Disclosure, len(disclosures)),
		seen:        map[string]struct{}{},
		used:        make(map[string]struct{}, len(disclosures)),
	}

	// RFC 9901 Section 7.1 step 3.a.
	for _, disclosure := range disclosures {
		if disclosure.Digest, err = Digest(hashAlgorithm, disclosure.Encoded); err != nil {
			return nil, err
		}

		if _, ok := p.disclosures[disclosure.Digest]; ok {
			return nil, fmt.Errorf("%w: disclosure %q is repeated", ErrDuplicateDigest, disclosure.Digest)
		}

		p.disclosures[disclosure.Digest] = disclosure
	}

	if payload, err = p.object(raw, nil, true); err != nil {
		return nil, err
	}

	// RFC 9901 Section 7.1 step 5.
	for _, disclosure := range disclosures {
		if _, ok := p.used[disclosure.Digest]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnreferencedDisclosure, disclosure.Digest)
		}
	}

	return payload, nil
}

func (p *processor) value(value any, path claimspath.Pointer) (any, error) {
	switch v := value.(type) {
	case map[string]any:
		if len(path) >= MaxDepth {
			return nil, errDepth()
		}

		return p.object(v, path, false)
	case []any:
		if len(path) >= MaxDepth {
			return nil, errDepth()
		}

		return p.array(v, path)
	default:
		return value, nil
	}
}

func errDepth() error {
	return fmt.Errorf("%w: nesting is deeper than %d", ErrMalformed, MaxDepth)
}

// object processes an object, inserting disclosed claims at the level of its _sd key. RFC 9901 Section 7.1 step
// 3.c.ii, 3.e and 3.f.
func (p *processor) object(object map[string]any, path claimspath.Pointer, top bool) (out map[string]any, err error) {
	out = make(map[string]any, len(object))

	for name, value := range object {
		switch name {
		case ClaimSD:
			continue
		case ClaimSDAlg:
			// RFC 9901 Section 4.1.1.
			if !top {
				return nil, fmt.Errorf("%w: %s is not at the top level", ErrMalformed, ClaimSDAlg)
			}

			continue
		case ArrayElementKey:
			// RFC 9901 Section 4.1 rule 7.
			return nil, fmt.Errorf("%w: %q is only permitted in array element digests", ErrMalformed, ArrayElementKey)
		}

		if out[name], err = p.value(value, appendPath(path, claimspath.Key(name))); err != nil {
			return nil, err
		}
	}

	raw, ok := object[ClaimSD]
	if !ok {
		return out, nil
	}

	digests, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an array of strings", ErrMalformed, ClaimSD)
	}

	for _, item := range digests {
		digest, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s is not an array of strings", ErrMalformed, ClaimSD)
		}

		disclosure, err := p.resolve(digest)
		if err != nil {
			return nil, err
		}

		// RFC 9901 Section 7.1 step 3.c.i.
		if disclosure == nil {
			continue
		}

		if err = p.insert(object, out, disclosure, path); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (p *processor) insert(object, out map[string]any, disclosure *Disclosure, path claimspath.Pointer) (err error) {
	switch {
	case disclosure.IsArrayElement:
		return fmt.Errorf("%w: array element disclosure %q referenced by %s", ErrInvalidDisclosure, disclosure.Digest, ClaimSD)
	case isReservedName(disclosure.Name) || disclosure.Name == ClaimSDAlg:
		return fmt.Errorf("%w: %q", ErrReservedClaimName, disclosure.Name)
	}

	if _, ok := out[disclosure.Name]; ok {
		return fmt.Errorf("%w: %q", ErrClaimNameConflict, disclosure.Name)
	}

	if _, ok := object[disclosure.Name]; ok {
		return fmt.Errorf("%w: %q", ErrClaimNameConflict, disclosure.Name)
	}

	disclosure.Path = appendPath(path, claimspath.Key(disclosure.Name))

	out[disclosure.Name], err = p.value(disclosure.Value, disclosure.Path)

	return err
}

// array processes an array, replacing array element digests with disclosed values and removing those without a
// Disclosure. RFC 9901 Section 7.1 step 3.c.iii and 3.d.
func (p *processor) array(array []any, path claimspath.Pointer) (out []any, err error) {
	out = make([]any, 0, len(array))

	for _, element := range array {
		digest, isDigest, err := arrayElementDigest(element)
		if err != nil {
			return nil, err
		}

		if !isDigest {
			value, err := p.value(element, appendPath(path, claimspath.Index(len(out))))
			if err != nil {
				return nil, err
			}

			out = append(out, value)

			continue
		}

		disclosure, err := p.resolve(digest)
		if err != nil {
			return nil, err
		}

		if disclosure == nil {
			continue
		}

		if !disclosure.IsArrayElement {
			return nil, fmt.Errorf("%w: object property disclosure %q referenced by an array element", ErrInvalidDisclosure, digest)
		}

		disclosure.Path = appendPath(path, claimspath.Index(len(out)))

		value, err := p.value(disclosure.Value, disclosure.Path)
		if err != nil {
			return nil, err
		}

		out = append(out, value)
	}

	return out, nil
}

// resolve records an embedded digest and returns its Disclosure, or nil for a digest without one. RFC 9901 Section
// 7.1 step 3.c.i and step 4.
func (p *processor) resolve(digest string) (disclosure *Disclosure, err error) {
	if _, ok := p.seen[digest]; ok {
		return nil, fmt.Errorf("%w: %q", ErrDuplicateDigest, digest)
	}

	p.seen[digest] = struct{}{}

	disclosure, ok := p.disclosures[digest]
	if !ok {
		return nil, nil
	}

	p.used[digest] = struct{}{}

	return disclosure, nil
}

// arrayElementDigest returns the digest of an array element of the form {"...": "<digest>"}. RFC 9901 Section
// 4.2.4.2.
func arrayElementDigest(element any) (digest string, ok bool, err error) {
	object, isObject := element.(map[string]any)
	if !isObject {
		return "", false, nil
	}

	raw, has := object[ArrayElementKey]
	if !has {
		return "", false, nil
	}

	if digest, ok = raw.(string); !ok || len(object) != 1 {
		return "", false, fmt.Errorf("%w: array element digest must be an object with only the %q string member", ErrMalformed, ArrayElementKey)
	}

	return digest, true, nil
}

func appendPath(path claimspath.Pointer, component claimspath.Component) claimspath.Pointer {
	return append(slices.Clip(path), component)
}
