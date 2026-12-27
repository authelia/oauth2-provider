// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/slicesx"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Keyfunc is used by parsing methods to supply the key for verification.  The function receives the parsed, but
// unverified Token. This allows you to use properties in the Header of the token (such as `kid`) to identify which key
// to use.
type Keyfunc func(token *Token) (key any, err error)

type unsafeNoneMagicConstant string

// New returns a new Token.
func New() *Token {
	return &Token{
		Header:    map[string]any{},
		HeaderJWE: map[string]any{},
	}
}

// NewWithClaims creates an unverified Token with the given claims and signing method.
func NewWithClaims(alg jose.SignatureAlgorithm, claims MapClaims) *Token {
	return &Token{
		Claims:             claims,
		SignatureAlgorithm: alg,
		Header:             map[string]any{},
		HeaderJWE:          map[string]any{},
	}
}

// Parse is an overload for ParseCustom which accepts all normal algs including 'none'.
func Parse(tokenString string, keyFunc Keyfunc) (*Token, error) {
	// DEFAULT MISS ASVS v5.0.0-9.1.2: The allowlist must not have 'none', which this one does. A 'none' token is
	// refused unless the key function returns UnsafeAllowNoneSignatureType. ParseCustom takes the permitted algorithms.
	return ParseCustom(tokenString, keyFunc, SignatureAlgorithmsNone...)
}

// ParseCustom parses, validates, and returns a token. The keyFunc will receive the parsed token and should
// return the key for validating. If everything is kosher, err will be nil.
func ParseCustom(tokenString string, keyFunc Keyfunc, algs ...jose.SignatureAlgorithm) (token *Token, err error) {
	return ParseCustomWithClaims(tokenString, MapClaims{}, keyFunc, algs...)
}

// ParseWithClaims is an overload for ParseCustomWithClaims which accepts all normal algs including 'none'.
func ParseWithClaims(tokenString string, claims MapClaims, keyFunc Keyfunc) (token *Token, err error) {
	// DEFAULT MISS ASVS v5.0.0-9.1.2: The allowlist must not have 'none', which this one does. A 'none' token is
	// refused unless the key function returns UnsafeAllowNoneSignatureType. ParseCustomWithClaims takes the permitted
	// algorithms.
	return ParseCustomWithClaims(tokenString, claims, keyFunc, SignatureAlgorithmsNone...)
}

// ParseCustomWithClaims parses, validates, and returns a token with its respective claims. The keyFunc will receive the parsed token and should
// return the key for validating. If everything is kosher, err will be nil.
func ParseCustomWithClaims(tokenString string, claims MapClaims, keyFunc Keyfunc, algs ...jose.SignatureAlgorithm) (token *Token, err error) {
	return ParseCustomWithClaimsOptions(tokenString, claims, keyFunc, algs)
}

// ParseCustomWithClaimsOptions is ParseCustomWithClaims validating the claims with opts, such as a clock skew, so a token
// whose claims pass with them is returned as valid.
func ParseCustomWithClaimsOptions(tokenString string, claims MapClaims, keyFunc Keyfunc, algs []jose.SignatureAlgorithm, opts ...ClaimValidationOption) (token *Token, err error) {
	var parsed *jwt.JSONWebToken

	if claims == nil {
		claims = MapClaims{}
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The token is not parsed when its 'alg' is not
	// one of algs.
	if parsed, err = jwt.ParseSigned(tokenString, algs); err != nil {
		return &Token{Claims: MapClaims(nil)}, &ValidationError{Errors: ValidationErrorMalformed, Inner: err}
	}

	// The Keyfunc requires the unverified claims to be set on the Token; they are verified with the returned key
	// below. go-jose supports only structs or maps, not alias types from maps.
	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return &Token{Claims: MapClaims(nil)}, &ValidationError{Errors: ValidationErrorClaimsInvalid, Inner: err}
	}

	// creates an unsafe token.
	if token, err = newToken(parsed, claims); err != nil {
		return &Token{Claims: MapClaims(nil)}, err
	}

	// ASVS v5.0.0-16.5.3: Fail closed. A token without a key function is not verified and is an error.
	if keyFunc == nil {
		return token, &ValidationError{Errors: ValidationErrorUnverifiable, text: "no Keyfunc was provided."}
	}

	var key any

	// ASVS v5.0.0-16.5.3: Fail closed. An error of the key function means the token is not valid.
	if key, err = keyFunc(token); err != nil {
		// keyFunc returned an error.
		if ve, ok := errors.AsType[*ValidationError](err); ok {
			return token, ve
		}

		return token, &ValidationError{Errors: ValidationErrorUnverifiable, Inner: err}
	}

	// ASVS v5.0.0-16.5.3: Fail closed. A missing key is an invalid signature, and not a token without one.
	if key == nil {
		return token, &ValidationError{Errors: ValidationErrorSignatureInvalid, text: "keyfunc returned a nil verification key"}
	}
	// go-jose requires a pointer to the public key to verify the signature.
	key = pointer(key)

	// verify signature with returned key.
	_, validNoneKey := key.(*unsafeNoneMagicConstant)
	// ASVS v5.0.0-9.1.1: The signature is verified before the token is accepted. It is only skipped for 'none' when the
	// key function returned UnsafeAllowNoneSignatureType.
	if token.SignatureAlgorithm != SigningMethodNone || !validNoneKey {
		if err = parsed.Claims(key, &claims); err != nil {
			return token, &ValidationError{Errors: ValidationErrorSignatureInvalid, text: err.Error()}
		}
	}

	// Validate claims
	// This validation is performed to be backwards compatible
	// with jwt-go library behavior.
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. The 'exp', 'nbf' and 'iat' claims are
	// checked when they are present.
	if err = claims.Valid(opts...); err != nil {
		if _, ok := errors.AsType[*ValidationError](err); !ok {
			err = &ValidationError{Inner: err, Errors: ValidationErrorClaimsInvalid}
		}

		return token, err
	}

	token.valid = true

	return token, nil
}

// Token represents a JWT Token.
type Token struct {
	KeyID                string
	SignatureAlgorithm   jose.SignatureAlgorithm // alg (JWS).
	EncryptionKeyID      string
	KeyAlgorithm         jose.KeyAlgorithm         // alg (JWE).
	ContentEncryption    jose.ContentEncryption    // enc (JWE).
	CompressionAlgorithm jose.CompressionAlgorithm // zip (JWE).

	Header    map[string]any
	HeaderJWE map[string]any

	Claims Claims

	parsedToken *jwt.JSONWebToken

	valid bool
}

// IsSignatureValid informs if the token was verified against a given verification key
// and claims are valid.
func (t *Token) IsSignatureValid() bool {
	return t.valid
}

// UnsafeClaimsWithoutVerification decodes the JWT Claims Set of a parsed token into each dest without verifying the
// token. Unlike Claims, which holds every number as an integer or a float, dest controls how values decode, so a
// [json.RawMessage] keeps a member exactly as it was signed.
func (t *Token) UnsafeClaimsWithoutVerification(dest ...any) (err error) {
	if t == nil || t.parsedToken == nil {
		return errorsx.WithStack(errors.New("the token was not parsed"))
	}

	return t.parsedToken.UnsafeClaimsWithoutVerification(dest...)
}

func (t *Token) toSignedJoseHeader() (header map[jose.HeaderKey]any) {
	header = map[jose.HeaderKey]any{
		JSONWebTokenHeaderType: JSONWebTokenTypeJWT,
	}

	for k, v := range t.Header {
		header[jose.HeaderKey(k)] = v
	}

	return header
}

func (t *Token) toEncryptedJoseHeader() (header map[jose.HeaderKey]any) {
	header = map[jose.HeaderKey]any{
		JSONWebTokenHeaderType:        JSONWebTokenTypeJWT,
		JSONWebTokenHeaderContentType: JSONWebTokenTypeJWT,
	}

	for k, v := range t.HeaderJWE {
		header[jose.HeaderKey(k)] = v
	}

	return header
}

// SetJWS sets the JWS output values. A 'kid' in the header is ignored, as the 'kid' header parameter identifies the
// key that secures the JWS and is taken from that key. See RFC 7515 Section 4.1.4.
func (t *Token) SetJWS(header Mapper, claims Claims, kid string, alg jose.SignatureAlgorithm) {
	assign(t.Header, header.ToMap())

	delete(t.Header, JSONWebTokenHeaderKeyIdentifier)

	t.KeyID = kid
	t.SignatureAlgorithm = alg

	t.Claims = claims
}

// SetJWE sets the JWE output values. A 'kid' in the header is ignored, as the 'kid' header parameter identifies the
// key the CEK is encrypted to and is taken from that key. See RFC 7516 Section 4.1.6.
func (t *Token) SetJWE(header Mapper, kid string, alg jose.KeyAlgorithm, enc jose.ContentEncryption, zip jose.CompressionAlgorithm) {
	assign(t.HeaderJWE, header.ToMap())

	delete(t.HeaderJWE, JSONWebTokenHeaderKeyIdentifier)

	t.EncryptionKeyID = kid
	t.KeyAlgorithm = alg
	t.ContentEncryption = enc
	t.CompressionAlgorithm = zip
}

// AssignJWE assigns values derived from the JWE decryption process to the Token.
func (t *Token) AssignJWE(jwe *jose.JSONWebEncryption) {
	if jwe == nil {
		return
	}

	t.HeaderJWE = map[string]any{
		JSONWebTokenHeaderAlgorithm: jwe.Header.Algorithm,
	}

	if jwe.Header.KeyID != "" {
		t.HeaderJWE[JSONWebTokenHeaderKeyIdentifier] = jwe.Header.KeyID
		t.EncryptionKeyID = jwe.Header.KeyID
	}

	for header, value := range jwe.Header.ExtraHeaders {
		h := string(header)

		t.HeaderJWE[h] = value

		switch h {
		case JSONWebTokenHeaderEncryptionAlgorithm:
			if v, ok := value.(string); ok {
				t.ContentEncryption = jose.ContentEncryption(v)
			}
		case JSONWebTokenHeaderCompressionAlgorithm:
			if v, ok := value.(string); ok {
				t.CompressionAlgorithm = jose.CompressionAlgorithm(v)
			}
		}
	}

	t.KeyAlgorithm = jose.KeyAlgorithm(jwe.Header.Algorithm)
}

// CompactEncrypted serializes this token as a Compact Encrypted string, and returns the token string, signature, and
// an error if one occurred. The JWE 'cty' header is 'JWT' unless HeaderJWE sets it, as a Nested JWT requires. See
// RFC 7519 Section 5.2.
func (t *Token) CompactEncrypted(keySig, keyEnc any) (tokenString, signature string, err error) {
	var (
		signed string
	)

	if signed, signature, err = t.CompactSigned(keySig); err != nil {
		return "", "", err
	}

	rcpt := jose.Recipient{
		Algorithm: t.KeyAlgorithm,
		Key:       keyEnc,
	}

	opts := &jose.EncrypterOptions{
		Compression:  t.CompressionAlgorithm,
		ExtraHeaders: t.toEncryptedJoseHeader(),
	}

	var encrypter jose.Encrypter

	if encrypter, err = jose.NewEncrypter(t.ContentEncryption, rcpt, opts); err != nil {
		return "", "", fmt.Errorf("error initializing jwt encrypter using key algorithm '%s' and content encryption '%s' and key id '%s': %w", t.KeyAlgorithm, t.ContentEncryption, t.KeyID, errorsx.WithStack(err))
	}

	var token *jose.JSONWebEncryption

	if token, err = encrypter.Encrypt([]byte(signed)); err != nil {
		return "", "", fmt.Errorf("error encrypting jwt using key algorithm '%s' and content encryption '%s' and key id '%s': %w", t.KeyAlgorithm, t.ContentEncryption, t.KeyID, errorsx.WithStack(err))
	}

	if tokenString, err = token.CompactSerialize(); err != nil {
		return "", "", errorsx.WithStack(err)
	}

	return tokenString, signature, nil
}

// CompactSigned serializes this token as a Compact Signed string, and returns the token string, signature, and
// an error if one occurred.
func (t *Token) CompactSigned(k any) (tokenString, signature string, err error) {
	if tokenString, err = t.CompactSignedString(k); err != nil {
		return "", "", err
	}

	if signature, err = getJWTSignature(tokenString); err != nil {
		return "", "", err
	}

	return tokenString, signature, nil
}

// CompactSignedString provides a compatible `jwt-go` Token.CompactSigned method
//
// > Get the complete, signed token.
func (t *Token) CompactSignedString(k any) (tokenString string, err error) {
	if isUnsafeNoneMagicConstant(k) {
		return unsignedToken(t)
	}

	key := jose.SigningKey{
		Algorithm: t.SignatureAlgorithm,
		Key:       k,
	}

	opts := &jose.SignerOptions{ExtraHeaders: t.toSignedJoseHeader()}

	var signer jose.Signer

	if signer, err = jose.NewSigner(key, opts); err != nil {
		return "", fmt.Errorf("error signing jwt using alg '%s' and kid '%s': %w", t.SignatureAlgorithm, t.KeyID, errorsx.WithStack(err))
	}

	// go-jose serializes only explicit maps or structs as claims, not type aliases from maps.
	if tokenString, err = jwt.Signed(signer).Claims(t.Claims.ToMapClaims().ToMap()).Serialize(); err != nil {
		return "", &ValidationError{Errors: ValidationErrorClaimsInvalid, Inner: err}
	}

	return tokenString, nil
}

// Valid validates the token headers given various input options. This does not validate any claims. The JWE 'cty'
// header of a Nested JWT must be 'JWT' as required by RFC 7519 Section 5.2. The JWE 'typ' header is optional as
// described in RFC 7519 Section 5.1, and when present must be 'JWT' or one of the types given to ValidateTypes.
//
//nolint:gocyclo
func (t *Token) Valid(opts ...HeaderValidationOption) (err error) {
	vopts := &HeaderValidationOptions{
		types: []string{JSONWebTokenTypeJWT},
	}

	for _, opt := range opts {
		opt(vopts)
	}

	vErr := new(ValidationError)

	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. One which was not verified is never valid.
	if !t.valid {
		vErr.Inner = errors.New("token has an invalid or unverified signature")
		vErr.Errors |= ValidationErrorSignatureInvalid
	}

	if t.HeaderJWE != nil && (t.KeyAlgorithm != "" || t.ContentEncryption != "") {
		// ASVS v5.0.0-9.2.2: The type of a token is checked. The 'typ' of the JWE must be one of the expected types.
		if raw, ok := t.HeaderJWE[JSONWebTokenHeaderType]; ok && !validateTokenTypeValue(raw, append([]string{JSONWebTokenTypeJWT}, vopts.types...)...) {
			vErr.Inner = errors.New("token was encrypted with invalid typ")
			vErr.Errors |= ValidationErrorHeaderEncryptionTypeInvalid
		}

		// ASVS v5.0.0-9.2.2: The type of a token is checked. The content of the JWE must be a JWT.
		if !validateTokenTypeValue(t.HeaderJWE[JSONWebTokenHeaderContentType], consts.JSONWebTokenTypeJWT) {
			vErr.Inner = errors.New("token was encrypted with an invalid cty")
			vErr.Errors |= ValidationErrorHeaderContentTypeInvalid
		}
	}

	if len(vopts.types) != 0 {
		// ASVS v5.0.0-9.2.2: The type of a token is checked. The 'typ' of the JWS must be one of the expected types.
		if !validateTokenType(vopts.types, t.Header, vopts.allowEmptyType) {
			vErr.Inner = errors.New("token was signed with an invalid typ")
			vErr.Errors |= ValidationErrorHeaderTypeInvalid
		}
	}

	if len(vopts.alg) != 0 {
		// ASVS v5.0.0-9.1.2: Only the expected algorithm is accepted, with an option which names it.
		if vopts.alg != string(t.SignatureAlgorithm) {
			vErr.Inner = errors.New("token was signed with an invalid alg")
			vErr.Errors |= ValidationErrorHeaderAlgorithmInvalid
		}
	}

	if len(vopts.kid) != 0 {
		if vopts.kid != t.KeyID {
			vErr.Inner = errors.New("token was signed with an invalid kid")
			vErr.Errors |= ValidationErrorHeaderKeyIDInvalid
		}
	}

	if len(vopts.keyAlg) != 0 && len(t.KeyAlgorithm) != 0 {
		if vopts.keyAlg != string(t.KeyAlgorithm) {
			vErr.Inner = errors.New("token was encrypted with an invalid alg")
			vErr.Errors |= ValidationErrorHeaderKeyAlgorithmInvalid
		}
	}

	if len(vopts.contentEnc) != 0 && (len(t.ContentEncryption) != 0 || len(t.KeyAlgorithm) != 0) {
		if vopts.contentEnc != string(t.ContentEncryption) {
			vErr.Inner = errors.New("token was encrypted with an invalid enc")
			vErr.Errors |= ValidationErrorHeaderContentEncryptionInvalid
		}
	}

	if len(vopts.kidEnc) != 0 && len(t.EncryptionKeyID) != 0 {
		if vopts.kidEnc != t.EncryptionKeyID {
			vErr.Inner = errors.New("token was encrypted with an invalid kid")
			vErr.Errors |= ValidationErrorHeaderEncryptionKeyIDInvalid
		}
	}

	if vErr.valid() {
		return nil
	}

	return vErr
}

// IsJWTProfileAccessToken returns true if the token is a JWT Profile Access Token.
func (t *Token) IsJWTProfileAccessToken() (ok bool) {
	var raw any

	// ASVS v5.0.0-9.2.2: The type of a token is checked. The content of an encrypted access token must be a JWT.
	if len(t.HeaderJWE) > 0 && !validateTokenTypeValue(t.HeaderJWE[JSONWebTokenHeaderContentType], JSONWebTokenTypeJWT) {
		return false
	}

	if raw, ok = t.Header[JSONWebTokenHeaderType]; !ok {
		return false
	}

	// ASVS v5.0.0-9.2.2: The type of a token is checked. Only 'at+jwt' is an access token, so an ID Token is not one.
	return validateTokenTypeValue(raw, JSONWebTokenTypeAccessToken)
}

// HeaderValidationOption configures HeaderValidationOptions.
type HeaderValidationOption func(opts *HeaderValidationOptions)

// HeaderValidationOptions holds the options used when validating token headers.
type HeaderValidationOptions struct {
	allowEmptyType bool
	types          []string
	alg            string
	kid            string
	kidEnc         string
	keyAlg         string
	contentEnc     string
}

// ValidateAllowEmptyType sets whether a signed token without a 'typ' header is accepted as a 'JWT'. It does not affect
// the JWE 'typ' header of a Nested JWT.
func ValidateAllowEmptyType(value bool) HeaderValidationOption {
	return func(opts *HeaderValidationOptions) {
		opts.allowEmptyType = value
	}
}

// ValidateTypes sets the accepted 'typ' header values of the signed token, replacing the default of 'JWT'. The JWE
// 'typ' header of a Nested JWT, when present, is accepted with any of these values or 'JWT'.
func ValidateTypes(types ...string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.types = types
	}
}

// ValidateKeyID requires the 'kid' header of the signed token to equal kid.
func ValidateKeyID(kid string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.kid = kid
	}
}

// ValidateAlgorithm requires the 'alg' header of the signed token to equal alg.
func ValidateAlgorithm(alg string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.alg = alg
	}
}

// ValidateEncryptionKeyID requires the 'kid' header of the encrypted token to equal kid. A token which is not encrypted
// is not checked.
func ValidateEncryptionKeyID(kid string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.kidEnc = kid
	}
}

// ValidateKeyAlgorithm requires the 'alg' header of the encrypted token to equal alg. A token which is not encrypted is
// not checked.
func ValidateKeyAlgorithm(alg string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.keyAlg = alg
	}
}

// ValidateContentEncryption requires the 'enc' header of the encrypted token to equal enc. A token which is not
// encrypted is not checked.
func ValidateContentEncryption(enc string) HeaderValidationOption {
	return func(validator *HeaderValidationOptions) {
		validator.contentEnc = enc
	}
}

func unsignedToken(token *Token) (tokenString string, err error) {
	token.Header[JSONWebTokenHeaderAlgorithm] = JSONWebTokenAlgNone

	if _, ok := token.Header[JSONWebTokenHeaderType]; !ok {
		token.Header[JSONWebTokenHeaderType] = JSONWebTokenTypeJWT
	}

	var (
		hbytes, bbytes []byte
	)

	if hbytes, err = json.Marshal(&token.Header); err != nil {
		return "", errorsx.WithStack(err)
	}

	if bbytes, err = json.Marshal(&token.Claims); err != nil {
		return "", errorsx.WithStack(err)
	}

	return fmt.Sprintf("%s.%s.", base64.RawURLEncoding.EncodeToString(hbytes), base64.RawURLEncoding.EncodeToString(bbytes)), nil
}

func newToken(parsedToken *jwt.JSONWebToken, claims MapClaims) (*Token, error) {
	token := &Token{Claims: claims, parsedToken: parsedToken}

	if token.Claims == nil {
		token.Claims = MapClaims{}
	}

	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. More than one is refused, so none is left unverified.
	if len(parsedToken.Headers) != 1 {
		return nil, &ValidationError{text: fmt.Sprintf("only one header supported, got %v", len(parsedToken.Headers)), Errors: ValidationErrorMalformed}
	}

	// copy headers.
	h := parsedToken.Headers[0]
	token.Header = map[string]any{
		JSONWebTokenHeaderAlgorithm: h.Algorithm,
	}

	token.SignatureAlgorithm = jose.SignatureAlgorithm(h.Algorithm)

	if h.KeyID != "" {
		token.Header[consts.JSONWebTokenHeaderKeyIdentifier] = h.KeyID
		token.KeyID = h.KeyID
	}

	for k, v := range h.ExtraHeaders {
		token.Header[string(k)] = v
	}

	return token, nil
}

func pointer(v any) any {
	if reflect.ValueOf(v).Kind() != reflect.Pointer {
		value := reflect.New(reflect.ValueOf(v).Type())
		value.Elem().Set(reflect.ValueOf(v))

		return value.Interface()
	}

	return v
}

func validateTokenType(values []string, header map[string]any, allowEmpty bool) bool {
	var (
		raw any
		ok  bool
	)

	if raw, ok = header[consts.JSONWebTokenHeaderType]; !ok {
		// Only allow the JWT typ to be empty explicitly. In addition if it's allowed we must assume the media type
		// is JWT for safety so unless it's allowed we should return a validation error here.
		// ASVS v5.0.0-9.2.2: The type of a token is checked. A missing 'typ' is only accepted when the caller permits
		// it and expects a plain JWT.
		if !allowEmpty || !slicesx.ContainsFold(values, consts.JSONWebTokenTypeJWT) {
			return false
		}

		// Assume JWT if not present.
		return validateTokenTypeValue(consts.JSONWebTokenTypeJWT, values...)
	}

	return validateTokenTypeValue(raw, values...)
}

// IsTokenType reports whether the 'typ' header value raw is one of values, comparing media types without regard to case
// and treating a value without a '/' as having the 'application/' prefix.
//
// See: https://www.rfc-editor.org/rfc/rfc7515#section-4.1.9
func IsTokenType(raw any, values ...string) bool {
	return validateTokenTypeValue(raw, values...)
}

func validateTokenTypeValue(raw any, values ...string) bool {
	var (
		typ string
		ok  bool
	)

	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A 'typ' which is not a string is refused.
	if typ, ok = raw.(string); !ok {
		return false
	}

	typ = mediaTypeFromTypeHeader(typ)

	for _, t := range values {
		// Media type names are not case-sensitive, and a value without a '/' is the media type with the 'application/'
		// prefix.
		//
		// See: https://www.rfc-editor.org/rfc/rfc7515#section-4.1.9
		// See: https://www.rfc-editor.org/rfc/rfc8725#section-3.11
		if strings.EqualFold(mediaTypeFromTypeHeader(t), typ) {
			return true
		}
	}

	return false
}

func mediaTypeFromTypeHeader(typ string) string {
	if strings.Contains(typ, "/") {
		return typ
	}

	return "application/" + typ
}

func isUnsafeNoneMagicConstant(k any) bool {
	switch key := k.(type) {
	case unsafeNoneMagicConstant:
		return true
	case jose.JSONWebKey:
		if _, ok := key.Key.(unsafeNoneMagicConstant); ok {
			return true
		}
	case *jose.JSONWebKey:
		if _, ok := key.Key.(unsafeNoneMagicConstant); ok {
			return true
		}
	}

	return false
}
