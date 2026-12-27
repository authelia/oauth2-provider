// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/jwkset"
	"authelia.com/provider/oauth2/internal/strictjson"
)

type parsedJWS struct {
	kid     string
	alg     jose.SignatureAlgorithm
	header  map[string]json.RawMessage
	payload []byte

	jws      *jose.JSONWebSignature
	verified atomic.Bool
}

func parseJWS(compact, typ string, opts *Options) (parsed *parsedJWS, err error) {
	return parseTypedJWS(compact, exactType(typ), opts)
}

func exactType(typ string) (check func(header map[string]json.RawMessage) (err error)) {
	return func(header map[string]json.RawMessage) (err error) {
		var value string

		if value, err = headerString(header, headerType); err != nil {
			return err
		}

		// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type before its contents are used. The 'typ' is
		// exactly the one of the token which is expected, and is never absent.
		if typ == "" || value != typ {
			return ErrInvalidRequest.WithDescription("The JWT header parameter 'typ' is not '%s'.", typ)
		}

		return nil
	}
}

func parseTypedJWS(compact string, checkType func(header map[string]json.RawMessage) (err error), opts *Options) (parsed *parsedJWS, err error) {
	segments := strings.Split(compact, ".")

	if len(segments) != 3 {
		return nil, ErrInvalidRequest.WithDescription("The JWT is not a JWS in the JWS Compact Serialization.")
	}

	algorithms := opts.algorithms()

	if parsed, err = parseJWSHeader(segments[0], checkType, algorithms); err != nil {
		return nil, err
	}

	if parsed.jws, err = jose.ParseSignedCompact(compact, algorithms); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT is not a JWS in the JWS Compact Serialization.").WithCause(err)
	}

	// ASVS v5.0.0-1.5.3: Parsers of one data type behave consistently. A header which the JOSE library read with
	// another 'kid' or 'alg' is refused.
	if len(parsed.jws.Signatures) != 1 || parsed.jws.Signatures[0].Protected.KeyID != parsed.kid || parsed.jws.Signatures[0].Protected.Algorithm != string(parsed.alg) {
		return nil, ErrInvalidRequest.WithDescription("The JWT is not a JWS in the JWS Compact Serialization.")
	}

	parsed.payload = parsed.jws.UnsafePayloadWithoutVerification()

	if _, err = decodeObject(parsed.payload); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT payload is not a JSON object without duplicate member names.").WithCause(err)
	}

	return parsed, nil
}

func parseJWSHeader(segment string, checkType func(header map[string]json.RawMessage) (err error), algorithms []jose.SignatureAlgorithm) (parsed *parsedJWS, err error) {
	var raw []byte

	// ASVS v5.0.0-1.5.3: Parsers of one data type behave consistently. Only the strict base64url encoding is accepted.
	if raw, err = base64.RawURLEncoding.Strict().DecodeString(segment); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT header is not base64url encoded.").WithCause(err)
	}

	parsed = &parsedJWS{}

	if parsed.header, err = decodeObject(raw); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT header is not a JSON object without duplicate member names.").WithCause(err)
	}

	for _, name := range []string{headerJWK, headerCritical, headerBase64} {
		// ASVS v5.0.0-9.1.3: Tokens do not specify the keys which verify them. A 'jwk' header parameter is refused, and
		// 'jku' and 'x5u' are never read: a key comes from the keys of the caller.
		if _, ok := parsed.header[name]; ok {
			return nil, ErrInvalidRequest.WithDescription("The JWT has the header parameter '%s' which is not permitted.", name)
		}
	}

	var value string

	if value, err = headerString(parsed.header, headerAlgorithm); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify self-contained tokens. The 'alg' is compared with it
	// before the signature is checked.
	if parsed.alg = jose.SignatureAlgorithm(value); !slices.Contains(algorithms, parsed.alg) {
		return nil, ErrInvalidRequest.WithDescription("The JWT header parameter 'alg' is not an accepted signature algorithm.")
	}

	if err = checkType(parsed.header); err != nil {
		return nil, err
	}

	if parsed.kid, err = headerString(parsed.header, headerKeyID); err != nil {
		return nil, err
	}

	return parsed, nil
}

func (p *parsedJWS) verify(keys *jose.JSONWebKeySet) (err error) {
	if p == nil || p.jws == nil {
		return ErrInvalidRequest.WithCause(errors.New("federation: the JWS was not parsed"))
	}

	var matches []jose.JSONWebKey

	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted sources. The 'kid' selects exactly one of the
	// keys which the caller trusts for the issuer, and no match or several are refused.
	if keys != nil && p.kid != "" {
		matches = keys.Key(p.kid)
	}

	switch len(matches) {
	case 0:
		return ErrInvalidRequest.WithDescription("The JWT is signed with a key which is not known.").WithCause(fmt.Errorf("federation: no key has the 'kid' value '%s'", p.kid))
	case 1:
		break
	default:
		return ErrInvalidRequest.WithDescription("The JWT is signed with a key which is not known.").WithCause(fmt.Errorf("federation: more than one key has the 'kid' value '%s'", p.kid))
	}

	key := matches[0].Public()

	if !key.Valid() {
		return ErrInvalidRequest.WithDescription("The JWT is signed with a key which is not usable.").WithCause(fmt.Errorf("federation: the key with the 'kid' value '%s' has no public key", p.kid))
	}

	// MISS ASVS v5.0.0-11.2.3: Cryptographic primitives have at least 128 bits of security. A signature of an RSA key
	// from 2048 bits is accepted, which is about 112 bits: 3072 bits are needed. No option raises the minimum.
	if err = jwkset.ValidateRSAKeySize(&key); err != nil {
		return ErrInvalidRequest.WithDescription("The JWT is signed with a key which is not usable.").WithCause(err)
	}

	var payload []byte

	// ASVS v5.0.0-9.1.1: Self-contained tokens are validated by their digital signature before their contents are
	// accepted. A statement counts as verified only after this succeeded.
	if payload, err = p.jws.Verify(&key); err != nil {
		return ErrInvalidRequest.WithDescription("The JWT signature is not valid.").WithCause(fmt.Errorf("federation: the signature could not be verified: %w", err))
	}

	// ASVS v5.0.0-9.1.1: Self-contained tokens are validated by their digital signature. The Claims which were parsed
	// are the bytes which were signed.
	if !bytes.Equal(payload, p.payload) {
		return ErrInvalidRequest.WithDescription("The JWT signature is not valid.").WithCause(errors.New("federation: the signature is not over the parsed payload"))
	}

	p.verified.Store(true)

	return nil
}

func headerString(header map[string]json.RawMessage, name string) (value string, err error) {
	var v any

	if raw, ok := header[name]; ok {
		if err = json.Unmarshal(raw, &v); err != nil {
			return "", ErrInvalidRequest.WithDescription("The JWT header parameter '%s' is not a string.", name).WithCause(err)
		}
	}

	// ASVS v5.0.0-15.3.5: Variables are of the correct type. A header parameter which is not a string is refused and is
	// not converted.
	if value, _ = v.(string); value == "" {
		return "", ErrInvalidRequest.WithDescription("The JWT header parameter '%s' is not a string with a value.", name)
	}

	return value, nil
}

func decodeObject(data []byte) (object map[string]json.RawMessage, err error) {
	if err = decodeStrict(data, &object); err != nil {
		return nil, err
	}

	return object, nil
}

func refuseNull(data []byte) (err error) {
	if string(bytes.TrimSpace(data)) == jsonNull {
		return errors.New("federation: the JSON value is null")
	}

	return nil
}

func decodeString(data []byte) (value string, err error) {
	var v any

	if err = decodeStrict(data, &v); err != nil {
		return "", err
	}

	// ASVS v5.0.0-15.3.5: Variables are of the correct type. A JSON value which is not a string is refused and is not
	// converted.
	value, ok := v.(string)
	if !ok {
		return "", errors.New("federation: the JSON value is not a string")
	}

	return value, nil
}

func decodeStrings(data []byte) (values []string, err error) {
	var v any

	if err = decodeStrict(data, &v); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.3.5: Variables are of the correct type. A JSON value which is not an array of strings is refused
	// and is not converted.
	elements, ok := v.([]any)
	if !ok {
		return nil, errors.New("federation: the JSON value is not an array")
	}

	values = make([]string, 0, len(elements))

	for _, element := range elements {
		value, ok := element.(string)
		if !ok {
			return nil, errors.New("federation: the JSON array has an element which is not a string")
		}

		values = append(values, value)
	}

	return values, nil
}

func decodeNumber(data []byte) (value json.Number, err error) {
	var v any

	if err = decodeStrict(data, &v); err != nil {
		return "", err
	}

	// ASVS v5.0.0-15.3.5: Variables are of the correct type. A JSON value which is not a number is refused, also a
	// string which has one.
	value, ok := v.(json.Number)
	if !ok {
		return "", errors.New("federation: the JSON value is not a number")
	}

	return value, nil
}

func decodeArray(data []byte) (elements []json.RawMessage, err error) {
	if err = decodeStrict(data, &elements); err != nil {
		return nil, err
	}

	if elements == nil {
		return nil, errors.New("federation: the JSON value is not an array")
	}

	return elements, nil
}

func decodeStrict(data []byte, v any) (err error) {
	target := reflect.ValueOf(v)

	// ASVS v5.0.0-1.5.3: JSON parsers behave consistently. No untrusted object is decoded into a struct, for which the
	// decoder would match member names without regard to case.
	if decodesIntoStruct(reflect.TypeOf(v), map[reflect.Type]struct{}{}) {
		return fmt.Errorf("federation: the type %T is decoded into a struct, which matches member names without regard to case", v)
	}

	if target.Kind() != reflect.Pointer || target.IsNil() {
		return fmt.Errorf("federation: the type %T is not a pointer which can be decoded into", v)
	}

	if err = checkJSON(data); err != nil {
		return err
	}

	decoded := reflect.New(target.Type().Elem())

	// ASVS v5.0.0-1.5.2: Deserialization of untrusted data is safe. JSON is decoded to plain values only, and duplicate
	// names and invalid UTF-8 are refused.
	if err = strictjson.UnmarshalUseNumber(data, decoded.Interface()); err != nil {
		return fmt.Errorf("federation: the JSON value could not be decoded: %w", err)
	}

	target.Elem().Set(decoded.Elem())

	return nil
}

func decodesIntoStruct(t reflect.Type, seen map[reflect.Type]struct{}) (decodes bool) {
	if t == nil {
		return false
	}

	if _, ok := seen[t]; ok {
		return false
	}

	seen[t] = struct{}{}

	switch t.Kind() {
	case reflect.Struct:
		return t != reflect.TypeFor[jose.JSONWebKeySet]() && t != reflect.TypeFor[jose.JSONWebKey]()
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return decodesIntoStruct(t.Elem(), seen)
	default:
		return false
	}
}

// checkJSON returns an error unless the data is a single JSON value other than null, nested at most maxJSONDepth levels.
// The decoder refuses a repeated member name, invalid UTF-8 and an escaped surrogate which is not part of a pair.
func checkJSON(data []byte) (err error) {
	var token jsontext.Token

	decoder := jsontext.NewDecoder(bytes.NewBuffer(data))

	for first := true; first || decoder.StackDepth() != 0; first = false {
		// ASVS v5.0.0-1.5.3: JSON parsers behave consistently. This decoder refuses duplicate member names and invalid
		// UTF-8, which parsers resolve in different ways.
		if token, err = decoder.ReadToken(); err != nil {
			return jsonError(err)
		}

		// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. JSON which is nested
		// too deeply is refused.
		if decoder.StackDepth() > maxJSONDepth {
			return fmt.Errorf("federation: the JSON text is nested more than %d levels", maxJSONDepth)
		}
	}

	if token.Kind() == 'n' {
		return errors.New("federation: the JSON value is null")
	}

	// ASVS v5.0.0-1.5.3: JSON parsers behave consistently. Data after the JSON value is refused.
	if _, err = decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return errors.New("federation: the JSON text has more than one JSON value")
	}

	return nil
}

func jsonError(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("federation: the JSON text has no JSON value")
	}

	if syntactic, ok := errors.AsType[*jsontext.SyntacticError](err); ok && errors.Is(err, jsontext.ErrDuplicateName) {
		return fmt.Errorf("federation: the JSON text has the duplicate member name '%s'", syntactic.JSONPointer.LastToken())
	}

	return fmt.Errorf("federation: the JSON text is not valid: %w", err)
}
