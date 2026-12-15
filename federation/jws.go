// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf16"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/jwkset"
)

const maxJSONDepth = 32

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

	if raw, err = base64.RawURLEncoding.Strict().DecodeString(segment); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT header is not base64url encoded.").WithCause(err)
	}

	parsed = &parsedJWS{}

	if parsed.header, err = decodeObject(raw); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The JWT header is not a JSON object without duplicate member names.").WithCause(err)
	}

	for _, name := range []string{headerJWK, headerCritical, headerBase64} {
		if _, ok := parsed.header[name]; ok {
			return nil, ErrInvalidRequest.WithDescription("The JWT has the header parameter '%s' which is not permitted.", name)
		}
	}

	var value string

	if value, err = headerString(parsed.header, headerAlgorithm); err != nil {
		return nil, err
	}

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

	if err = jwkset.ValidateRSAKeySize(&key); err != nil {
		return ErrInvalidRequest.WithDescription("The JWT is signed with a key which is not usable.").WithCause(err)
	}

	var payload []byte

	if payload, err = p.jws.Verify(&key); err != nil {
		return ErrInvalidRequest.WithDescription("The JWT signature is not valid.").WithCause(fmt.Errorf("federation: the signature could not be verified: %w", err))
	}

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

	if decodesIntoStruct(reflect.TypeOf(v), map[reflect.Type]struct{}{}) {
		return fmt.Errorf("federation: the type %T is decoded into a struct, which matches member names without regard to case", v)
	}

	if target.Kind() != reflect.Pointer || target.IsNil() {
		return fmt.Errorf("federation: the type %T is not a pointer which can be decoded into", v)
	}

	if !utf8.Valid(data) {
		return errors.New("federation: the JSON text is not UTF-8")
	}

	if err = checkSurrogates(data); err != nil {
		return err
	}

	if err = checkMemberNames(data); err != nil {
		return err
	}

	decoder := json.NewDecoder(bytes.NewReader(data))

	decoder.UseNumber()

	decoded := reflect.New(target.Type().Elem())

	if err = decoder.Decode(decoded.Interface()); err != nil {
		return fmt.Errorf("federation: the JSON value could not be decoded: %w", err)
	}

	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("federation: the JSON text has more than one JSON value")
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

func checkSurrogates(data []byte) (err error) {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}

		r, ok := escapedUnit(data[i:])
		if !ok {
			i++

			continue
		}

		i += 5

		if !utf16.IsSurrogate(r) {
			continue
		}

		if low, ok := escapedUnit(data[i+1:]); r >= 0xDC00 || !ok || low < 0xDC00 || !utf16.IsSurrogate(low) {
			return errors.New("federation: the JSON text has an escaped surrogate which is not part of a surrogate pair")
		}

		i += 6
	}

	return nil
}

func escapedUnit(data []byte) (r rune, ok bool) {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0, false
	}

	n, err := strconv.ParseUint(string(data[2:6]), 16, 16)
	if err != nil {
		return 0, false
	}

	return rune(n), true
}

func checkMemberNames(data []byte) (err error) {
	var (
		walk  memberWalk
		token json.Token
	)

	decoder := json.NewDecoder(bytes.NewReader(data))

	decoder.UseNumber()

	for {
		if token, err = decoder.Token(); err != nil {
			break
		}

		if err = walk.next(token); err != nil {
			return err
		}
	}

	switch {
	case !errors.Is(err, io.EOF) || len(walk.stack) != 0:
		return fmt.Errorf("federation: the JSON text is not valid: %w", err)
	case !walk.done:
		return errors.New("federation: the JSON text has no JSON value")
	default:
		return nil
	}
}

type memberWalk struct {
	stack []memberFrame
	done  bool
}

type memberFrame struct {
	names map[string]struct{}
	name  bool
}

func (w *memberWalk) next(token json.Token) (err error) {
	if w.done {
		return errors.New("federation: the JSON text has more than one JSON value")
	}

	top := len(w.stack) - 1

	switch {
	case token == json.Delim('}') || token == json.Delim(']'):
		if top < 0 {
			return errors.New("federation: the JSON text is not valid: a value is closed which was not opened")
		}

		w.stack, top = w.stack[:top], top-1
	case top >= 0 && w.stack[top].names != nil && w.stack[top].name:
		return w.stack[top].add(token)
	case token == json.Delim('{'):
		return w.open(memberFrame{names: map[string]struct{}{}, name: true})
	case token == json.Delim('['):
		return w.open(memberFrame{})
	}

	if top < 0 {
		if token == nil {
			return errors.New("federation: the JSON value is null")
		}

		w.done = true
	} else if w.stack[top].names != nil {
		w.stack[top].name = true
	}

	return nil
}

func (w *memberWalk) open(frame memberFrame) (err error) {
	if len(w.stack) == maxJSONDepth {
		return fmt.Errorf("federation: the JSON text is nested more than %d levels", maxJSONDepth)
	}

	w.stack = append(w.stack, frame)

	return nil
}

func (f *memberFrame) add(token json.Token) (err error) {
	name, ok := token.(string)
	if !ok {
		return errors.New("federation: the JSON text is not valid: a member name is not a string")
	}

	if _, ok = f.names[name]; ok {
		return fmt.Errorf("federation: the JSON text has the duplicate member name '%s'", name)
	}

	f.names[name] = struct{}{}
	f.name = false

	return nil
}
