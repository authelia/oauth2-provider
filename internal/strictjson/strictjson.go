// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package strictjson decodes JSON from untrusted sources.
package strictjson

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// Unmarshal decodes a single JSON value as [jsonv1.Unmarshal] does, except that a repeated member name and invalid
// UTF-8 are errors, and a member name only matches a struct field when it is exactly equal. The matching does not
// extend to the values decoded by an UnmarshalJSON method.
//
// See: https://datatracker.ietf.org/doc/html/rfc8259#section-4
func Unmarshal(data []byte, v any) (err error) {
	return json.Unmarshal(data, v, options)
}

// UnmarshalUseNumber is [Unmarshal] with each number decoded into an interface value as a [jsonv1.Number].
func UnmarshalUseNumber(data []byte, v any) (err error) {
	return json.Unmarshal(data, v, options, json.WithUnmarshalers(numberUnmarshaler))
}

func unmarshalNumber(decoder *jsontext.Decoder, v *any) (err error) {
	if decoder.PeekKind() != '0' {
		return errors.ErrUnsupported
	}

	var value jsontext.Value

	if value, err = decoder.ReadValue(); err != nil {
		return err
	}

	*v = jsonv1.Number(value)

	return nil
}
