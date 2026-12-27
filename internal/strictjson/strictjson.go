// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package strictjson

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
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

// UnmarshalIntOrFloat is [Unmarshal] with each number decoded into an interface value as an int64 when it is a whole
// number which fits one, however it is written, and as a float64 otherwise. A number beyond a float64 is an error.
func UnmarshalIntOrFloat(data []byte, v any) (err error) {
	return json.Unmarshal(data, v, options, json.WithUnmarshalers(intOrFloatUnmarshaler))
}

func unmarshalNumber(decoder *jsontext.Decoder, v *any) (err error) {
	var literal string

	if literal, err = readNumber(decoder); err != nil {
		return err
	}

	*v = jsonv1.Number(literal)

	return nil
}

func unmarshalIntOrFloat(decoder *jsontext.Decoder, v *any) (err error) {
	var literal string

	if literal, err = readNumber(decoder); err != nil {
		return err
	}

	if i, err := strconv.ParseInt(literal, 10, 64); err == nil {
		*v = i

		return nil
	}

	var f float64

	// ASVS v5.0.0-1.4.2: Numeric overflow is prevented. A number a float64 cannot hold is an error.
	if f, err = strconv.ParseFloat(literal, 64); err != nil {
		return fmt.Errorf("the number '%s' is out of range", literal)
	}

	if isInt64(f, literal) {
		*v = int64(f)
	} else {
		*v = f
	}

	return nil
}

// readNumber reads the literal of a number, or returns [errors.ErrUnsupported] to leave any other kind of value to the
// default decoding.
func readNumber(decoder *jsontext.Decoder) (literal string, err error) {
	if decoder.PeekKind() != '0' {
		return "", errors.ErrUnsupported
	}

	var value jsontext.Value

	if value, err = decoder.ReadValue(); err != nil {
		return "", err
	}

	return string(value), nil
}

// isInt64 reports whether f, parsed from the literal, is a whole number which fits an int64. Literals other than the
// minimum int64 also round to it, including ones below it, so that value is only accepted when the literal is exact.
func isInt64(f float64, literal string) bool {
	// ASVS v5.0.0-1.4.2: Numeric overflow is prevented. A number is only converted to an int64 when it is whole and in
	// range.
	if f != math.Trunc(f) || f < math.MinInt64 || f >= -math.MinInt64 {
		return false
	}

	if f != math.MinInt64 {
		return true
	}

	r, ok := new(big.Rat).SetString(literal)

	return ok && r.IsInt() && r.Num().IsInt64() && r.Num().Int64() == math.MinInt64
}
