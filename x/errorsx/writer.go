// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package errorsx

import (
	"context"
	"encoding/json"
	stderr "errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2/internal/consts"
)

// WriteJSONError is a helper function for writing errors in various scenarios. Taken from github.com/ory/herodot.
// The body is taken from the error that supplies the status code where that error can be encoded, so the two always
// describe the same error.
func WriteJSONError(w http.ResponseWriter, r *http.Request, err error) {
	if c := StatusCodeCarrier(nil); stderr.As(err, &c) {
		WriteJSONErrorCode(w, r, c.StatusCode(), statusErrorValue(c, err))
	} else {
		WriteJSONErrorCode(w, r, http.StatusInternalServerError, err)
	}
}

// WriteJSONErrorCode is a helper function for writing errors in various scenarios. Taken from github.com/ory/herodot.
// The body is the first error in the tree of err, searched depth first as [errors.As] does, that implements
// [json.Marshaler] or RFCError, so a wrapped or joined RFC 6749 error still carries the 'error' member required by
// RFC 6749 Section 5.2.
func WriteJSONErrorCode(w http.ResponseWriter, r *http.Request, code int, err error) {
	if code == 0 {
		code = http.StatusInternalServerError
	}

	if errors.Is(r.Context().Err(), context.Canceled) {
		code = 499
	}

	// ASVS v5.0.0-4.1.1: A response has a Content-Type which matches its content, with the charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	w.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)
	w.WriteHeader(code)

	_ = json.NewEncoder(w).Encode(jsonErrorValue(err))
}

func statusErrorValue(carrier StatusCodeCarrier, err error) error {
	if e, ok := carrier.(error); ok {
		if found := findJSONError(e); found != nil {
			return found
		}
	}

	return err
}

func jsonErrorValue(err error) error {
	if found := findJSONError(err); found != nil {
		return found
	}

	return err
}

func findJSONError(err error) error {
	for err != nil {
		switch err.(type) {
		case json.Marshaler, RFCError:
			return err
		}

		switch e := err.(type) {
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		case interface{ Unwrap() []error }:
			for _, joined := range e.Unwrap() {
				if found := findJSONError(joined); found != nil {
					return found
				}
			}

			return nil
		default:
			return nil
		}
	}

	return nil
}

// Fields are the attributes of a WWW-Authenticate header.
type Fields map[string]string

// EncodeRFC6750 returns the fields as an RFC 6750 WWW-Authenticate header value for the Bearer scheme, with each field
// encoded as a quoted attribute, in the order of their names. A character which RFC 6750 does not permit in the scope,
// error, error_description or error_uri is replaced: a double quote with a single quote, and any other with a question
// mark. The value of any other field, such as the realm, is escaped, and only loses its control characters.
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-3
// See: https://www.rfc-editor.org/rfc/rfc9110#section-5.6.4
func (f Fields) EncodeRFC6750() string {
	items := make([]string, 0, len(f))

	for _, key := range slices.Sorted(maps.Keys(f)) {
		// ASVS v5.0.0-1.2.1: Output is encoded for its context. Each value is a quoted string of the header.
		items = append(items, fmt.Sprintf(`%s="%s"`, key, challengeValue(key, f[key])))
	}

	return fmt.Sprintf("Bearer %s", strings.Join(items, ", "))
}

func challengeValue(key, value string) string {
	switch key {
	case fieldScope, fieldError, fieldErrorDescription, fieldErrorURI:
		// ASVS v5.0.0-1.2.1: Output is encoded for its context. A character which RFC 6750 does not permit is replaced,
		// so a value cannot end its string or add a header.
		return strings.Map(challengeCharacter, value)
	default:
		// ASVS v5.0.0-1.2.1: Output is encoded for its context. Quotes and backslashes are escaped and control
		// characters are removed.
		return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(strings.Map(quotedCharacter, value))
	}
}

func quotedCharacter(r rune) rune {
	if (r < 0x20 && r != '\t') || r == 0x7F {
		return -1
	}

	return r
}

func challengeCharacter(r rune) rune {
	switch {
	case r == '"':
		return '\''
	case r < 0x20, r == '\\', r > 0x7E:
		return '?'
	default:
		return r
	}
}

// WriteRFC6750Error handles a RFC 6750 error response.
//
//nolint:gocyclo
func WriteRFC6750Error(w http.ResponseWriter, e any, extra Fields) {
	var (
		code   int
		fields = make(Fields)
		err    error
	)

	switch et := e.(type) {
	case error:
		err = et

		if rfc, ok := et.(RFCError); ok {
			if field := rfc.Error(); len(field) != 0 {
				fields[fieldError] = field
			}

			if field := rfc.GetDescription(); len(field) != 0 {
				fields[fieldErrorDescription] = field
			}

			if field := rfc.Reason(); len(field) != 0 {
				fields[fieldErrorHint] = field
			}

			code = rfc.StatusCode()
		} else {
			// MISS ASVS v5.0.0-16.5.1: A generic message must be returned for an unexpected error. The text of an error
			// which is not an RFCError is sent in the header, so the caller must not pass an internal error.
			fields[fieldError] = et.Error()
		}
	case map[string]any:
		for field, value := range et {
			if statusCode, ok := value.(int); ok && field == fieldStatusCode {
				code = statusCode
			} else {
				fields[field] = fmt.Sprintf("%s", value)

				if err != nil {
					continue
				}

				switch field {
				case fieldError, fieldErrorDescription:
					if ev, ok := value.(error); ok {
						err = ev
					}
				}
			}
		}

		if err != nil {
			break
		}

		if value, ok := fields[fieldErrorDescription]; ok {
			err = errors.New(value)
		} else if value, ok = fields[fieldError]; ok {
			err = errors.New(value)
		}
	case nil:
		break
	default:
		code = http.StatusBadRequest
		fields[fieldError] = "invalid_request"
		fields[fieldErrorDescription] = fmt.Sprintf("%s", e)
		err = errors.New(fields[fieldErrorDescription])
	}

	var ok bool

	for k, v := range extra {
		if _, ok = fields[k]; ok {
			continue
		}

		fields[k] = v
	}

	if code < http.StatusBadRequest || code > http.StatusForbidden {
		code = http.StatusBadRequest
	}

	w.Header().Set(consts.HeaderWWWAuthenticate, fields.EncodeRFC6750())
	// ASVS v5.0.0-4.1.1: A response has a Content-Type which matches its content, with the charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	w.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)
	w.WriteHeader(code)

	if err != nil {
		_ = json.NewEncoder(w).Encode(err)
	}
}
