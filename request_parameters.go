// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"net/url"
	"slices"

	"authelia.com/provider/oauth2/x/errorsx"
)

// ValidateRequestParametersNotRepeated returns ErrInvalidRequest naming the first single-valued request parameter
// interpreted by this library that the form includes more than once. The 'resource' and 'audience' parameters are
// defined as repeatable and are not checked, nor are parameters this library does not interpret.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1
// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.2
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.1
func ValidateRequestParametersNotRepeated(form url.Values) (err error) {
	return validateRequestParametersNotRepeated(form, singleValuedRequestParameters)
}

// validateRequestQueryAndBodyParametersNotRepeated returns ErrInvalidRequest naming the first single-valued request
// parameter which the query or the body of r includes more than once, or which the parsed form of r includes more times
// than the query and the body together. A parameter both the query and the body include once is not refused, and the
// value of the body is the one used.
func validateRequestQueryAndBodyParametersNotRepeated(r *http.Request) (err error) {
	query := url.Values{}

	if r.URL != nil {
		query = r.URL.Query()
	}

	for _, parameter := range singleValuedRequestParameters {
		inQuery, inBody, inForm := len(query[parameter]), len(r.PostForm[parameter]), len(r.Form[parameter])

		// ASVS v5.0.0-15.3.7: defend against parameter pollution; a parameter repeated in the query or the body is
		// refused, and the body takes precedence when each has it once.
		if inQuery > 1 || inBody > 1 || (inForm > 1 && inForm > inQuery+inBody) {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("The '%s' parameter must not be included more than once.", parameter))
		}
	}

	return nil
}

func validateRequestParametersNotRepeatedWithin(form url.Values, recognized []string) (err error) {
	return validateRequestParametersNotRepeated(form, slices.DeleteFunc(slices.Clone(singleValuedRequestParameters), func(parameter string) bool {
		return !slices.Contains(recognized, parameter)
	}))
}

func validateRequestParametersNotRepeated(form url.Values, parameters []string) (err error) {
	for _, parameter := range parameters {
		// ASVS v5.0.0-15.3.7: defend against parameter pollution; a repeated single-valued parameter is refused.
		if len(form[parameter]) > 1 {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("The '%s' parameter must not be included more than once.", parameter))
		}
	}

	return nil
}
