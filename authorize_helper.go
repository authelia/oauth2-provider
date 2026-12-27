// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"html/template"
	"io"
	"net/url"
)

// FormPostResponseWriter renders a form_post response to wr using the given template, redirect URL and parameters.
type FormPostResponseWriter func(wr io.Writer, template *template.Template, redirectURL string, parameters url.Values)

// DefaultFormPostResponseWriter renders the given template using the supplied redirect URL and parameters and writes
// the result to rw. It is the default FormPostResponseWriter used when none is configured on the provider, and produces
// an auto-submitting HTML form per the OAuth 2.0 Form Post Response Mode specification.
func DefaultFormPostResponseWriter(rw io.Writer, template *template.Template, redirectURL string, parameters url.Values) {
	// ASVS v5.0.0-1.1.2, v5.0.0-1.2.1: output must be encoded for its context as the final step; html/template escapes
	// the redirect URL and parameters where they are placed in the HTML.
	_ = template.Execute(rw, struct {
		RedirURL   string
		Parameters url.Values
	}{
		RedirURL:   redirectURL,
		Parameters: parameters,
	})
}

// GetPostFormHTMLTemplate returns the configured form_post HTML template from c, or DefaultFormPostTemplate when the
// provider returns nil.
func GetPostFormHTMLTemplate(ctx context.Context, c FormPostHTMLTemplateProvider) *template.Template {
	if t := c.GetFormPostHTMLTemplate(ctx); t != nil {
		return t
	}

	return DefaultFormPostTemplate
}
