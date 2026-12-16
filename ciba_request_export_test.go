// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"net/url"
)

func (f *Fosite) DecodeBackChannelSignedRequestForTest(ctx context.Context, client Client, form url.Values) (params url.Values, err error) {
	var resolved Client

	params, _, err = f.decodeBackChannelSignedRequest(ctx, client, form, &resolved)

	return params, err
}

func (r *BackChannelAuthenticationRequest) HTTPRequestForTest() *http.Request {
	return r.httpRequest
}

func (r *BackChannelAuthenticationRequest) SetHTTPRequestForTest(request *http.Request) {
	r.httpRequest = request
}
