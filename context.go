// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
)

// NewContext returns a fresh background context suitable for use as the root context of an OAuth 2.0 request flow.
func NewContext() context.Context {
	return context.Background()
}

// ContextKey is the type of keys used to store values on a [context.Context].
type ContextKey string

// RequestFromContext returns the [http.Request] stored under RequestContextKey, or nil if there is none.
func RequestFromContext(ctx context.Context) *http.Request {
	r, _ := ctx.Value(RequestContextKey).(*http.Request)

	return r
}
