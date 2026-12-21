// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package issuance marks the context of a token request issued internally for a stored grant, for packages which
// cannot import the root package.
package issuance

import (
	"context"
)

type internalKey struct{}

// WithInternal returns ctx marked as an internal issuance.
func WithInternal(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalKey{}, true)
}

// IsInternal reports whether ctx is marked as an internal issuance.
func IsInternal(ctx context.Context) bool {
	internal, _ := ctx.Value(internalKey{}).(bool)

	return internal
}
