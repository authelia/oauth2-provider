// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
)

// PresentationPolicy is the application's decision on one cryptographically valid presentation which meets its
// Credential Query. An error discards the presentation; its text is never stored or returned, and a failure of the
// application's own infrastructure is not told apart, so a response left without enough presentations to satisfy the
// query is rejected and the Wallet receives 400. Trust in the Issuer, status and revocation beyond the x5c hook
// belong here. Presentation.Credential holds the verified credential only for the duration of the call. The
// transaction is a shallow copy of the stored one without its DecryptionKey; it still carries State and Nonce and
// must not be mutated. OpenID4VP 1.0 Section 8.6 step 2.e.
type PresentationPolicy interface {
	CheckPresentation(ctx context.Context, transaction *Transaction, presentation *Presentation) (err error)
}
