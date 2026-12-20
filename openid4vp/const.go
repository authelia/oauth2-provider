// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"errors"
)

const (
	// PrefixX509Hash identifies the Verifier by the SHA-256 hash of its leaf certificate. It is the default, and the
	// prefix HAIP 1.0 Section 5 requires for signed requests. OpenID4VP 1.0 Section 5.9.3.
	PrefixX509Hash ClientIDPrefix = "x509_hash"

	// PrefixX509SANDNS identifies the Verifier by a dNSName Subject Alternative Name of its leaf certificate. OpenID4VP
	// 1.0 Section 5.9.3.
	PrefixX509SANDNS ClientIDPrefix = "x509_san_dns"

	// PrefixRedirectURI identifies the Verifier by its Response URI. Requests with this prefix are never signed.
	// OpenID4VP 1.0 Section 5.9.3.
	PrefixRedirectURI ClientIDPrefix = "redirect_uri"
)

const clientIDSeparator = ":"

var (
	// ErrClientIdentity is returned when the Verifier's Client Identity cannot produce a Client Identifier a Wallet
	// would accept. OpenID4VP 1.0 Section 5.9.3, HAIP 1.0 Section 5.
	ErrClientIdentity = errors.New("openid4vp client identity is invalid")
)
