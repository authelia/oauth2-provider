// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import "encoding/base64"

const (
	// ASVS v5.0.0-11.5.1: Tokens have at least 128 bits of entropy. The minimum is 32 bytes, which is 256 bits,
	// whatever the configuration.
	// ASVS v5.0.0-11.2.3: Keys provide at least 128 bits of security. The minimumSecretLength of an HMAC secret is 32
	// bytes.
	minimumEntropy      = 32
	minimumSecretLength = 32
	minimumKeyIDLength  = 8
	maximumKeyIDLength  = 64

	keyIDSeparator = "_"
)

var b64 = base64.URLEncoding.WithPadding(base64.NoPadding)
