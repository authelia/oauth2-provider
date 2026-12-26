// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

import "encoding/base64"

const (
	minimumEntropy      = 32
	minimumSecretLength = 32
	minimumKeyIDLength  = 8
	maximumKeyIDLength  = 64

	keyIDSeparator = "_"
)

var b64 = base64.URLEncoding.WithPadding(base64.NoPadding)
