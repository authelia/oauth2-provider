// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

const (
	validSecret   = "1234567890123456789012345678901234567890"
	otherSecret   = "abcdefgh90123456789012345678901234567890"
	rotatedSecret = "0000000090123456789012345678901234567890"
	shortSecret   = "abcdefgh90123456789012345678901"
)
