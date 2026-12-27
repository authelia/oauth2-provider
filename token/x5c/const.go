// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

const (
	headerX5C = "x5c"
	headerTyp = "typ"

	// compactSegments is the number of segments of a JWS in the compact serialization. RFC 7515 Section 7.1.
	compactSegments = 3

	// maxChainLength matches the certificate chain limit of the jose module.
	maxChainLength = 10
)
