// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package txntoken

import "errors"

// HeaderName is the HTTP header which carries a Transaction Token, per draft-ietf-oauth-transaction-tokens-11 Section 12.1.
const HeaderName = "Txn-Token"

var (
	// ErrTokenAbsent is returned when the request carries no Txn-Token header value.
	ErrTokenAbsent = errors.New("txntoken: the request has no Txn-Token header")

	// ErrMultipleTokens is returned when the request carries more than one Txn-Token header value.
	ErrMultipleTokens = errors.New("txntoken: the request has more than one Txn-Token header value")

	// ErrInvalidToken is returned, wrapping the cause, when a Transaction Token fails validation.
	ErrInvalidToken = errors.New("txntoken: invalid transaction token")
)
