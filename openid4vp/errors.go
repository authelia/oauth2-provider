// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"errors"
	"fmt"

	"authelia.com/provider/oauth2"
)

var (
	// ErrClientIdentity is returned when the Verifier's Client Identity cannot produce a Client Identifier a Wallet
	// would accept. OpenID4VP 1.0 Section 5.9.3, HAIP 1.0 Section 5.
	ErrClientIdentity = errors.New("openid4vp client identity is invalid")

	// ErrInvalidConfig is returned when the Verifier's configuration is incomplete or invalid.
	ErrInvalidConfig = errors.New("openid4vp verifier configuration is invalid")

	// ErrInvalidParams is returned when the parameters of a new transaction are invalid or not permitted by the
	// configuration.
	ErrInvalidParams = errors.New("openid4vp transaction parameters are invalid")

	// ErrTransactionConflict is returned by Storage when a new transaction shares an identifier with a stored one.
	ErrTransactionConflict = errors.New("openid4vp transaction conflicts with a stored transaction")

	// ErrTransactionState is returned by Storage when a transaction is not in the state an operation requires.
	ErrTransactionState = errors.New("openid4vp transaction is not in the required state")

	// ErrTransactionNotFound is returned when a transaction is unknown or expired.
	ErrTransactionNotFound = fmt.Errorf("openid4vp transaction is not found: %w", *oauth2.ErrNotFound)

	// ErrRequestObject is returned by HandleRequestObject when the request to the Request URI endpoint is refused.
	// OpenID4VP 1.0 Section 5.10.
	ErrRequestObject = errors.New("openid4vp request object request is invalid")

	// ErrWalletCapabilities is returned by HandleRequestObject when the posted wallet_metadata rules out the request.
	// OpenID4VP 1.0 Section 5.10.
	ErrWalletCapabilities = errors.New("openid4vp wallet capabilities do not support the request")

	// ErrVPTokenFormat rejects a VP Token which is not a JSON object of non-empty arrays of strings keyed by Credential
	// Query ids, holds more than one presentation for a Credential Query without multiple, or exceeds
	// Config.MaxPresentations. OpenID4VP 1.0 Section 8.1 and Section 8.6 step 1.
	ErrVPTokenFormat = errors.New("openid4vp vp token is malformed")

	// ErrNonceMismatch rejects a response in which a Key Binding JWT carries a nonce other than the transaction's.
	// OpenID4VP 1.0 Section 14.1.2.
	ErrNonceMismatch = errors.New("openid4vp presentation is not bound to the transaction nonce")

	// ErrPresentationTooLarge discards a presentation longer than Config.MaxPresentationBytes.
	ErrPresentationTooLarge = errors.New("openid4vp presentation exceeds the size limit")

	// ErrUnboundPresentation discards a presentation of a credential carrying cnf without a Key Binding JWT. HAIP 1.0
	// Section 6.1.1.1.
	ErrUnboundPresentation = errors.New("openid4vp presentation of a holder-bound credential has no key binding")

	// ErrPolicy discards a presentation the PresentationPolicy refused. OpenID4VP 1.0 Section 8.6 step 2.e.
	ErrPolicy = errors.New("openid4vp presentation was refused by the presentation policy")

	// ErrResponse is returned by HandleResponse when a response is refused. OpenID4VP 1.0 Section 8.2.
	ErrResponse = errors.New("openid4vp response is invalid")

	// ErrTransactionPending is returned by Complete before the response of the transaction has arrived.
	ErrTransactionPending = errors.New("openid4vp transaction has no response yet")

	// ErrResponseCode is returned when the response code of a same-device transaction is missing or wrong. OpenID4VP
	// 1.0 Section 8.2.
	ErrResponseCode = errors.New("openid4vp response code is invalid")
)

var (
	// The reasons a response is refused. Their text is stored as Outcome.Rejected, so none carries a request value.
	errResponseRequest    = fmt.Errorf("%w: the http request is refused", ErrResponse)
	errResponseMalformed  = fmt.Errorf("%w: the response is malformed", ErrResponse)
	errResponseNotFound   = fmt.Errorf("%w: the response matches no transaction", ErrResponse)
	errResponseStatus     = fmt.Errorf("%w: the transaction does not await a response", ErrResponse)
	errResponseMode       = fmt.Errorf("%w: the response does not use the response mode of the transaction", ErrResponse)
	errResponseDecryption = fmt.Errorf("%w: the response could not be decrypted", ErrResponse)
	errResponseState      = fmt.Errorf("%w: the state is missing or does not match", ErrResponse)
	errResponseStored     = fmt.Errorf("%w: another response was stored first", ErrResponse)
)

var (
	errNilKey                = errors.New("openid4vp key is nil")
	errDecryptionKeyProvider = errors.New("openid4vp response decryption key provider failed")
	errNoDecryptionKey       = errors.New("openid4vp response decryption key is unknown")
	errInvalidDecryptionKey  = errors.New("openid4vp response decryption key is not a private key with the kid of the response")
	errDecryptionKeyUsage    = errors.New("openid4vp response decryption key is not an ecdh-es or hpke encryption key")
)
