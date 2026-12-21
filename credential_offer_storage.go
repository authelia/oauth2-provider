// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"slices"
	"time"
)

// CredentialOfferState is the stored state of a Credential Offer. The 'issuer_state', pre-authorized code and
// 'tx_code' are stored only as the signatures of the CredentialIssuerStrategy.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
type CredentialOfferState struct {
	// ID is the random identifier of the offer in its 'credential_offer_uri'.
	ID string

	// IssuerStateSignature is the signature of the 'issuer_state', empty without the authorization code grant.
	IssuerStateSignature string

	// PreAuthorizedCodeSignature is the signature of the pre-authorized code, empty without the pre-authorized code
	// grant.
	PreAuthorizedCodeSignature string

	// TxCodeSignature is the signature of the 'tx_code', empty when none was issued.
	TxCodeSignature string

	// TxCodeAttempts is the number of 'tx_code' attempts reserved before the pre-authorized code was redeemed.
	TxCodeAttempts int

	// ConfigurationIDs is the offered credential configuration identifiers.
	ConfigurationIDs []string

	// Scopes is the scopes other than credential scopes granted with the offer.
	Scopes []string

	// ClientID restricts the offer to a client when it is not empty.
	ClientID string

	// Subject restricts the offer to an end user when it is not empty.
	Subject string

	// RequestID is the request identifier of the pre-authorized grant.
	RequestID string

	// ExpiresAt is the time the offer expires.
	ExpiresAt time.Time

	// IssuerStateConsumed is set once the 'issuer_state' was used by a successful authorization.
	IssuerStateConsumed bool

	// PreAuthorizedCodeConsumed is set once the pre-authorized code was redeemed.
	PreAuthorizedCodeConsumed bool

	// OfferJSON is the Credential Offer object served by reference. It is only kept when
	// CredentialIssuerConfig.CredentialOfferEndpoint is configured, never carries the 'tx_code', and is removed once
	// the offer can no longer be redeemed. It carries the 'issuer_state' and pre-authorized code in clear, which redeem
	// the offer, so it must be protected like a credential and purged at ExpiresAt.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.3
	OfferJSON []byte
}

// Clone returns a deep copy of the state.
func (s *CredentialOfferState) Clone() *CredentialOfferState {
	if s == nil {
		return nil
	}

	clone := *s

	clone.ConfigurationIDs = slices.Clone(s.ConfigurationIDs)
	clone.Scopes = slices.Clone(s.Scopes)
	clone.OfferJSON = slices.Clone(s.OfferJSON)

	return &clone
}

// CredentialOfferStorage is the storage of Credential Offers. Each offer is looked up by its identifier, by its
// 'issuer_state' signature or by its pre-authorized code signature. An unknown identifier or signature returns an
// error wrapping ErrNotFound. The getters return expired offers unchanged, and the caller checks
// CredentialOfferState.ExpiresAt. CredentialOfferState.OfferJSON holds the redeemable handles until the offer is
// consumed, so the storage must protect it like a credential and purge offers at CredentialOfferState.ExpiresAt.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1
type CredentialOfferStorage interface {
	// CreateCredentialOfferSession stores the offer, and the request of its pre-authorized grant, which is nil when
	// the offer has no pre-authorized code.
	CreateCredentialOfferSession(ctx context.Context, state *CredentialOfferState, requester Requester) (err error)

	// GetCredentialOfferSession returns the offer with the identifier.
	GetCredentialOfferSession(ctx context.Context, id string) (state *CredentialOfferState, err error)

	// GetCredentialOfferSessionByIssuerState returns the offer with the 'issuer_state' signature.
	GetCredentialOfferSessionByIssuerState(ctx context.Context, signature string) (state *CredentialOfferState, err error)

	// GetCredentialOfferSessionByPreAuthorizedCode returns the offer with the pre-authorized code signature, and the
	// request of its pre-authorized grant with the session hydrated into session.
	GetCredentialOfferSessionByPreAuthorizedCode(ctx context.Context, signature string, session Session) (state *CredentialOfferState, requester Requester, err error)

	// ConsumeCredentialOfferIssuerState marks the 'issuer_state' of the offer used. It returns an error wrapping
	// ErrCredentialOfferConsumed when it was already used, and removes CredentialOfferState.OfferJSON when the offer
	// has no pre-authorized code. Only one of concurrent calls succeeds; the others return an error wrapping
	// ErrCredentialOfferConsumed.
	ConsumeCredentialOfferIssuerState(ctx context.Context, id string) (err error)

	// ConsumeCredentialOfferPreAuthorizedCode marks the pre-authorized code of the offer redeemed. It returns an error
	// wrapping ErrCredentialOfferConsumed when it was already redeemed, and removes CredentialOfferState.OfferJSON.
	// Only one of concurrent calls succeeds; the others return an error wrapping ErrCredentialOfferConsumed.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	ConsumeCredentialOfferPreAuthorizedCode(ctx context.Context, id string) (err error)

	// ReserveCredentialOfferTxCodeAttempt atomically reserves a 'tx_code' attempt of the offer. When
	// CredentialOfferState.TxCodeAttempts is less than the maximum it increments it and returns the new number,
	// otherwise it returns an error wrapping ErrCredentialOfferTxCodeExhausted. It returns an error wrapping
	// ErrCredentialOfferConsumed without incrementing when the pre-authorized code was already redeemed. Concurrent
	// calls must never reserve more than the maximum.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	ReserveCredentialOfferTxCodeAttempt(ctx context.Context, id string, maximum int) (attempts int, err error)

	// ReleaseCredentialOfferTxCodeAttempt atomically releases a 'tx_code' attempt of the offer reserved by
	// ReserveCredentialOfferTxCodeAttempt whose value matched. It decrements CredentialOfferState.TxCodeAttempts,
	// never below zero.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	ReleaseCredentialOfferTxCodeAttempt(ctx context.Context, id string) (err error)
}
