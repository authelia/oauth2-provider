// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CreateCredentialOfferSession implements oauth2.CredentialOfferStorage. A copy of the state is stored, indexed by
// its identifier and each signature it carries.
func (s *MemoryStore) CreateCredentialOfferSession(_ context.Context, state *oauth2.CredentialOfferState, requester oauth2.Requester) (err error) {
	if state == nil || state.ID == "" {
		return fmt.Errorf("the credential offer has no identifier")
	}

	s.credentialOffersMutex.Lock()
	defer s.credentialOffersMutex.Unlock()

	s.initCredentialOffers()

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing offer, 'issuer_state'
	// or code is not overwritten.
	if _, ok := s.CredentialOffers[state.ID]; ok {
		return fmt.Errorf("the credential offer '%s' already exists", state.ID)
	}

	if _, ok := s.CredentialOfferIssuerStates[state.IssuerStateSignature]; ok && state.IssuerStateSignature != "" {
		return fmt.Errorf("the credential offer issuer_state already exists")
	}

	if _, ok := s.CredentialOfferCodes[state.PreAuthorizedCodeSignature]; ok && state.PreAuthorizedCodeSignature != "" {
		return fmt.Errorf("the credential offer pre-authorized code already exists")
	}

	s.CredentialOffers[state.ID] = state.Clone()

	if state.IssuerStateSignature != "" {
		s.CredentialOfferIssuerStates[state.IssuerStateSignature] = state.ID
	}

	if state.PreAuthorizedCodeSignature != "" {
		s.CredentialOfferCodes[state.PreAuthorizedCodeSignature] = state.ID
	}

	if requester != nil {
		s.CredentialOfferRequesters[state.ID] = requester
	}

	return nil
}

// GetCredentialOfferSession implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) GetCredentialOfferSession(_ context.Context, id string) (state *oauth2.CredentialOfferState, err error) {
	s.credentialOffersMutex.RLock()
	defer s.credentialOffersMutex.RUnlock()

	stored, ok := s.CredentialOffers[id]
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	return stored.Clone(), nil
}

// GetCredentialOfferSessionByIssuerState implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) GetCredentialOfferSessionByIssuerState(_ context.Context, signature string) (state *oauth2.CredentialOfferState, err error) {
	s.credentialOffersMutex.RLock()
	defer s.credentialOffersMutex.RUnlock()

	stored, ok := s.CredentialOffers[s.CredentialOfferIssuerStates[signature]]
	if !ok || signature == "" {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	return stored.Clone(), nil
}

// GetCredentialOfferSessionByPreAuthorizedCode implements oauth2.CredentialOfferStorage. The stored request is
// returned as is; MemoryStore does not hydrate sessions.
func (s *MemoryStore) GetCredentialOfferSessionByPreAuthorizedCode(_ context.Context, signature string, _ oauth2.Session) (state *oauth2.CredentialOfferState, requester oauth2.Requester, err error) {
	s.credentialOffersMutex.RLock()
	defer s.credentialOffersMutex.RUnlock()

	id := s.CredentialOfferCodes[signature]

	stored, ok := s.CredentialOffers[id]
	if !ok || signature == "" {
		return nil, nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	return stored.Clone(), s.CredentialOfferRequesters[id], nil
}

// ConsumeCredentialOfferIssuerState implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) ConsumeCredentialOfferIssuerState(_ context.Context, id string) (err error) {
	s.credentialOffersMutex.Lock()
	defer s.credentialOffersMutex.Unlock()

	stored, ok := s.CredentialOffers[id]

	switch {
	case !ok || stored.IssuerStateSignature == "":
		return errorsx.WithStack(oauth2.ErrNotFound)
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: An 'issuer_state' is used once. It is checked and consumed in one locked step.
	case stored.IssuerStateConsumed:
		return errorsx.WithStack(oauth2.ErrCredentialOfferConsumed)
	}

	stored.IssuerStateConsumed = true

	if stored.PreAuthorizedCodeSignature == "" {
		// ASVS v5.0.0-14.2.7: Unneeded data is deleted. The offer has its codes in plaintext and is removed once it can
		// not be redeemed.
		stored.OfferJSON = nil
	}

	return nil
}

// ConsumeCredentialOfferPreAuthorizedCode implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) ConsumeCredentialOfferPreAuthorizedCode(_ context.Context, id string) (err error) {
	s.credentialOffersMutex.Lock()
	defer s.credentialOffersMutex.Unlock()

	stored, ok := s.CredentialOffers[id]

	switch {
	case !ok || stored.PreAuthorizedCodeSignature == "":
		return errorsx.WithStack(oauth2.ErrNotFound)
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A pre-authorized code is used once. It is checked and consumed in one locked
	// step.
	case stored.PreAuthorizedCodeConsumed:
		return errorsx.WithStack(oauth2.ErrCredentialOfferConsumed)
	}

	stored.PreAuthorizedCodeConsumed = true
	// ASVS v5.0.0-14.2.7: Unneeded data is deleted. The offer has its codes in plaintext and is removed once it can not
	// be redeemed.
	stored.OfferJSON = nil

	return nil
}

// ReserveCredentialOfferTxCodeAttempt implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) ReserveCredentialOfferTxCodeAttempt(_ context.Context, id string, maximum int) (attempts int, err error) {
	s.credentialOffersMutex.Lock()
	defer s.credentialOffersMutex.Unlock()

	stored, ok := s.CredentialOffers[id]

	switch {
	case !ok:
		return 0, errorsx.WithStack(oauth2.ErrNotFound)
	// ASVS v5.0.0-6.5.1: A code is used once. No 'tx_code' is tried after the offer was redeemed.
	case stored.PreAuthorizedCodeConsumed:
		return 0, errorsx.WithStack(oauth2.ErrCredentialOfferConsumed)
	// ASVS v5.0.0-6.6.3, v5.0.0-15.4.2: Guessing of a code is limited. The attempts are checked and counted in one
	// locked step, before the 'tx_code' is compared.
	case stored.TxCodeAttempts >= maximum:
		return 0, errorsx.WithStack(oauth2.ErrCredentialOfferTxCodeExhausted)
	}

	stored.TxCodeAttempts++

	return stored.TxCodeAttempts, nil
}

// ReleaseCredentialOfferTxCodeAttempt implements oauth2.CredentialOfferStorage.
func (s *MemoryStore) ReleaseCredentialOfferTxCodeAttempt(_ context.Context, id string) (err error) {
	s.credentialOffersMutex.Lock()
	defer s.credentialOffersMutex.Unlock()

	stored, ok := s.CredentialOffers[id]
	if !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	if stored.TxCodeAttempts > 0 {
		stored.TxCodeAttempts--
	}

	return nil
}

func (s *MemoryStore) initCredentialOffers() {
	if s.CredentialOffers == nil {
		s.CredentialOffers = make(map[string]*oauth2.CredentialOfferState)
	}

	if s.CredentialOfferIssuerStates == nil {
		s.CredentialOfferIssuerStates = make(map[string]string)
	}

	if s.CredentialOfferCodes == nil {
		s.CredentialOfferCodes = make(map[string]string)
	}

	if s.CredentialOfferRequesters == nil {
		s.CredentialOfferRequesters = make(map[string]oauth2.Requester)
	}
}
