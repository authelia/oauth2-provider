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

// CreateDeferredCredentialSession implements oauth2.DeferredCredentialStorage. A copy of the transaction is stored.
func (s *MemoryStore) CreateDeferredCredentialSession(_ context.Context, transaction *oauth2.DeferredCredentialTransaction) (err error) {
	if transaction == nil || transaction.Signature == "" {
		return fmt.Errorf("the deferred credential transaction has no signature")
	}

	s.deferredCredentialsMutex.Lock()
	defer s.deferredCredentialsMutex.Unlock()

	if s.DeferredCredentials == nil {
		s.DeferredCredentials = make(map[string]*oauth2.DeferredCredentialTransaction)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing transaction is not
	// overwritten.
	if _, ok := s.DeferredCredentials[transaction.Signature]; ok {
		return fmt.Errorf("the deferred credential transaction already exists")
	}

	s.DeferredCredentials[transaction.Signature] = transaction.Clone()

	return nil
}

// GetDeferredCredentialSession implements oauth2.DeferredCredentialStorage.
func (s *MemoryStore) GetDeferredCredentialSession(_ context.Context, signature string) (transaction *oauth2.DeferredCredentialTransaction, err error) {
	s.deferredCredentialsMutex.RLock()
	defer s.deferredCredentialsMutex.RUnlock()

	stored, ok := s.DeferredCredentials[signature]
	if !ok || signature == "" {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	return stored.Clone(), nil
}

// DeleteDeferredCredentialSession implements oauth2.DeferredCredentialStorage.
func (s *MemoryStore) DeleteDeferredCredentialSession(_ context.Context, signature string) (err error) {
	s.deferredCredentialsMutex.Lock()
	defer s.deferredCredentialsMutex.Unlock()

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A deferred credential is issued once. Only the caller which deletes the
	// transaction succeeds.
	if _, ok := s.DeferredCredentials[signature]; !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	delete(s.DeferredCredentials, signature)

	return nil
}
