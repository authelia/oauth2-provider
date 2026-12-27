// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CreateCredentialNotificationSession implements oauth2.CredentialNotificationStorage. A copy of the record is stored,
// in a key space of its own.
func (s *MemoryStore) CreateCredentialNotificationSession(_ context.Context, record *oauth2.CredentialNotificationRecord) (err error) {
	if record == nil || record.Signature == "" {
		return errors.New("the credential notification record has no signature")
	}

	s.credentialNotificationsMutex.Lock()
	defer s.credentialNotificationsMutex.Unlock()

	if s.CredentialNotifications == nil {
		s.CredentialNotifications = make(map[string]*oauth2.CredentialNotificationRecord)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing record is not
	// overwritten.
	if _, ok := s.CredentialNotifications[record.Signature]; ok {
		return errors.New("the credential notification record already exists")
	}

	stored := *record

	s.CredentialNotifications[record.Signature] = &stored

	return nil
}

// GetCredentialNotificationSession implements oauth2.CredentialNotificationStorage. A copy of the record is returned.
func (s *MemoryStore) GetCredentialNotificationSession(_ context.Context, signature string) (record *oauth2.CredentialNotificationRecord, err error) {
	s.credentialNotificationsMutex.RLock()
	defer s.credentialNotificationsMutex.RUnlock()

	stored, ok := s.CredentialNotifications[signature]
	if !ok || signature == "" {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	clone := *stored

	return &clone, nil
}

// UpdateCredentialNotificationSession implements oauth2.CredentialNotificationStorage.
func (s *MemoryStore) UpdateCredentialNotificationSession(_ context.Context, signature, event, description string) (err error) {
	s.credentialNotificationsMutex.Lock()
	defer s.credentialNotificationsMutex.Unlock()

	stored, ok := s.CredentialNotifications[signature]
	if !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	stored.Count++
	stored.LastEvent = event
	stored.LastDescription = description

	return nil
}
