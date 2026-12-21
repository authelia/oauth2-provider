// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"time"
)

// CredentialStatusStorage persists Status Lists. Records passed in or returned share no memory with the stored ones
// and survive a JSON round trip. An unknown list or status identifier gives ErrNotFound.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.3
type CredentialStatusStorage interface {
	// CreateCredentialStatusList stores a new list; an existing identifier is ErrCredentialStatusListConflict.
	CreateCredentialStatusList(ctx context.Context, list *CredentialStatusList) (err error)

	// GetCredentialStatusList returns a list.
	GetCredentialStatusList(ctx context.Context, id string) (list *CredentialStatusList, err error)

	// GetOpenCredentialStatusLists returns the lists of the bits that take entries, oldest first, without Entries
	// and Allocated.
	GetOpenCredentialStatusLists(ctx context.Context, bits int) (lists []*CredentialStatusList, err error)

	// GetCredentialStatusLists returns the identifier of every list, sorted.
	GetCredentialStatusLists(ctx context.Context) (ids []string, err error)

	// AllocateCredentialStatus reserves index for statusID. Atomic; ErrCredentialStatusIndexTaken when the index is
	// reserved, ErrCredentialStatusListClosed when the list takes no more entries. Closes the list at limit entries.
	// The entry records the status the list holds at index. Token Status List Section 13.3.
	AllocateCredentialStatus(ctx context.Context, listID string, index uint64, statusID string, limit uint64, at time.Time) (err error)

	// GetCredentialStatus returns every entry of statusID.
	GetCredentialStatus(ctx context.Context, statusID string) (entries []*CredentialStatusEntry, err error)

	// SetCredentialStatus writes status to every entry of statusID and raises the Version of each list. Atomic; a
	// status which does not fit the bits of a list is ErrCredentialStatusValue and changes nothing.
	SetCredentialStatus(ctx context.Context, statusID string, status uint8, at time.Time) (err error)
}

// CredentialStatusList is a Status List the library manages.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-4.1
type CredentialStatusList struct {
	// ID is the list identifier, the last path segment of its URI.
	ID string `json:"id"`

	// Bits is the number of bits of each status.
	Bits int `json:"bits"`

	// Size is the number of entries.
	Size uint64 `json:"size"`

	// Entries is the uncompressed status values. Section 4.1.
	Entries []byte `json:"entries"`

	// Allocated has one bit per index, set when the index is reserved, least significant bit first.
	Allocated []byte `json:"allocated"`

	// Count is the number of reserved indexes.
	Count uint64 `json:"count"`

	// Version rises with every status change.
	Version uint64 `json:"version"`

	// Closed is set once the list takes no more entries.
	Closed bool `json:"closed"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CredentialStatusEntry is one reserved index of a Status List, held under the application's identifier.
type CredentialStatusEntry struct {
	StatusID    string    `json:"status_id"`
	ListID      string    `json:"list_id"`
	Index       uint64    `json:"index"`
	Status      uint8     `json:"status"`
	AllocatedAt time.Time `json:"allocated_at"`
}
