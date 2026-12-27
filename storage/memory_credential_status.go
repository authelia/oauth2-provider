// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CreateCredentialStatusList implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) CreateCredentialStatusList(_ context.Context, list *oauth2.CredentialStatusList) (err error) {
	return s.credentialStatusTable().create(list)
}

// GetCredentialStatusList implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) GetCredentialStatusList(_ context.Context, id string) (list *oauth2.CredentialStatusList, err error) {
	return s.credentialStatusTable().get(id)
}

// GetOpenCredentialStatusLists implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) GetOpenCredentialStatusLists(_ context.Context, bits int) (lists []*oauth2.CredentialStatusList, err error) {
	return s.credentialStatusTable().open(bits)
}

// GetCredentialStatusLists implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) GetCredentialStatusLists(_ context.Context) (ids []string, err error) {
	return s.credentialStatusTable().ids(), nil
}

// AllocateCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) AllocateCredentialStatus(_ context.Context, listID string, index uint64, statusID string, limit uint64, at time.Time) (err error) {
	return s.credentialStatusTable().allocate(listID, index, statusID, limit, at)
}

// GetCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) GetCredentialStatus(_ context.Context, statusID string) (entries []*oauth2.CredentialStatusEntry, err error) {
	return s.credentialStatusTable().status(statusID)
}

// SetCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *MemoryStore) SetCredentialStatus(_ context.Context, statusID string, status uint8, at time.Time) (err error) {
	return s.credentialStatusTable().set(statusID, status, at)
}

func (s *MemoryStore) credentialStatusTable() *credentialStatusTable[*oauth2.CredentialStatusList, []*oauth2.CredentialStatusEntry] {
	return &credentialStatusTable[*oauth2.CredentialStatusList, []*oauth2.CredentialStatusEntry]{
		mutex:         &s.credentialStatusMutex,
		lists:         &s.CredentialStatusLists,
		entries:       &s.CredentialStatusEntries,
		encodeList:    cloneCredentialStatusList,
		decodeList:    cloneCredentialStatusList,
		viewList:      func(stored *oauth2.CredentialStatusList) (*oauth2.CredentialStatusList, error) { return stored, nil },
		encodeEntries: cloneCredentialStatusEntries,
		decodeEntries: cloneCredentialStatusEntries,
	}
}

// credentialStatusTable holds the Status Lists of a store and the entries of each status identifier under one lock.
// Every record passes through encode on write and decode on read, and viewList reads a stored list without copying
// while the lock is held.
type credentialStatusTable[L, E any] struct {
	mutex         *sync.Mutex
	lists         *map[string]L
	entries       *map[string]E
	encodeList    func(list *oauth2.CredentialStatusList) (L, error)
	decodeList    func(stored L) (*oauth2.CredentialStatusList, error)
	viewList      func(stored L) (*oauth2.CredentialStatusList, error)
	encodeEntries func(entries []*oauth2.CredentialStatusEntry) (E, error)
	decodeEntries func(stored E) ([]*oauth2.CredentialStatusEntry, error)
}

func (t *credentialStatusTable[L, E]) create(list *oauth2.CredentialStatusList) (err error) {
	switch {
	case list == nil || list.ID == "":
		return errors.New("the credential status list has no identifier")
	// ASVS v5.0.0-2.2.3: Related values must be consistent. The allocation bits must match the size of the list.
	case list.Size == 0 || uint64(len(list.Allocated)) != (list.Size+7)/8:
		return errors.New("the credential status list allocation bits do not match its size")
	}

	values, err := statuslist.NewList(list.Bits, list.Size)
	if err != nil {
		return errorsx.WithStack(err)
	}

	// ASVS v5.0.0-2.2.3: Related values must be consistent. The entries must match the size of the list.
	if len(list.Entries) != len(values.Bytes()) {
		return errors.New("the credential status list entries do not match its size")
	}

	encoded, err := t.encodeList(list)
	if err != nil {
		return errorsx.WithStack(err)
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	if *t.lists == nil {
		*t.lists = make(map[string]L)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing list is not
	// overwritten.
	if _, ok := (*t.lists)[list.ID]; ok {
		return errorsx.WithStack(oauth2.ErrCredentialStatusListConflict)
	}

	(*t.lists)[list.ID] = encoded

	return nil
}

func (t *credentialStatusTable[L, E]) get(id string) (list *oauth2.CredentialStatusList, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.loadList(id)
}

func (t *credentialStatusTable[L, E]) open(bits int) (lists []*oauth2.CredentialStatusList, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	for _, stored := range *t.lists {
		var viewed *oauth2.CredentialStatusList

		if viewed, err = t.viewList(stored); err != nil {
			return nil, errorsx.WithStack(err)
		}

		if viewed.Bits != bits || viewed.Closed {
			continue
		}

		summary := *viewed
		summary.Entries, summary.Allocated = nil, nil

		lists = append(lists, &summary)
	}

	slices.SortFunc(lists, func(a, b *oauth2.CredentialStatusList) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})

	return lists, nil
}

func (t *credentialStatusTable[L, E]) ids() (ids []string) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return slices.Sorted(maps.Keys(*t.lists))
}

func (t *credentialStatusTable[L, E]) allocate(listID string, index uint64, statusID string, limit uint64, at time.Time) (err error) {
	if statusID == "" {
		return errors.New("the credential status identifier is empty")
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	list, err := t.loadList(listID)
	if err != nil {
		return err
	}

	switch {
	case list.Closed:
		return errorsx.WithStack(oauth2.ErrCredentialStatusListClosed)
	// ASVS v5.0.0-1.4.2: Values are checked against their range. An index outside the list is refused.
	case index >= list.Size:
		return errorsx.WithStack(statuslist.ErrIndexOutOfBounds)
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: An index is allocated once. It is checked and taken in one locked step.
	case list.Allocated[index/8]&(1<<(index%8)) != 0:
		// Token Status List Section 13.3.
		return errorsx.WithStack(oauth2.ErrCredentialStatusIndexTaken)
	}

	values, err := statuslist.NewListFromBytes(list.Bits, list.Entries)
	if err != nil {
		return errorsx.WithStack(err)
	}

	// The entry records the value at the index, the list default. Token Status List Section 13.3.
	current, err := values.Get(index)
	if err != nil {
		return errorsx.WithStack(err)
	}

	list.Allocated[index/8] |= 1 << (index % 8)
	list.Count++
	list.UpdatedAt = at
	list.Closed = list.Count >= limit || list.Count >= list.Size

	entries, err := t.loadEntries(statusID)
	if err != nil && !errors.Is(err, oauth2.ErrNotFound) {
		return err
	}

	entries = append(entries, &oauth2.CredentialStatusEntry{StatusID: statusID, ListID: listID, Index: index, Status: current, AllocatedAt: at})

	encodedList, err := t.encodeList(list)
	if err != nil {
		return errorsx.WithStack(err)
	}

	encodedEntries, err := t.encodeEntries(entries)
	if err != nil {
		return errorsx.WithStack(err)
	}

	if *t.entries == nil {
		*t.entries = make(map[string]E)
	}

	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole. The list and the entries are stored only after both are
	// encoded.
	(*t.lists)[listID] = encodedList
	(*t.entries)[statusID] = encodedEntries

	return nil
}

func (t *credentialStatusTable[L, E]) status(statusID string) (entries []*oauth2.CredentialStatusEntry, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.loadEntries(statusID)
}

func (t *credentialStatusTable[L, E]) set(statusID string, status uint8, at time.Time) (err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	entries, err := t.loadEntries(statusID)
	if err != nil {
		return err
	}

	lists := map[string]*oauth2.CredentialStatusList{}
	values := map[string]*statuslist.List{}

	for _, entry := range entries {
		if err = t.setEntry(values, lists, entry, status); err != nil {
			return err
		}

		entry.Status = status
	}

	encodedLists := make(map[string]L, len(lists))

	for id, list := range lists {
		list.Entries = values[id].Bytes()
		list.Version++
		list.UpdatedAt = at

		if encodedLists[id], err = t.encodeList(list); err != nil {
			return errorsx.WithStack(err)
		}
	}

	encodedEntries, err := t.encodeEntries(entries)
	if err != nil {
		return errorsx.WithStack(err)
	}

	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole. Every list and entry is stored only after all are changed
	// and encoded.
	maps.Copy(*t.lists, encodedLists)

	(*t.entries)[statusID] = encodedEntries

	return nil
}

// setEntry writes status to the entry in a working copy of its list, loading the list on first use. The caller holds
// the lock.
func (t *credentialStatusTable[L, E]) setEntry(values map[string]*statuslist.List, lists map[string]*oauth2.CredentialStatusList, entry *oauth2.CredentialStatusEntry, status uint8) (err error) {
	value, ok := values[entry.ListID]
	if !ok {
		var list *oauth2.CredentialStatusList

		if list, err = t.loadList(entry.ListID); err != nil {
			return err
		}

		if value, err = statuslist.NewListFromBytes(list.Bits, list.Entries); err != nil {
			return errorsx.WithStack(err)
		}

		lists[entry.ListID], values[entry.ListID] = list, value
	}

	// ASVS v5.0.0-1.4.2: Values are checked against their range. An index outside the list is refused.
	if entry.Index >= lists[entry.ListID].Size {
		return errorsx.WithStack(statuslist.ErrIndexOutOfBounds)
	}

	if err = value.Set(entry.Index, status); err != nil {
		if errors.Is(err, statuslist.ErrInvalidStatus) {
			return errorsx.WithStack(oauth2.ErrCredentialStatusValue)
		}

		return errorsx.WithStack(err)
	}

	return nil
}

// loadList returns a copy of a stored list. The caller holds the lock.
func (t *credentialStatusTable[L, E]) loadList(id string) (list *oauth2.CredentialStatusList, err error) {
	stored, ok := (*t.lists)[id]
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	if list, err = t.decodeList(stored); err != nil {
		return nil, errorsx.WithStack(err)
	}

	return list, nil
}

// loadEntries returns a copy of the entries of a status identifier. The caller holds the lock.
func (t *credentialStatusTable[L, E]) loadEntries(statusID string) (entries []*oauth2.CredentialStatusEntry, err error) {
	stored, ok := (*t.entries)[statusID]
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	if entries, err = t.decodeEntries(stored); err != nil {
		return nil, errorsx.WithStack(err)
	}

	return entries, nil
}

func cloneCredentialStatusList(list *oauth2.CredentialStatusList) (*oauth2.CredentialStatusList, error) {
	clone := *list

	clone.Entries = bytes.Clone(list.Entries)
	clone.Allocated = bytes.Clone(list.Allocated)

	return &clone, nil
}

func cloneCredentialStatusEntries(entries []*oauth2.CredentialStatusEntry) ([]*oauth2.CredentialStatusEntry, error) {
	clone := make([]*oauth2.CredentialStatusEntry, len(entries))

	for i, entry := range entries {
		copied := *entry
		clone[i] = &copied
	}

	return clone, nil
}

func encodeCredentialStatusList(list *oauth2.CredentialStatusList) ([]byte, error) {
	return json.Marshal(list)
}

func decodeCredentialStatusList(data []byte) (list *oauth2.CredentialStatusList, err error) {
	if err = json.Unmarshal(data, &list); err != nil {
		return nil, err
	}

	return list, nil
}

func encodeCredentialStatusEntries(entries []*oauth2.CredentialStatusEntry) ([]byte, error) {
	return json.Marshal(entries)
}

func decodeCredentialStatusEntries(data []byte) (entries []*oauth2.CredentialStatusEntry, err error) {
	if err = json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}

	return entries, nil
}
