// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"container/list"
	"context"
	"errors"
	"slices"
	"sync"

	"authelia.com/provider/oauth2/internal/clone"
)

// ErrNotRegistered is the error of a Storage which has nothing stored for the key, and of Client.Registration without a
// usable Registration. It is not federation.ErrNotFound, the 'not_found' error of Section 8.9.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
var ErrNotRegistered = errors.New("federationclient: not registered")

// MemoryStorageLimit is the number of registrations which the Storage of NewMemoryStorage keeps at most.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
const MemoryStorageLimit = 1024

// Storage keeps the registrations which a Client made, by a key which the Client makes. It is safe for concurrent use.
// Every call has a context which ends, at the latest after 10 seconds, after which it returns.
//
// The methods are called from goroutines of the Client too, also after the call of the application which caused them
// has returned. The context then has the values of that call and not its cancellation: an implementation uses nothing
// of it which ends with a request, such as a transaction or a connection of that request.
//
// The OpenID Providers which a Client resolved are not stored. The Client keeps them in memory: after its process ended
// it resolves them again, and has no last valid Trust Chain to go on with while a superior does not answer.
//
// What was stored is returned by every read which begins after the write returned. A replica whose reads lag behind the
// writes does not meet this: the Relying Party would register again for each interaction.
//
// Neither side keeps or changes a value which it gave to the other or got from it: an implementation stores a copy and
// returns a copy. One which serializes the value with encoding/json does. The names of the members do not change in a
// later version, and a number of the Metadata is permitted to change its type. The form of a Registration has the
// client secret, which the OpenID Provider tells once: a Storage which is not in memory protects it, such as by
// encryption.
//
// A key is 64 characters, each one of 0 to 9 and a to f. It is opaque, and is compared as an exact string. An OpenID
// Provider has one Registration. The instances of a Relying Party share what is stored, and another Config.EntityID
// has other keys. An entry is of no use after its ExpiresAt, so that a Storage is permitted to delete it from then.
//
// What a Storage returns is not trusted: a Client uses the TrustChain and the Response of a Registration, after it
// validated them as they are then, and no other field. An entry which is expired, was stored with another
// configuration or was changed is never used.
//
// An error of GetRegistration other than ErrNotRegistered is returned to the caller, and no request is made. An error
// of SetRegistration is given to Config.OnError, as the result can be used nevertheless. A panic of a method is such an
// error.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
type Storage interface {
	// GetRegistration returns the Registration which was stored last with the key, or an error which wraps
	// ErrNotRegistered when there is none. One which is expired is permitted to be returned.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
	GetRegistration(ctx context.Context, key string) (registration *Registration, err error)

	// SetRegistration stores the Registration with the key, in place of the one which is stored with it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
	SetRegistration(ctx context.Context, key string, registration *Registration) (err error)
}

// NewMemoryStorage returns a Storage which keeps at most MemoryStorageLimit registrations in memory, expired or not.
// When one more is stored, the one which was stored or returned least recently is removed. The size of an entry is that
// of its Trust Chain, which the limits of Config.Chains bound, and at most 1 MiB more for its Response. A Relying Party
// registers again after its process ended.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func NewMemoryStorage() (storage Storage) {
	return &memoryStorage{registrations: newRecent[*Registration](MemoryStorageLimit)}
}

type memoryStorage struct {
	registrations *recent[*Registration]
}

func (s *memoryStorage) GetRegistration(_ context.Context, key string) (registration *Registration, err error) {
	if registration, _ = s.registrations.get(key); registration == nil {
		return nil, ErrNotRegistered
	}

	return registration, nil
}

func (s *memoryStorage) SetRegistration(_ context.Context, key string, registration *Registration) (err error) {
	if registration == nil {
		return errors.New("federationclient: the registration to store is nil")
	}

	s.registrations.set(key, registration)

	return nil
}

type cloner[T any] interface {
	clone() (cloned T)
}

type recentEntry[T cloner[T]] struct {
	key   string
	value T
}

type recent[T cloner[T]] struct {
	limit   int
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
}

func newRecent[T cloner[T]](limit int) (r *recent[T]) {
	return &recent[T]{limit: limit, entries: map[string]*list.Element{}, order: list.New()}
}

func (r *recent[T]) get(key string) (value T, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	element, ok := r.entries[key]
	if !ok {
		return value, false
	}

	r.order.MoveToFront(element)

	return element.Value.(*recentEntry[T]).value.clone(), true
}

func (r *recent[T]) set(key string, value T) {
	entry := &recentEntry[T]{key: key, value: value.clone()}

	r.mu.Lock()
	defer r.mu.Unlock()

	if element, ok := r.entries[key]; ok {
		element.Value = entry

		r.order.MoveToFront(element)

		return
	}

	if r.order.Len() >= r.limit {
		delete(r.entries, r.order.Remove(r.order.Back()).(*recentEntry[T]).key)
	}

	r.entries[key] = r.order.PushFront(entry)
}

func (r *recent[T]) remove(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if element, ok := r.entries[key]; ok {
		r.order.Remove(element)
		delete(r.entries, key)
	}
}

func (p *Provider) clone() (cloned *Provider) {
	c := *p

	c.TrustChain = slices.Clone(p.TrustChain)
	c.Metadata = clone.Map(p.Metadata)

	return &c
}
