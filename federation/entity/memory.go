// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// MemorySubordinateStorage is a SubordinateStorage which has the Immediate Subordinates in memory. It is safe for
// concurrent use and shares no memory with its callers: a Subordinate is copied when it is given and when it is
// returned. GetSubordinate compares Entity Identifiers byte for byte. A value of the Metadata or of the Extra of a
// Subordinate which is not a string, a number, a boolean, a map[string]any, a []any, a []string or a
// [json.RawMessage] is kept as the JSON value which it is marshaled to, with its numbers as a [json.Number], and is
// kept as it is, and is shared, when it cannot be marshaled. The storage does not check a Subordinate:
// Entity.CheckSubordinate does.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
type MemorySubordinateStorage struct {
	mu           sync.RWMutex
	subordinates map[string]*Subordinate
}

// NewMemorySubordinateStorage returns a MemorySubordinateStorage with the Subordinates. A Subordinate which is nil is
// ignored, and of the Subordinates with one EntityID the last is kept.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
func NewMemorySubordinateStorage(subordinates ...*Subordinate) (storage *MemorySubordinateStorage) {
	storage = &MemorySubordinateStorage{subordinates: make(map[string]*Subordinate, len(subordinates))}

	for _, subordinate := range subordinates {
		storage.Put(subordinate)
	}

	return storage
}

// GetSubordinate returns a copy of the Subordinate with the EntityID, which is compared as a string, and
// federation.ErrNotFound when there is none.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
func (s *MemorySubordinateStorage) GetSubordinate(_ context.Context, id string) (subordinate *Subordinate, err error) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The Subordinates are only touched
	// while this lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()

	stored, ok := s.subordinates[id]
	if !ok {
		return nil, federation.ErrNotFound
	}

	return stored.clone(), nil
}

// ListSubordinates returns the listing of every Subordinate, in the order of the code points of the EntityID, and a
// slice which is not nil when there is none.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
func (s *MemorySubordinateStorage) ListSubordinates(_ context.Context) (listings []SubordinateListing, err error) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The Subordinates are only touched
	// while this lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()

	listings = make([]SubordinateListing, 0, len(s.subordinates))

	for _, id := range slices.Sorted(maps.Keys(s.subordinates)) {
		stored := s.subordinates[id]

		listing := SubordinateListing{EntityID: stored.EntityID, EntityTypes: slices.Clone(stored.EntityTypes)}

		if stored.Intermediate != nil {
			intermediate := *stored.Intermediate

			listing.Intermediate = &intermediate
		}

		listings = append(listings, listing)
	}

	return listings, nil
}

// Put keeps a copy of the Subordinate in the place of the Subordinate with its EntityID. A Subordinate which is nil
// is ignored. A Subordinate Statement which was issued about the Subordinate is valid until its 'exp' Claim.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
func (s *MemorySubordinateStorage) Put(subordinate *Subordinate) {
	if subordinate == nil {
		return
	}

	stored := subordinate.clone()

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The Subordinates are only touched
	// while this lock is held.
	s.mu.Lock()
	defer s.mu.Unlock()

	s.subordinates[stored.EntityID] = stored
}

// Delete removes the Subordinate with the EntityID. A Subordinate Statement which was issued about the Subordinate is
// valid until its 'exp' Claim.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
func (s *MemorySubordinateStorage) Delete(id string) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The Subordinates are only touched
	// while this lock is held.
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.subordinates, id)
}

// MemoryTrustMarkStorage is a TrustMarkStorage which has the Entities with each type of Trust Mark in memory. It is
// safe for concurrent use, and compares the Trust Mark type identifiers and the Entity Identifiers byte for byte. It
// has what Grant and Revoke were called with since it was made and nothing else: a Trust Mark which another storage
// knew is one which it does not know.
//
// Grant gives a grant an identifier of 128 random bits or more, which every Trust Mark that is issued for the grant
// has in the Claim ClaimTrustMarkGrant, and by which alone GetTrustMarkStatus knows a Trust Mark: it uses no clock and
// compares no time. A Trust Mark without the Claim, or with an identifier which was not given for its type and its
// subject, is not known. Revoke revokes the grant, and every Trust Mark with its identifier is revoked for ever, also
// one which is issued after the revocation by a request which obtained the grant before it, and also after the type
// is granted to the subject again, which is a grant with another identifier.
//
// A Trust Mark which is issued is not recorded: a request to the Trust Mark endpoint does not make the storage grow.
// The identifier of every grant which was revoked is kept until the storage is discarded, so the storage grows with
// the calls of Revoke which revoke a grant, and with nothing else.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
type MemoryTrustMarkStorage struct {
	mu      sync.RWMutex
	grants  map[trustMarkKey]string
	revoked map[string]trustMarkKey
}

type trustMarkKey struct {
	markType string
	subject  string
}

// NewMemoryTrustMarkStorage returns a MemoryTrustMarkStorage in which no Entity has a Trust Mark.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
func NewMemoryTrustMarkStorage() (storage *MemoryTrustMarkStorage) {
	return &MemoryTrustMarkStorage{grants: map[trustMarkKey]string{}, revoked: map[string]trustMarkKey{}}
}

// Grant gives the subject the type of Trust Mark, for which the Entity then issues one, with a new identifier of the
// grant. A subject which has the type keeps its grant and its identifier. A Trust Mark of a grant which was revoked
// stays revoked.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6
func (s *MemoryTrustMarkStorage) Grant(markType, subject string) {
	key := trustMarkKey{markType, subject}

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The grants are only touched while this
	// lock is held.
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.grants[key]; !ok {
		// ASVS v5.0.0-11.5.1: Values which are not to be guessed come from a cryptographically secure generator with at
		// least 128 bits of entropy. The identifier of a grant is made by crypto/rand.
		s.grants[key] = rand.Text()
	}
}

// Revoke takes the type of Trust Mark from the subject and revokes its grant: every Trust Mark with the identifier of
// the grant is revoked, and is never active again. A subject without the type has no grant, and nothing is revoked.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func (s *MemoryTrustMarkStorage) Revoke(markType, subject string) {
	key := trustMarkKey{markType, subject}

	// ASVS v5.0.0-15.4.1, v5.0.0-2.3.3: Shared objects are accessed safely, and an operation succeeds entirely or not
	// at all. A grant is recorded as revoked and removed while this one lock is held.
	s.mu.Lock()
	defer s.mu.Unlock()

	if identifier, ok := s.grants[key]; ok {
		s.revoked[identifier] = key

		delete(s.grants, key)
	}
}

// GetTrustMarkGrant returns the grant of the type of Trust Mark to the subject, whose Claims are the Claim
// ClaimTrustMarkGrant with the identifier of the grant, in a map which is not shared, and a federation.ErrNotFound
// when the subject does not have the type.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.2
func (s *MemoryTrustMarkStorage) GetTrustMarkGrant(_ context.Context, markType, subject string) (grant *TrustMarkGrant, err error) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The grants are only touched while this
	// lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()

	identifier, ok := s.grants[trustMarkKey{markType, subject}]
	if !ok {
		return nil, federation.ErrNotFound
	}

	return &TrustMarkGrant{Claims: map[string]any{ClaimTrustMarkGrant: identifier}}, nil
}

// ListTrustMarkSubjects returns every subject which has the type, in the order of the code points, and a slice which
// is not nil when there is none.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5
func (s *MemoryTrustMarkStorage) ListTrustMarkSubjects(_ context.Context, markType string) (subjects []string, err error) {
	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The grants are only touched while this
	// lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()

	subjects = []string{}

	for key := range s.grants {
		if key.markType == markType {
			subjects = append(subjects, key.subject)
		}
	}

	slices.Sort(subjects)

	return subjects, nil
}

// GetTrustMarkStatus returns federation.StatusActive for a Trust Mark whose Claim ClaimTrustMarkGrant is the
// identifier of the grant of its type to its subject, and federation.StatusRevoked for one whose Claim is the
// identifier of a grant of its type to its subject which was revoked. Every other Trust Mark is a
// federation.ErrNotFound: one without the Claim, one whose Claim is not a string, and one with an identifier which
// was not given for its type and its subject. A nil Trust Mark is an error which is not a federation.ErrNotFound. No
// time is compared.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func (s *MemoryTrustMarkStorage) GetTrustMarkStatus(_ context.Context, mark *federation.TrustMark) (status string, err error) {
	if mark == nil {
		return "", errors.New("entity: the Trust Mark is nil")
	}

	var identifier string

	if err = json.Unmarshal(mark.Extra[ClaimTrustMarkGrant], &identifier); err != nil || identifier == "" {
		return "", federation.ErrNotFound
	}

	key := trustMarkKey{mark.Type, mark.Subject}

	// ASVS v5.0.0-15.4.1: Shared objects are accessed safely by concurrent code. The grants are only touched while this
	// lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()

	if of, ok := s.revoked[identifier]; ok && of == key {
		return federation.StatusRevoked, nil
	}

	if s.grants[key] == identifier {
		return federation.StatusActive, nil
	}

	return "", federation.ErrNotFound
}

// MemoryReplay records the client authentication JWTs which were used in memory, and its Record is a
// ClientAuthenticationConfig.Replay. It is safe for concurrent use, and compares the issuer and the 'jti' Claim byte
// for byte. It has the records of one process: an Entity with more than one instance, each of which accepts a JWT
// once, needs a Replay which the instances share, and a JWT which was used before the process started is accepted
// again.
//
// A record is kept until a minute after the time of its expires has passed, by the clock of NewMemoryReplay, and is
// removed within a minute after that. A call which is made more than a minute after the time of its expires returns
// ErrClientAssertionReplayed and makes no record, so that of the calls with one issuer and one 'jti' which were
// verified before that time, exactly one returns nil, however late each reaches Record. The time is the one which federation.VerifyEndpointClientAssertion returns, which is the
// 'exp' Claim and an Options.ClockSkew which is positive: the Entity accepts the JWT at no later time by its
// clock, and the clock of the MemoryReplay MUST be that clock. The number of records is not limited: each is of
// a JWT which the Entity verified, and is kept for federation.MaxEndpointClientAssertionLifespan and the leeway of its
// 'exp' at most, which is federation.DefaultClockSkew, or twice an Options.ClockSkew which is positive.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
type MemoryReplay struct {
	mu      sync.Mutex
	clock   clock.Provider
	entries map[replayKey]time.Time
	swept   time.Time
}

type replayKey struct {
	issuer string
	jti    string
}

// NewMemoryReplay returns a MemoryReplay without a record. The provider is the Clock of the Config of the Entity, whose
// Clock for the context of a call is the current time through clock.GetClock, and a nil provider is clock.Real, the
// system time.
// An Entity whose clock is the Clock of Config.Options alone gives a provider of that Clock, as a nil provider
// keeps the records by the system time.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
func NewMemoryReplay(provider clock.Provider) (replay *MemoryReplay) {
	return &MemoryReplay{clock: provider, entries: map[replayKey]time.Time{}}
}

// Record records the issuer and the 'jti' Claim of a client authentication JWT and returns nil, or returns
// ErrClientAssertionReplayed when it has a record of the two. The check and
// the record are one step: of the calls with one issuer and one 'jti' at one time exactly one returns nil. It
// returns no other error, and the context is the one of the clock.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
func (r *MemoryReplay) Record(ctx context.Context, issuer, jti string, expires time.Time) (err error) {
	key := replayKey{issuer, jti}

	// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: Shared objects are accessed safely, and a check and its action are one atomic
	// operation. The 'jti' is looked up and recorded while this lock is held.
	r.mu.Lock()
	defer r.mu.Unlock()

	now := providedNow(ctx, r.clock)

	if now.Before(r.swept) || !now.Before(r.swept.Add(memoryReplaySweep)) {
		r.swept = now

		for recorded, until := range r.entries {
			// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. Records which no
			// longer protect against a replay are removed. Their number has no limit, and each is of a client which was
			// authenticated.
			if now.After(until.Add(memoryReplaySweep)) {
				delete(r.entries, recorded)
			}
		}
	}

	// ASVS v5.0.0-10.4.16: Client authentication is resistant to replay. An assertion which was used before, or is
	// recorded too late to know, is refused. The record is that of one process.
	if _, ok := r.entries[key]; ok || now.After(expires.Add(memoryReplaySweep)) {
		return ErrClientAssertionReplayed
	}

	r.entries[key] = expires

	return nil
}

func (s *Subordinate) clone() (cloned *Subordinate) {
	cloned = &Subordinate{
		EntityID:           s.EntityID,
		JWKS:               slices.Clone(s.JWKS),
		MetadataPolicyCrit: slices.Clone(s.MetadataPolicyCrit),
		EntityTypes:        slices.Clone(s.EntityTypes),
	}

	if s.Metadata != nil {
		cloned.Metadata = make(federation.Metadata, len(s.Metadata))

		for entityType, parameters := range s.Metadata {
			cloned.Metadata[entityType] = cloneObject(parameters)
		}
	}

	if s.MetadataPolicy != nil {
		cloned.MetadataPolicy = make(federation.MetadataPolicy, len(s.MetadataPolicy))

		for entityType, parameters := range s.MetadataPolicy {
			cloned.MetadataPolicy[entityType] = clonePolicy(parameters)
		}
	}

	if s.Constraints != nil {
		cloned.Constraints = cloneConstraints(s.Constraints)
	}

	if s.Intermediate != nil {
		intermediate := *s.Intermediate

		cloned.Intermediate = &intermediate
	}

	if s.Extra != nil {
		cloned.Extra = cloneObject(s.Extra)
	}

	return cloned
}

func clonePolicy(parameters map[string]map[string]json.RawMessage) (cloned map[string]map[string]json.RawMessage) {
	if parameters == nil {
		return nil
	}

	cloned = make(map[string]map[string]json.RawMessage, len(parameters))

	for parameter, operators := range parameters {
		if operators == nil {
			cloned[parameter] = nil

			continue
		}

		cloned[parameter] = make(map[string]json.RawMessage, len(operators))

		for operator, value := range operators {
			cloned[parameter][operator] = slices.Clone(value)
		}
	}

	return cloned
}

func cloneConstraints(constraints *federation.Constraints) (cloned *federation.Constraints) {
	cloned = &federation.Constraints{}

	if constraints.MaxPathLength != nil {
		length := *constraints.MaxPathLength

		cloned.MaxPathLength = &length
	}

	if constraints.NamingConstraints != nil {
		cloned.NamingConstraints = &federation.NamingConstraints{
			Permitted: slices.Clone(constraints.NamingConstraints.Permitted),
			Excluded:  slices.Clone(constraints.NamingConstraints.Excluded),
		}
	}

	if constraints.AllowedEntityTypes != nil {
		allowed := slices.Clone(*constraints.AllowedEntityTypes)

		cloned.AllowedEntityTypes = &allowed
	}

	return cloned
}

func cloneObject(object map[string]any) (cloned map[string]any) {
	if object == nil {
		return nil
	}

	cloned = make(map[string]any, len(object))

	for name, value := range object {
		cloned[name] = cloneValue(value)
	}

	return cloned
}

func cloneValue(value any) (cloned any) {
	switch v := value.(type) {
	case nil, string, bool, json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v
	case map[string]any:
		return cloneObject(v)
	case []any:
		if v == nil {
			return v
		}

		values := make([]any, len(v))

		for i := range v {
			values[i] = cloneValue(v[i])
		}

		return values
	case []string:
		return slices.Clone(v)
	case json.RawMessage:
		return slices.Clone(v)
	}

	data, err := json.Marshal(value)
	if err != nil {
		return value
	}

	decoder := json.NewDecoder(bytes.NewReader(data))

	decoder.UseNumber()

	if err = decoder.Decode(&cloned); err != nil {
		return value
	}

	return cloned
}
