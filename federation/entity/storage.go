// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"encoding/json"

	"authelia.com/provider/oauth2/federation"
)

// Subordinate is an Immediate Subordinate of the Entity and what the Entity states about it in a Subordinate
// Statement.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
type Subordinate struct {
	// EntityID is the Entity Identifier of the Subordinate, the 'sub' Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	EntityID string

	// JWKS is the JSON value of the 'jwks' Claim, a JWK Set of the public Federation Entity Keys of the Subordinate
	// which each have a unique 'kid'. It is signed as it is, with every member of every key, such as its 'exp'. No
	// Subordinate Statement is issued when it has no key which is usable at the time of the request or has a key
	// with a member of a private or symmetric key.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	JWKS json.RawMessage

	// Metadata is the value of the 'metadata' Claim, which overrides the metadata of the Subordinate for the Entity
	// Types of its Entity Configuration. A nil value is an absent Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Metadata federation.Metadata

	// MetadataPolicy is the value of the 'metadata_policy' Claim. A nil value is an absent Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	MetadataPolicy federation.MetadataPolicy

	// MetadataPolicyCrit is the value of the 'metadata_policy_crit' Claim, which is never the empty array. A nil value
	// is an absent Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	MetadataPolicyCrit []string

	// Constraints is the value of the 'constraints' Claim. A nil value is an absent Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	Constraints *federation.Constraints

	// EntityTypes are the Entity Type Identifiers of the Subordinate, which the 'entity_type' parameter of the list
	// endpoint filters by. A nil value is not known.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	EntityTypes []string

	// Intermediate is whether the Subordinate is an Intermediate Entity, which the 'intermediate' parameter of the
	// list endpoint filters by. A nil value is not known.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	Intermediate *bool

	// Extra are the Claims of the Subordinate Statement which are not defined by the specification, by their names.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1
	Extra map[string]any
}

// SubordinateListing is what the list endpoint of the Entity uses of an Immediate Subordinate.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2
type SubordinateListing struct {
	// EntityID is the Entity Identifier of the Subordinate, which is listed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.2
	EntityID string

	// EntityTypes are the Entity Type Identifiers of the Subordinate, which the 'entity_type' parameter filters by. A
	// nil value is not known.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	EntityTypes []string

	// Intermediate is whether the Subordinate is an Intermediate Entity, which the 'intermediate' parameter filters
	// by. A nil value is not known.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	Intermediate *bool
}

// SubordinateStorage has the Immediate Subordinates of a Trust Anchor or an Intermediate Entity. It is safe for
// concurrent use, and is called with the context of the request at every request to the fetch endpoint and to the
// list endpoint. The Entity does not change a value which it returns.
//
// What it returns is trusted by everyone who trusts a Trust Anchor above the Entity. Before it has a Subordinate the
// application verifies, by means of its own, that the keys are those of the party which controls the Entity Identifier,
// and it sets the Constraints: without a MaxPathLength of 0 a Subordinate is permitted to name Entities of its own.
// Entity.CheckSubordinate tells whether a statement is issued about one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
type SubordinateStorage interface {
	// GetSubordinate returns the Immediate Subordinate with the Entity Identifier, which is its EntityID, and a
	// federation.ErrNotFound, or an error which wraps it, when the Entity is not an Immediate Subordinate. Entity
	// Identifiers are compared byte for byte: an Entity Identifier which differs in the case of its host, in a
	// trailing slash or in its percent-encoding is another Entity. The Entity Identifier is one which
	// federation.ValidateEntityIdentifier accepts and is not the Entity. Every other error is answered as a
	// 'server_error', as are no Subordinate without an error and a Subordinate with another EntityID.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-16
	GetSubordinate(ctx context.Context, id string) (subordinate *Subordinate, err error)

	// ListSubordinates returns the listing of every Immediate Subordinate, each once and in any order. Every error is
	// answered as a 'server_error', as is an EntityID which is not an Entity Identifier, is the Entity or is returned
	// more than once.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	ListSubordinates(ctx context.Context) (listings []SubordinateListing, err error)
}

// HistoricalKeyStorage has the Federation Entity Keys which the Entity used in the past. It is safe for concurrent
// use, and is called with the context of the request at every request to the historical keys endpoint. The Entity
// does not change a value which it returns.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7
type HistoricalKeyStorage interface {
	// ListHistoricalKeys returns every Federation Entity Key which the Entity used in the past, each once and in the
	// order in which it is published: the keys which expired and the keys which were revoked, of which a key which
	// expired and was revoked later is one key with both. A key which is still published in the Entity Configuration
	// is permitted. An Entity without such a key returns none, and no error.
	//
	// Every key is a public key which federation.SignHistoricalKeys signs: it has key material, a 'kid' which no
	// other has and an ExpiresAt after the epoch, and its revocation has a RevokedAt after the epoch. Every error is
	// answered as a 'server_error', whichever error it wraps, as is a key which is not signed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	ListHistoricalKeys(ctx context.Context) (keys []federation.HistoricalKey, err error)
}
