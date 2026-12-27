// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"authelia.com/provider/oauth2/federation"
)

// SubordinateStatement returns the Subordinate Statement of the Entity about the subject in the JWS Compact
// Serialization, signed with federation.SignEntityStatement: the 'iss' Claim is the EntityID, the 'sub' Claim is the
// subject, 'iat' is the current time by the clock of the Entity, 'exp' is the Lifespan after it, and
// 'source_endpoint' is Endpoints.Fetch. The 'jwks' Claim is the JWKS of the Subordinate as it is stored, with every
// key and every member of every key, and the 'metadata', 'metadata_policy', 'metadata_policy_crit' and 'constraints'
// Claims and the Extra Claims are those of the Subordinate, each absent when it is nil. The statement has no
// 'authority_hints' Claim. Nothing which the Subordinates returned is changed.
//
// Every call obtains the Subordinate and signs: no statement is kept. A statement which was issued is valid until
// its 'exp' Claim, also after its Subordinate is removed from the Subordinates or is changed.
//
// A subject which is not an Entity Identifier or is the Entity is a federation.ErrInvalidRequest, and the Subordinates
// are not called for it. A subject for which the Subordinates return a federation.ErrNotFound, and every subject of an
// Entity without Subordinates, is a federation.ErrNotFound. So is a Subordinate of whose JWKS every key has expired, is
// revoked or is not valid yet at the current time, about which the Entity issues no statement until a key of it is
// usable: the error wraps the cause. Every other error is a federation.ErrServerError with its cause, and nothing is
// signed: an error of the Subordinates, whichever error it wraps, no Subordinate without an error, a Subordinate with
// another Entity Identifier, a Subordinate which CheckSubordinate refuses, and a context which ended when the
// Subordinates returned. The error is not given to Config.OnError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
func (e *Entity) SubordinateStatement(ctx context.Context, subject string) (compact string, err error) {
	if e.config.Subordinates == nil {
		return "", notSubordinate()
	}

	switch {
	// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. The storage is not called for a subject
	// which is not an Entity Identifier or is the Entity.
	case !federation.IsEntityIdentifier(subject):
		return "", federation.ErrInvalidRequest.WithDescription("The parameter '%s' is not an Entity Identifier.", parameterSubject)
	case subject == e.config.EntityID:
		return "", federation.ErrInvalidRequest.WithDescription("The parameter '%s' is the Entity Identifier of the Entity which issues the statement.", parameterSubject)
	}

	subordinate, err := e.config.Subordinates.GetSubordinate(ctx, subject)

	switch {
	case ctx.Err() != nil:
		return "", ended(ctx)
	case codeOf(err) == federation.ErrNotFound.Code:
		return "", notSubordinate()
	case err != nil:
		return "", fault("the Subordinate %q could not be obtained: %w", subject, err)
	case subordinate == nil:
		return "", fault("the Subordinates returned nil and no error for the Subordinate %q", subject)
	// ASVS v5.0.0-16.5.3: The application fails securely. Nothing is signed when the storage returns another Entity
	// than the one which was asked for.
	case subordinate.EntityID != subject:
		return "", fault("the Subordinates returned a Subordinate with the Entity Identifier %q for the Subordinate %q", subordinate.EntityID, subject)
	}

	if compact, err = e.issue(ctx, subordinate); err != nil {
		if keyless, ok := errors.AsType[*keylessError](err); ok {
			return "", federation.ErrNotFound.WithDescription("The Entity issues no statement about the Entity at this time.").WithCause(keyless)
		}

		return "", err
	}

	e.repaired(&keylessError{subject})

	return compact, nil
}

// CheckSubordinate returns an error unless the Entity issues a Subordinate Statement about the Subordinate, with the
// checks of SubordinateStatement and without the Subordinates of the Config, which are not called. It signs a
// Subordinate Statement with the Signer, which is not returned and is not kept. The answer is that of the current
// time by the clock of the Entity, and changes when a key of the JWKS expires or begins to be valid.
//
// Every error is a federation.ErrServerError with its cause, and nothing is signed for it: an Entity without
// Subordinates, a Subordinate which is nil, an EntityID which is not an Entity Identifier or is the Entity, a JWKS
// which is not a JWK Set of public keys with a unique 'kid' of which one is usable and verifies a signature, a
// 'metadata_policy' which federation.ResolveMetadataPolicy refuses with the Options, a 'metadata_policy_crit' with an
// operator which is neither a standard operator nor one of Options.PolicyOperators, a context which ended, and a
// statement which federation.SignEntityStatement refuses. The error is not given to Config.OnError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.1
func (e *Entity) CheckSubordinate(ctx context.Context, subordinate *Subordinate) (err error) {
	if e.config.Subordinates == nil {
		return fault("the Entity has no Subordinates and issues no Subordinate Statement")
	}

	if _, err = e.issue(ctx, subordinate); err != nil {
		if keyless, ok := errors.AsType[*keylessError](err); ok {
			return federation.ErrServerError.WithCause(keyless)
		}

		return err
	}

	return nil
}

// ServeFetch answers a request to the fetch endpoint of the Entity. An HTTP GET request with one 'sub' parameter
// which is the Entity Identifier of an Immediate Subordinate is answered with the status code 200, the content type
// 'application/entity-statement+jwt' and the Subordinate Statement which SubordinateStatement returns, and an HTTP
// HEAD request with the same without the body. A parameter which is not defined is ignored.
//
// The endpoint signs a statement for every request which names an Immediate Subordinate and keeps none. The
// 'Cache-Control' header of the statement is 'max-age' with 60 seconds, and with a tenth of the Lifespan when that
// is less: an HTTP cache serves a statement about a Subordinate which is removed or changed for no longer. Every
// other response has 'no-store'.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request of an Entity without Subordinates is answered with the status code 404 and the error
// 'not_found'. A request without the 'sub' parameter, with one which is empty, with more than one, with one which is
// not an Entity Identifier or which is the Entity, and one whose parameters are not encoded in the
// application/x-www-form-urlencoded format, is answered with the status code 400 and the error 'invalid_request'. A
// 'sub' parameter which is not an Immediate Subordinate is answered with the status code 404 and the error 'not_found'.
// So is a Subordinate of whose JWKS every key has expired, is revoked or is not valid yet, and Config.OnError receives
// the cause once for the Subordinate, and not for every request, and again only after a statement about the Subordinate
// was issued in between. Every other error is answered with the status code 500 and the error 'server_error', without
// its cause, which Config.OnError receives once, and does not receive when the request was cancelled. A panic of the
// Subordinates is not recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for 'federation_fetch_endpoint'. Where
// the endpoint accepts 'private_key_jwt', an HTTP POST request with the parameters of the endpoint and of the client
// authentication in its body is answered as well, and the response to a request which is authenticated has the
// 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeFetch(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameFetchEndpoint, federation.MetadataFetchEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.Subordinates == nil {
		x.refuse(notSubordinate())

		return
	}

	subject, present, err := x.parameter(parameterSubject)

	switch {
	case err != nil:
		x.refuse(err)

		return
	case !present || subject == "":
		x.refuse(federation.ErrInvalidRequest.WithDescription("The parameter '%s' is required.", parameterSubject))

		return
	}

	compact, err := e.SubordinateStatement(r.Context(), subject)
	if err != nil {
		if keyless, ok := errors.AsType[*keylessError](err); ok {
			e.once(r.Context(), keyless)
		}

		x.refuse(err)

		return
	}

	x.answer(federation.MediaTypeEntityStatement, e.cacheControl(), compact)
}

func (e *Entity) issue(ctx context.Context, subordinate *Subordinate) (compact string, err error) {
	switch {
	case subordinate == nil:
		return "", fault("the Subordinate is nil")
	case !federation.IsEntityIdentifier(subordinate.EntityID):
		return "", fault("the EntityID %q of the Subordinate is not an Entity Identifier", subordinate.EntityID)
	case subordinate.EntityID == e.config.EntityID:
		return "", fault("the Subordinate is the Entity itself")
	case len(subordinate.JWKS) == 0:
		return "", fault("the Subordinate %q has no value of the Claim 'jwks'", subordinate.EntityID)
	}

	now := e.now(ctx)

	issued := time.Unix(now.Unix(), 0)

	statement := &federation.EntityStatement{
		Issuer:             e.config.EntityID,
		Subject:            subordinate.EntityID,
		IssuedAt:           issued.Unix(),
		ExpiresAt:          issued.Add(e.config.Lifespan).Unix(),
		Metadata:           subordinate.Metadata,
		MetadataPolicy:     subordinate.MetadataPolicy,
		MetadataPolicyCrit: subordinate.MetadataPolicyCrit,
		Constraints:        subordinate.Constraints,
		SourceEndpoint:     e.config.Endpoints.Fetch,
	}

	if len(subordinate.Extra) != 0 {
		statement.Extra = make(map[string]json.RawMessage, len(subordinate.Extra))

		for name, value := range subordinate.Extra {
			if statement.Extra[name], err = json.Marshal(value); err != nil {
				return "", fault("the Extra Claim '%s' of the Subordinate %q could not be marshaled: %w", name, subordinate.EntityID, err)
			}
		}
	}

	if err = e.policy(statement); err != nil {
		return "", err
	}

	if err = ended(ctx); err != nil {
		return "", err
	}

	if compact, err = federation.SignEntityStatement(ctx, e.signer(), statement, federation.KindEntityStatement, &federation.StatementSigning{JWKS: subordinate.JWKS}, e.at(now)); err != nil {
		switch {
		case ctx.Err() != nil:
			return "", ended(ctx)
		case keyless(subordinate.JWKS, now):
			return "", &keylessError{subordinate.EntityID}
		}

		return "", fault("the Subordinate Statement about %q could not be signed, of which the Claim 'jwks' is the JWKS of the Subordinate: %w", subordinate.EntityID, err)
	}

	return compact, nil
}

type keylessError struct {
	subordinate string
}

func (e *keylessError) Error() (message string) {
	return fmt.Sprintf("entity: the JWKS of the Subordinate %q has no key which is usable at this time: every key of it has expired, is revoked or is not valid yet", e.subordinate)
}

func keyless(jwks json.RawMessage, now time.Time) (keyless bool) {
	var set struct {
		Keys []struct {
			KeyID     *string         `json:"kid"`
			Expires   *float64        `json:"exp"`
			NotBefore *float64        `json:"nbf"`
			Revoked   json.RawMessage `json:"revoked"`
		} `json:"keys"`
	}

	if json.Unmarshal(jwks, &set) != nil || len(set.Keys) == 0 {
		return false
	}

	at, kids := float64(now.UnixNano())/float64(time.Second), make(map[string]struct{}, len(set.Keys))

	for _, key := range set.Keys {
		if key.KeyID == nil || *key.KeyID == "" {
			return false
		}

		if _, ok := kids[*key.KeyID]; ok {
			return false
		}

		kids[*key.KeyID] = struct{}{}

		switch {
		case key.Revoked != nil:
		case key.Expires != nil && *key.Expires <= at:
		case key.NotBefore != nil && *key.NotBefore > at:
		default:
			return false
		}
	}

	return true
}

func (e *Entity) policy(statement *federation.EntityStatement) (err error) {
	if statement.MetadataPolicy == nil && statement.MetadataPolicyCrit == nil {
		return nil
	}

	checked := &federation.EntityStatement{Issuer: statement.Issuer, Subject: statement.Subject, MetadataPolicyCrit: statement.MetadataPolicyCrit}

	if statement.MetadataPolicy != nil {
		var data []byte

		if data, err = json.Marshal(statement.MetadataPolicy); err != nil {
			return fault("the 'metadata_policy' of the Subordinate %q could not be marshaled: %w", statement.Subject, err)
		}

		if err = json.Unmarshal(data, &checked.MetadataPolicy); err != nil {
			return fault("the 'metadata_policy' of the Subordinate %q is not a metadata policy: %w", statement.Subject, err)
		}
	}

	if _, err = federation.ResolveMetadataPolicy([]*federation.EntityStatement{checked}, e.config.Options); err != nil {
		return fault("the 'metadata_policy' and 'metadata_policy_crit' of the Subordinate %q are not valid: %w", statement.Subject, err)
	}

	return nil
}

func notSubordinate() (err error) {
	return federation.ErrNotFound.WithDescription("The Entity is not an Immediate Subordinate of this Entity.")
}
