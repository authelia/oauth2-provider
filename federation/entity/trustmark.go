// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/slicesx"
)

// TrustMarkIssuerConfig is the configuration of a Trust Mark Issuer: the types of Trust Mark which the Entity issues
// and the storage of the Entities which have them. New refuses one without a Storage, without a type, with a type
// which is not valid, and without Endpoints.TrustMarkStatus, which a Trust Mark Issuer SHOULD publish.
// Endpoints.TrustMark and Endpoints.TrustMarkList are optional: a Trust Mark Issuer MAY publish them.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
type TrustMarkIssuerConfig struct {
	// Storage has the Entities which have each type of Trust Mark, and is required.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6
	Storage TrustMarkStorage

	// Types are the types of Trust Mark which the Entity issues, by their Trust Mark type identifier, which is valid
	// UTF-8 with a value and without whitespace and control characters, and is compared as an exact string. No Trust
	// Mark of another type is issued or listed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Types map[string]TrustMarkType
}

// TrustMarkType is what the Entity signs in every Trust Mark of one type.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
type TrustMarkType struct {
	// Lifespan is the time between the 'iat' Claim and the 'exp' Claim of a Trust Mark, a whole number of seconds
	// which is not negative. A Trust Mark of a type whose Lifespan is 0 has no 'exp' Claim and does not expire, unless
	// its Delegation expires: the 'exp' Claim is never later than that of the Delegation.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Lifespan time.Duration

	// LogoURI is the value of the 'logo_uri' Claim, a URL which uses the https or http scheme and has no whitespace,
	// control character or userinfo component, and the Claim is absent when it is empty. The logo is not fetched.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	LogoURI string

	// Ref is the value of the 'ref' Claim, a URL which uses the https or http scheme and has no whitespace, control
	// character or userinfo component, and the Claim is absent when it is empty.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Ref string

	// Delegation is the value of the 'delegation' Claim, the Trust Mark delegation in which the owner of the type
	// delegates its issuance to the Entity, and the Claim is absent when it is empty. It is one which
	// federation.ParseTrustMarkDelegation accepts with the Options of the Config, whose 'sub' Claim is the Entity and
	// whose 'trust_mark_type' Claim is the type. Its signature is not verified: the keys of the owner are in the
	// 'trust_mark_owners' Claim of the Entity Configuration of the Trust Anchor, which the Entity does not have, and a
	// delegation which those keys do not validate is one which New accepts and no consumer does. No Trust Mark is
	// issued with a delegation whose 'exp' Claim is not in the future, or whose 'iat' Claim is in the future by more
	// than Options.ClockSkew.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.2
	Delegation string

	// Typ is the value of the 'typ' header parameter, which is 'trust-mark+jwt' when it is empty. Another value is one
	// which federation.SignTrustMark signs with: a media type name which ends in '+jwt' and is not the 'typ' of another
	// JWT of the specification, of OAuth 2.0 or of OpenID Connect. A consumer accepts another value only when it is
	// configured with it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7
	Typ string
}

// TrustMarkGrant is what a TrustMarkStorage has of one subject which has one type of Trust Mark.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
type TrustMarkGrant struct {
	// Claims are the additional Claims of every Trust Mark which is issued for the grant, by their names, which the
	// specification permits: "Additional Claims MAY be defined and used in conjunction with the Claims above." Each
	// value is marshaled as JSON. A name which is empty, is not valid UTF-8 or has whitespace or a control character,
	// and a name which is that of a Claim which the specification defines for a Trust Mark, in any case, which are
	// 'iss', 'sub', 'trust_mark_type', 'iat', 'exp', 'logo_uri', 'ref' and 'delegation', are answered as a
	// 'server_error', as is a value which cannot be marshaled, and no Trust Mark is issued. The Claims are in every
	// Trust Mark, which every client is issued: they have nothing which is secret.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Claims map[string]any
}

// TrustMarkStorage has the Entities which have the Trust Marks of a Trust Mark Issuer. It is safe for concurrent use,
// and is called with the context of the request. The Entity does not change a value which it returns, and the storage
// does not change a TrustMarkGrant after it returned it: a grant which changes is another value.
//
// The storage is not told of a Trust Mark which is issued, so that a request to the Trust Mark endpoint, which every
// client makes, does not make it grow. It knows a Trust Mark by the Claims of the TrustMarkGrant which it returned when
// the Trust Mark was issued, which GetTrustMarkStatus finds in the Extra of the Trust Mark: a storage which revokes
// gives each grant an identifier in a Claim, and revokes the identifier. GetTrustMarkStatus looks up the identifier
// together with the type and the subject of the Trust Mark, and never alone: the identifier of the grant of one type or
// subject says nothing of a Trust Mark of another. A status MUST NOT depend on a comparison of a time of the Trust
// Mark, such as its 'iat' Claim, with a time which the storage recorded: a clock which is set back, and a revocation
// between the grant and the signature of a Trust Mark, then make a Trust Mark which was revoked active again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
type TrustMarkStorage interface {
	// GetTrustMarkGrant returns the grant of the type of Trust Mark to the subject, for which the Entity issues a
	// Trust Mark with the Claims of the grant, and a federation.ErrNotFound, or an error which wraps it, when the
	// subject does not have the type. The type is one of TrustMarkIssuerConfig.Types and the subject is an Entity
	// Identifier, which is compared byte for byte. Every other error is answered as a 'server_error', as is no grant
	// without an error.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.2
	GetTrustMarkGrant(ctx context.Context, markType, subject string) (grant *TrustMarkGrant, err error)

	// ListTrustMarkSubjects returns the Entity Identifier of every Entity for which GetTrustMarkGrant returns a grant
	// of the type, each once and in any order. Every error is answered as a 'server_error', whichever error it wraps,
	// as is a subject which is not an Entity Identifier or is returned more than once.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5
	ListTrustMarkSubjects(ctx context.Context, markType string) (subjects []string, err error)

	// GetTrustMarkStatus returns the status of the Trust Mark, whose signature the Entity validated with its
	// Federation Entity Keys, whose 'iss' Claim is the Entity and whose type is one of TrustMarkIssuerConfig.Types:
	// federation.StatusActive for one of a grant which the subject has, federation.StatusRevoked for one of a grant
	// which was revoked, and a federation.ErrNotFound, or an error which wraps it, for one which is not known, which
	// is answered with the status code 404. The Claims of the grant are in the Extra of the Trust Mark, each as the
	// JSON which it was marshaled to. A Trust Mark of a grant which was revoked is never active again, also when its
	// type is granted to its subject again. The 'exp' Claim is not compared: the Entity answers
	// federation.StatusExpired in the place of federation.StatusActive for a Trust Mark which is expired. A value
	// which the specification does not define is one which a federation defines, and is answered as it is when it has
	// at most 64 bytes of valid UTF-8 without whitespace and control characters. Every other error, an empty status
	// and another value are answered as a 'server_error'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	GetTrustMarkStatus(ctx context.Context, mark *federation.TrustMark) (status string, err error)
}

// IssueTrustMark returns a Trust Mark of the type about the subject in the JWS Compact Serialization, signed with
// federation.SignTrustMark and the Signer: the 'iss' Claim is the EntityID, the 'sub' Claim is the subject,
// 'trust_mark_type' is the type, 'iat' is the current time by the clock of the Entity, and 'logo_uri', 'ref',
// 'delegation' and the 'typ' header parameter are those of the TrustMarkType. The 'exp' Claim is the earlier of the
// Lifespan after 'iat' and the 'exp' Claim of the delegation, and is absent when the Lifespan is 0 and the delegation
// is absent or does not expire: a Trust Mark does not outlive its delegation. The Claims of the TrustMarkGrant which
// the Storage returns are additional Claims of the Trust Mark, by which the Storage knows it again. The subject is
// permitted to be the Entity.
//
// Every call asks the Storage and signs: no Trust Mark is kept, and the Storage is not told. A Trust Mark which was
// issued is valid until its 'exp' Claim, and one without is until the Trust Mark status endpoint answers otherwise.
//
// A subject which is not an Entity Identifier is a federation.ErrInvalidRequest, and the Storage is not called for it.
// A type which is not one of TrustMarkIssuerConfig.Types, a subject for which the Storage returns a
// federation.ErrNotFound, and every call of an Entity without Config.TrustMarkIssuer, is a federation.ErrNotFound. So
// is a type whose delegation has an 'exp' Claim which is not after the current time or an 'iat' Claim which is after it
// by more than Options.ClockSkew, of which the Entity issues no Trust Mark at this time: the error wraps the fault, and
// the Storage is not called. Every other error is a federation.ErrServerError with its cause, and nothing is signed:
// another error of the Storage, no grant without an error, a grant with a Claim which is not permitted, and a context
// which ended when the Storage returned. The error is not given to Config.OnError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6
func (e *Entity) IssueTrustMark(ctx context.Context, markType, subject string) (compact string, err error) {
	compact, _, err = e.trustMark(ctx, markType, subject)

	return compact, err
}

// ServeTrustMark answers a request to the Trust Mark endpoint of the Entity. An HTTP GET request with one
// 'trust_mark_type' parameter and one 'sub' parameter is answered with the status code 200, the content type
// 'application/trust-mark+jwt' and the Trust Mark which IssueTrustMark returns, and an HTTP HEAD request with the same
// without the body. A parameter which is not defined is ignored. Where the endpoint accepts the method 'none', every
// client is issued the Trust Mark of every subject which has it.
//
// The endpoint signs a Trust Mark for every request for a subject which has it and keeps none. The 'Cache-Control'
// header of the Trust Mark is 'max-age' with 60 seconds, with a tenth of the Lifespan of the Config when that is
// less, and with the time until the 'exp' Claim of the Trust Mark when that is less. Every other response has
// 'no-store'.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request without either parameter, with one which is empty or is in the request more than once,
// with a 'sub' which is not an Entity Identifier, and one whose parameters are not encoded in the
// application/x-www-form-urlencoded format, is answered with the status code 400 and the error 'invalid_request'. A
// subject which does not have the Trust Mark, a type which the Entity does not issue, and every request of an Entity
// without Config.TrustMarkIssuer, are answered with the status code 404 and the error 'not_found'. So is a type whose
// delegation has expired or is issued in the future, as ServeTrustMarkList answers it: the Storage is not called, and
// Config.OnError receives the cause once for the type and the fault, and not for every request. Every other error is
// answered with the status code 500 and the error 'server_error', without its cause, which Config.OnError receives
// once, and does not receive when the request was cancelled. A panic of the Storage is not recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for 'federation_trust_mark_endpoint'.
// Where the endpoint accepts 'private_key_jwt', an HTTP POST request with the parameters of the endpoint and of the
// client authentication in its body is answered as well, and the response to a request which is authenticated has the
// 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeTrustMark(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameTrustMarkEndpoint, federation.MetadataTrustMarkEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.TrustMarkIssuer == nil {
		x.refuse(notIssuer())

		return
	}

	markType, err := x.required(parameterTrustMarkType)
	if err != nil {
		x.refuse(err)

		return
	}

	subject, err := x.required(parameterSubject)
	if err != nil {
		x.refuse(err)

		return
	}

	compact, valid, err := e.trustMark(r.Context(), markType, subject)
	if err != nil {
		if unissued, ok := errors.AsType[*delegationError](err); ok {
			e.once(r.Context(), unissued.cause)
		}

		x.refuse(err)

		return
	}

	age := min(answerMaxAge, e.config.Lifespan/10)

	if valid != 0 {
		age = min(age, valid)
	}

	x.answer(federation.MediaTypeTrustMark, cacheControlMaxAge+strconv.FormatInt(int64(age/time.Second), 10), compact)
}

// ServeTrustMarkStatus answers a request to the Trust Mark status endpoint of the Entity. An HTTP POST request with the
// content type 'application/x-www-form-urlencoded' and one 'trust_mark' parameter is answered with the status code 200,
// the content type 'application/trust-mark-status-response+jwt', the 'Cache-Control' header 'no-store' and the Trust
// Mark status response which federation.SignTrustMarkStatusResponse signs with the Signer: the 'iss' Claim is the
// EntityID, 'iat' is the current time by the clock of the Entity, 'trust_mark' is the parameter as it was received and
// 'status' is the status. A parameter which is not defined is ignored, as is a parameter of the query component.
//
// The status is decided in this order, and is 'active' only when every step succeeded:
//
//  1. A 'trust_mark' which is larger than 65536 bytes, is not a JWT in the JWS Compact Serialization or has no 'iss'
//     Claim which is a string is not a Trust Mark, and the request is answered with the status code 400 and the error
//     'invalid_request'.
//  2. A JWT whose 'iss' Claim is not the EntityID is something which the Entity did not issue, and the request is
//     answered with the status code 404 and the error 'not_found'. Nothing of the JWT is verified for this.
//  3. A JWT which federation.VerifyTrustMark refuses with the Federation Entity Keys which the Signer returns, for
//     another reason than its 'exp' Claim, has the status 'invalid': one which is not a Trust Mark, such as another
//     JWT of the Entity, one whose 'typ' is neither 'trust-mark+jwt', a value of Options.TrustMarkTypes for its type
//     nor the Typ of its TrustMarkType, one whose signature does not validate, and one whose 'iat' Claim is in the
//     future. So has a Trust Mark whose 'delegation' Claim is not a Trust Mark delegation or is one whose 'iat' Claim
//     is in the future. The Storage is not called for it.
//  4. A Trust Mark of a type which is not one of TrustMarkIssuerConfig.Types is one which the Entity is not aware of,
//     and the request is answered with the status code 404 and the error 'not_found'. The Storage is not called for
//     it.
//  5. A Trust Mark for which the Storage returns a federation.ErrNotFound is one which the Entity is not aware of,
//     and the request is answered with the status code 404 and the error 'not_found'.
//  6. The status is that which the Storage returns, except that 'active' of a Trust Mark whose 'exp' Claim, or the
//     'exp' Claim of whose delegation, is not after the current time is 'expired'. A Trust Mark which is revoked and
//     expired is 'revoked': only the Entity knows of the revocation, and every Entity reads the 'exp' Claim.
//
// Only the Federation Entity Keys which the Signer returns at the time of the request validate a signature, which
// are the keys of the 'jwks' Claim of the Entity Configuration that a consumer validates the Trust Mark with. A Trust
// Mark which was signed with a key that is no longer one of them is 'invalid', also when the key is one of
// Config.HistoricalKeys: no consumer accepts it, and a key which was revoked as compromised signs no Trust Mark which
// is active. The subject obtains another Trust Mark from the Trust Mark endpoint. The signature of the 'delegation'
// Claim is not verified. Options.ClockSkew is the leeway of the 'iat' Claim of the Trust Mark and of its delegation,
// which another instance of the Entity with another clock issued, and is not that of an 'exp' Claim: the Entity
// calls no Trust Mark of its own active at or after the time at which it expires.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request with another content type, without the parameter, with one which is empty or is in the
// request more than once, is answered with the status code 400 and the error 'invalid_request', and a body which is
// larger than 131072 bytes with the status code 413. Every request of an Entity without Config.TrustMarkIssuer is
// answered with the status code 404 and the error 'not_found'. An error of the Storage which is not a
// federation.ErrNotFound, a status which is empty, is larger than 64 bytes, is not valid UTF-8 or has whitespace or a
// control character, and a Signer which returns an error or no public key, are answered with the status code 500 and
// the error 'server_error', without the cause, which Config.OnError receives once, and does not receive when the
// request was cancelled, and nothing is signed. A panic of the Storage is not recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for
// 'federation_trust_mark_status_endpoint'. Where the endpoint accepts 'private_key_jwt', an HTTP POST request with the
// parameters of the endpoint and of the client authentication in its body is answered as well, and the response to a
// request which is authenticated has the 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeTrustMarkStatus(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameTrustMarkStatusEndpoint, federation.MetadataTrustMarkStatusEndpoint, http.MethodPost)
	if x == nil {
		return
	}

	if e.config.TrustMarkIssuer == nil {
		x.refuse(notIssuer())

		return
	}

	mark, err := x.required(parameterTrustMark)
	if err != nil {
		x.refuse(err)

		return
	}

	compact, err := e.trustMarkStatus(r.Context(), mark)
	if err != nil {
		x.refuse(err)

		return
	}

	x.answer(federation.MediaTypeTrustMarkStatusResponse, cacheControlNoStore, compact)
}

// ServeTrustMarkList answers a request to the Trust Marked Entities listing endpoint of the Entity. An HTTP GET request
// with one 'trust_mark_type' parameter is answered with the status code 200, the content type 'application/json' and a
// JSON array of the Entity Identifiers which the Storage returns for the type, in the order of their code points and
// '[]' when there is none, and an HTTP HEAD request with the same without the body. With the 'sub' parameter the array
// has that Entity Identifier when the Storage has a grant of the type for it, and is '[]' otherwise. A parameter which
// is not defined is ignored. The 'Cache-Control' header of the list is that of the list of ServeList, and every other
// response has 'no-store'.
//
// A type which is not one of TrustMarkIssuerConfig.Types is one of which the Entity issued no Trust Mark: the array is
// '[]', and the Storage is not called. The specification defines no error for it. A type whose delegation has an
// 'exp' Claim which is not after the current time, or an 'iat' Claim which is after it by more than
// Options.ClockSkew, has no Trust Mark which is valid, as none outlives its delegation and none is issued before it:
// the array is '[]', the Storage is not called, and Config.OnError receives the cause once for the type and the
// fault, and not for every request.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request without the 'trust_mark_type' parameter, with one which is empty or is in the request
// more than once, with a 'sub' parameter which is not an Entity Identifier or is in the request more than once, and one
// whose parameters are not encoded in the application/x-www-form-urlencoded format, is answered with the status code
// 400 and the error 'invalid_request'. Every request of an Entity without Config.TrustMarkIssuer is answered with the
// status code 404 and the error 'not_found'. An error of the Storage, whichever error it wraps, other than a
// federation.ErrNotFound for the 'sub' parameter, no grant without an error, a subject which is not an Entity
// Identifier, and a subject which is returned more than once, are answered with the status code 500 and the error
// 'server_error', without the cause, which Config.OnError receives once, and does not receive when the request was
// cancelled, and nothing is listed. Nothing which the Storage returned is changed. A panic of the Storage is not
// recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for
// 'federation_trust_mark_list_endpoint'. Where the endpoint accepts 'private_key_jwt', an HTTP POST request with the
// parameters of the endpoint and of the client authentication in its body is answered as well, and the response to a
// request which is authenticated has the 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeTrustMarkList(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameTrustMarkListEndpoint, federation.MetadataTrustMarkListEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.TrustMarkIssuer == nil {
		x.refuse(notIssuer())

		return
	}

	markType, err := x.required(parameterTrustMarkType)
	if err != nil {
		x.refuse(err)

		return
	}

	subject, filtered, err := x.parameter(parameterSubject)

	switch {
	case err != nil:
		x.refuse(err)

		return
	case filtered && !federation.IsEntityIdentifier(subject):
		x.refuse(federation.ErrInvalidRequest.WithDescription("The parameter '%s' is not an Entity Identifier.", parameterSubject))

		return
	}

	var ids []string

	if filtered {
		ids, err = e.marked(r.Context(), markType, subject)
	} else {
		ids, err = e.subjects(r.Context(), markType)
	}

	if err != nil {
		x.refuse(err)

		return
	}

	body, err := json.Marshal(ids)
	if err != nil {
		x.refuse(fault("the list of the Entities with the Trust Mark could not be marshaled: %w", err))

		return
	}

	x.answer(mediaTypeJSON, e.cacheControl(), string(body))
}

func (x *exchange) required(name string) (value string, err error) {
	var present bool

	switch value, present, err = x.parameter(name); {
	case err != nil:
		return "", err
	case !present || value == "":
		return "", federation.ErrInvalidRequest.WithDescription("The parameter '%s' is required.", name)
	}

	return value, nil
}

func (e *Entity) trustMark(ctx context.Context, markType, subject string) (compact string, valid time.Duration, err error) {
	issuer := e.config.TrustMarkIssuer

	if issuer == nil {
		return "", 0, notIssuer()
	}

	if !federation.IsEntityIdentifier(subject) {
		return "", 0, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is not an Entity Identifier.", parameterSubject)
	}

	// ASVS v5.0.0-2.2.1: Input is validated against an allowlist of values. Only a type of the configuration is issued.
	configured, ok := issuer.Types[markType]
	if !ok {
		return "", 0, notMarked()
	}

	now := e.now(ctx)

	expires, err := e.expiry(markType, configured, now)
	if err != nil {
		return "", 0, federation.ErrNotFound.WithDescription("The Entity does not issue the Trust Mark at this time.").WithCause(&delegationError{err})
	}

	grant, err := e.grant(ctx, markType, subject)

	switch {
	case err != nil:
		return "", 0, err
	case grant == nil:
		return "", 0, notMarked()
	}

	mark := &federation.TrustMark{
		Issuer:     e.config.EntityID,
		Subject:    subject,
		Type:       markType,
		IssuedAt:   now.Unix(),
		LogoURI:    configured.LogoURI,
		Ref:        configured.Ref,
		ExpiresAt:  expires,
		Delegation: configured.Delegation,
	}

	for name, value := range grant.Claims {
		switch {
		case !isPrintable(name):
			return "", 0, fault("the grant of the Trust Mark %q of %q has the Claim %q, whose name is empty, is not valid UTF-8 or has whitespace or a control character", markType, subject, name)
		// ASVS v5.0.0-15.3.3: Fields which are not meant to be set are protected. A grant cannot replace a Claim which
		// the specification defines, in any case.
		case slicesx.ContainsFold(markClaims, name):
			return "", 0, fault("the grant of the Trust Mark %q of %q has the Claim %q, which is a Claim that the specification defines for a Trust Mark, in any case", markType, subject, name)
		}

		if mark.Extra == nil {
			mark.Extra = make(map[string]json.RawMessage, len(grant.Claims))
		}

		if mark.Extra[name], err = json.Marshal(value); err != nil {
			return "", 0, fault("the Claim '%s' of the grant of the Trust Mark %q of %q could not be marshaled: %w", name, markType, subject, err)
		}
	}

	if compact, err = federation.SignTrustMark(ctx, e.signer(), mark, configured.Typ, e.at(now)); err != nil {
		if ctx.Err() != nil {
			return "", 0, ended(ctx)
		}

		return "", 0, fault("the Trust Mark %q of %q could not be signed: %w", markType, subject, err)
	}

	if mark.ExpiresAt != 0 {
		valid = time.Unix(mark.ExpiresAt, 0).Sub(time.Unix(mark.IssuedAt, 0))
	}

	return compact, valid, nil
}

func (e *Entity) grant(ctx context.Context, markType, subject string) (grant *TrustMarkGrant, err error) {
	grant, err = e.config.TrustMarkIssuer.Storage.GetTrustMarkGrant(ctx, markType, subject)

	switch {
	case ctx.Err() != nil:
		return nil, ended(ctx)
	case codeOf(err) == federation.ErrNotFound.Code:
		return nil, nil
	case err != nil:
		return nil, fault("the grant of the Trust Mark %q of %q could not be obtained: %w", markType, subject, err)
	case grant == nil:
		return nil, fault("the storage returned no grant and no error for the Trust Mark %q of %q", markType, subject)
	}

	return grant, nil
}

func (e *Entity) expiry(markType string, configured TrustMarkType, now time.Time) (expires int64, err error) {
	issued := now.Unix()

	if configured.Lifespan != 0 {
		expires = issued + int64(configured.Lifespan/time.Second)
	}

	if configured.Delegation == "" {
		return expires, nil
	}

	delegation, err := federation.ParseTrustMarkDelegation(configured.Delegation, e.config.Options)

	switch {
	case err != nil:
		return 0, fmt.Errorf("entity: the delegation of the Trust Mark type %q is not valid: %w", markType, err)
	case delegation.IssuedAt > now.Add(e.skew()).Unix():
		return 0, fmt.Errorf("entity: the delegation of the Trust Mark type %q is issued at %d, which is in the future: no Trust Mark of the type is issued until then", markType, delegation.IssuedAt)
	case delegation.ExpiresAt == 0:
		return expires, nil
	// ASVS v5.0.0-9.2.1: A token is used only within its validity time span. No Trust Mark is issued with an expired
	// delegation, and none outlives its delegation.
	case delegation.ExpiresAt <= issued:
		return 0, fmt.Errorf("entity: the delegation of the Trust Mark type %q expired at %d: no Trust Mark of the type is issued until it is replaced", markType, delegation.ExpiresAt)
	case expires == 0 || delegation.ExpiresAt < expires:
		return delegation.ExpiresAt, nil
	}

	return expires, nil
}

// skew returns the leeway for a time in the future.
func (e *Entity) skew() (skew time.Duration) {
	switch {
	case e.config.Options == nil || e.config.Options.ClockSkew == 0:
		return federation.DefaultClockSkew
	case e.config.Options.ClockSkew < 0:
		return 0
	default:
		return e.config.Options.ClockSkew
	}
}

func (e *Entity) trustMarkStatus(ctx context.Context, compact string) (response string, err error) {
	claimed, err := federation.UnverifiedTrustMarkIssuer(compact)

	switch {
	case err != nil:
		return "", err
	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. The Entity answers for its own Trust Marks
	// only.
	case claimed != e.config.EntityID:
		return "", federation.ErrNotFound.WithDescription("The Trust Mark was not issued by this Entity.")
	}

	keys, err := e.config.Signer.PublicKeys(ctx)

	switch {
	case ctx.Err() != nil:
		return "", ended(ctx)
	case err != nil:
		return "", fault("the public Federation Entity Keys could not be obtained: %w", err)
	}

	now := e.now(ctx)

	opts := e.own(now)

	opts.TrustMarkTypes = e.markTypes

	status, err := e.status(ctx, compact, keys, opts, now)
	if err != nil {
		return "", err
	}

	switch response, err = federation.SignTrustMarkStatusResponse(ctx, e.signer(), e.config.EntityID, compact, status, opts); {
	case err == nil:
		return response, nil
	case ctx.Err() != nil:
		return "", ended(ctx)
	default:
		return "", fault("the Trust Mark status response could not be signed: %w", err)
	}
}

func (e *Entity) status(ctx context.Context, compact string, keys *jose.JSONWebKeySet, opts *federation.Options, now time.Time) (status string, err error) {
	mark, expired, err := e.verified(compact, keys, opts, now)

	switch {
	case err != nil:
		return "", err
	case mark == nil:
		return federation.StatusInvalid, nil
	}

	if _, ok := e.config.TrustMarkIssuer.Types[mark.Type]; !ok {
		return "", notKnown()
	}

	status, err = e.config.TrustMarkIssuer.Storage.GetTrustMarkStatus(ctx, mark)

	switch {
	case ctx.Err() != nil:
		return "", ended(ctx)
	case codeOf(err) == federation.ErrNotFound.Code:
		return "", notKnown()
	case err != nil:
		return "", fault("the status of the Trust Mark %q of %q could not be obtained: %w", mark.Type, mark.Subject, err)
	// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. A status of the storage which is empty, too
	// long or not printable is not signed.
	case !isStatus(status):
		return "", fault("the storage returned the status %q for the Trust Mark %q of %q, which is empty, is larger than %d bytes, is not valid UTF-8 or has whitespace or a control character", status, mark.Type, mark.Subject, maxStatusBytes)
	case status == federation.StatusActive && expired:
		return federation.StatusExpired, nil
	}

	return status, nil
}

func (e *Entity) verified(compact string, keys *jose.JSONWebKeySet, opts *federation.Options, now time.Time) (mark *federation.TrustMark, expired bool, err error) {
	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature with trusted
	// keys. The status is only looked up for a Trust Mark which a current key of the Entity verifies.
	mark, err = federation.VerifyTrustMark(compact, keys, opts)

	switch {
	case err == nil:
		// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A Trust Mark is expired from its
		// 'exp' on, without a leeway.
		expired = mark.ExpiresAt != 0 && mark.ExpiresAt <= now.Unix()
	case errors.Is(err, federation.ErrTrustMarkExpired):
		expired = true

		if mark, err = federation.ParseTrustMark(compact, opts); err != nil {
			return nil, false, fault("the Trust Mark which is expired could not be parsed: %w", err)
		}
	case errors.Is(err, federation.ErrServerError):
		return nil, false, fault("the Trust Mark could not be verified: %w", err)
	default:
		return nil, false, nil
	}

	if mark.Delegation == "" {
		return mark, expired, nil
	}

	delegation, err := federation.ParseTrustMarkDelegation(mark.Delegation, opts)

	switch {
	case err != nil, delegation.IssuedAt > now.Add(e.skew()).Unix():
		return nil, false, nil
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A Trust Mark whose delegation has
	// expired is expired.
	case delegation.ExpiresAt != 0 && delegation.ExpiresAt <= now.Unix():
		expired = true
	}

	return mark, expired, nil
}

func isStatus(status string) (is bool) {
	return isPrintable(status) && len(status) <= maxStatusBytes
}

func isPrintable(value string) (is bool) {
	return value != "" && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func (e *Entity) issued(ctx context.Context, markType string) (issued bool) {
	configured, ok := e.config.TrustMarkIssuer.Types[markType]
	if !ok {
		return false
	}

	if _, err := e.expiry(markType, configured, e.now(ctx)); err != nil {
		e.once(ctx, err)

		return false
	}

	return true
}

func (e *Entity) once(ctx context.Context, cause error) {
	if _, reported := e.reports.Load(cause.Error()); reported {
		return
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-15.4.1: Memory is bounded and shared objects are accessed safely. The count is
	// reserved atomically before a fault is remembered.
	for count := e.reported.Load(); count < reportedLimit; count = e.reported.Load() {
		if !e.reported.CompareAndSwap(count, count+1) {
			continue
		}

		if _, reported := e.reports.LoadOrStore(cause.Error(), struct{}{}); reported {
			e.reported.Add(-1)

			return
		}

		break
	}

	e.report(ctx, federation.ErrServerError.WithCause(cause))
}

func (e *Entity) repaired(cause error) {
	if _, reported := e.reports.LoadAndDelete(cause.Error()); reported {
		e.reported.Add(-1)
	}
}

type delegationError struct {
	cause error
}

func (e *delegationError) Error() (message string) {
	return e.cause.Error()
}

func (e *delegationError) Unwrap() (cause error) {
	return e.cause
}

func (e *Entity) marked(ctx context.Context, markType, subject string) (ids []string, err error) {
	if !e.issued(ctx, markType) {
		return []string{}, nil
	}

	grant, err := e.grant(ctx, markType, subject)

	switch {
	case err != nil:
		return nil, err
	case grant == nil:
		return []string{}, nil
	}

	return []string{subject}, nil
}

func (e *Entity) subjects(ctx context.Context, markType string) (ids []string, err error) {
	if !e.issued(ctx, markType) {
		return []string{}, nil
	}

	subjects, err := e.config.TrustMarkIssuer.Storage.ListTrustMarkSubjects(ctx, markType)

	switch {
	case ctx.Err() != nil:
		return nil, ended(ctx)
	case err != nil:
		return nil, fault("the Entities with the Trust Mark %q could not be listed: %w", markType, err)
	}

	ids = make([]string, 0, len(subjects))

	for i, subject := range subjects {
		if !federation.IsEntityIdentifier(subject) {
			return nil, fault("the subject at index %d of the Trust Mark %q is %q, which is not an Entity Identifier", i, markType, subject)
		}

		ids = append(ids, subject)
	}

	slices.Sort(ids)

	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			return nil, fault("the storage returned the subject %q of the Trust Mark %q more than once", ids[i], markType)
		}
	}

	return ids, nil
}

func (e *Entity) trustMarked(ctx context.Context, filter *listFilter) (marked map[string]struct{}, err error) {
	types := []string{filter.markType}

	if filter.markType == "" {
		types = slices.Sorted(maps.Keys(e.config.TrustMarkIssuer.Types))
	}

	marked = map[string]struct{}{}

	for _, markType := range types {
		var ids []string

		if ids, err = e.subjects(ctx, markType); err != nil {
			return nil, err
		}

		for _, id := range ids {
			marked[id] = struct{}{}
		}
	}

	return marked, nil
}

func (c *Config) issuer() (err error) {
	issuer := c.TrustMarkIssuer

	if issuer == nil {
		for _, e := range c.Endpoints.all() {
			if e.location != "" && slices.Contains(trustMarkEndpoints, e.parameter) {
				return fmt.Errorf("entity: Endpoints.%s is configured without a TrustMarkIssuer", e.field)
			}
		}

		return nil
	}

	switch {
	case issuer.Storage == nil:
		return errors.New("entity: the Storage of the TrustMarkIssuer is nil")
	case len(issuer.Types) == 0:
		return errors.New("entity: the Types of the TrustMarkIssuer are empty")
	case c.Endpoints.TrustMarkStatus == "":
		return errors.New("entity: a TrustMarkIssuer is configured without Endpoints.TrustMarkStatus, which a Trust Mark Issuer publishes")
	}

	for _, markType := range slices.Sorted(maps.Keys(issuer.Types)) {
		if err = c.markType(markType, issuer.Types[markType]); err != nil {
			return err
		}
	}

	return nil
}

func (c *Config) markType(markType string, configured TrustMarkType) (err error) {
	if !isPrintable(markType) {
		return fmt.Errorf("entity: the Trust Mark type identifier %q of the TrustMarkIssuer is empty, is not valid UTF-8 or has whitespace or a control character", markType)
	}

	if err = checkWebURL(configured.LogoURI); err != nil {
		return fmt.Errorf("entity: the LogoURI of the Trust Mark type %q %w", markType, err)
	}

	if err = checkWebURL(configured.Ref); err != nil {
		return fmt.Errorf("entity: the Ref of the Trust Mark type %q %w", markType, err)
	}

	if configured.Lifespan < 0 || configured.Lifespan%time.Second != 0 {
		return fmt.Errorf("entity: the Lifespan of the Trust Mark type %q is negative or is not a whole number of seconds", markType)
	}

	trial := &federation.TrustMark{
		Issuer:     c.EntityID,
		Subject:    c.EntityID,
		Type:       markType,
		IssuedAt:   1,
		LogoURI:    configured.LogoURI,
		Ref:        configured.Ref,
		Delegation: configured.Delegation,
	}

	if err = federation.CheckTrustMark(trial, configured.Typ, c.Options); err != nil {
		return fmt.Errorf("entity: the Trust Mark type %q of the TrustMarkIssuer is refused: %w", markType, err)
	}

	if configured.Delegation == "" {
		return nil
	}

	if _, err = federation.ParseTrustMarkDelegation(configured.Delegation, c.Options); err != nil {
		return fmt.Errorf("entity: the delegation of the Trust Mark type %q is refused with the Options: %w", markType, err)
	}

	return nil
}

func (c *Config) markTypes() (types map[string][]string) {
	if c.Options != nil && c.Options.TrustMarkTypes != nil {
		types = make(map[string][]string, len(c.Options.TrustMarkTypes))

		for markType, accepted := range c.Options.TrustMarkTypes {
			types[markType] = slices.Clone(accepted)
		}
	}

	if c.TrustMarkIssuer == nil {
		return types
	}

	for markType, configured := range c.TrustMarkIssuer.Types {
		if configured.Typ == "" || configured.Typ == federation.TypeTrustMark || slices.Contains(types[markType], configured.Typ) {
			continue
		}

		if types == nil {
			types = map[string][]string{}
		}

		types[markType] = append(types[markType], configured.Typ)
	}

	return types
}

func checkWebURL(location string) (err error) {
	if location == "" {
		return nil
	}

	if !isPrintable(location) {
		return errors.New("is not valid UTF-8 or has whitespace or a control character")
	}

	// ASVS v5.0.0-1.2.2: Only safe URLs are published. The scheme is limited to https and http when the Trust Mark is
	// checked, and userinfo is refused here.
	if u, err := url.Parse(location); err == nil && u.User != nil {
		return errors.New("has a userinfo component")
	}

	return nil
}

func notKnown() (err error) {
	return federation.ErrNotFound.WithDescription("The Trust Mark is not known to this Entity.")
}

func notIssuer() (err error) {
	return federation.ErrNotFound.WithDescription("The Entity does not issue Trust Marks.")
}

func notMarked() (err error) {
	return federation.ErrNotFound.WithDescription("The Entity does not have the Trust Mark.")
}
