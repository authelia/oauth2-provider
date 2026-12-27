// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/httpguard"
)

// EndpointClient makes requests to the federation endpoints of other Entities. Every method takes the Entity Identifier
// of the Entity whose endpoint it is and the URL of the endpoint, which is taken from the 'federation_entity' metadata
// of that Entity. Without a Signer the request is an HTTP GET request with the parameters in the query component, which
// follow the query component of the endpoint when it has one, except the Trust Mark status request which is always an
// HTTP POST request. With a Signer the request is an HTTP POST request with the parameters in the body, followed by
// 'client_assertion_type' and 'client_assertion', whose value NewEndpointClientAssertion signs for that request alone
// with the Entity Identifier of the Entity as its audience. The assertion is sent in no other place and is in the text
// of no error. Neither the logger nor the log hooks of the Client see a request with the assertion. Its Middleware, its
// AttemptHook and its transport receive the request with its body, and so the assertion: they MUST NOT record the body.
//
// ListSubordinates, Resolve, TrustMarkStatus, TrustMark, TrustMarkedEntities and HistoricalKeys do not read the
// metadata of the Entity. On a client with a Signer each of them sends the client authentication JWT, also to an
// endpoint which accepts only unauthenticated requests, against Section 8.8.1. A caller with a Signer MUST call them
// on the client which ForEndpoint returns for that metadata, and never on its own.
//
// Only an endpoint which uses the https scheme, has a host which is ASCII without percent-encoding, has no port or a
// port from 1 to 65535, has no userinfo or fragment component, and has a query component which is encoded and has no
// parameter of the request, is requested. The parameters of the request are 'client_assertion' and
// 'client_assertion_type' for every endpoint, 'entity_type', 'trust_marked', 'trust_mark_type' and 'intermediate' for
// a list endpoint, 'sub', 'trust_anchor' and 'entity_type' for a resolve endpoint, 'trust_mark' for a Trust Mark
// status endpoint, and 'trust_mark_type' and 'sub' for a Trust Mark endpoint and a Trust Marked Entities listing
// endpoint, whether or not the call sets them. A name of the query component is compared after its percent-encoding
// is removed, as an exact string, and both '&' and ';' separate parameters. A call is one request: a redirect is not
// followed, the retry settings of the Client are not used, and no cookie is stored or sent. The Client is not
// modified. A parameter is encoded as application/x-www-form-urlencoded. An Entity Identifier which is not valid, a
// required parameter which is empty and an endpoint which is refused are an ErrInvalidRequest, and a Client which is
// nil and a Signer which does not sign are an ErrServerError, before any request.
//
// The response is accepted only with the status code 200, the content type of the endpoint and a body which is no
// larger than MaxBodyBytes, which is counted after any content coding which the Client removes. A response with the
// status code 200 which is refused is an ErrInvalidTrustChain. A request which fails and a response which is not read
// within the Timeout are an ErrTemporarilyUnavailable. A context which ends is returned as its own error, without an
// error code.
//
// A response with another status code is an error which wraps an EndpointError with the status code and the error
// code of the response. The error codes 'not_found', 'invalid_subject', 'invalid_issuer', 'invalid_trust_anchor',
// 'invalid_trust_chain', 'invalid_metadata' and 'unsupported_parameter' are the Error of that code. The status codes
// 408, 429 and 500 or more and the error codes 'server_error' and 'temporarily_unavailable' are an
// ErrTemporarilyUnavailable. The status code 404 with another error code or none is an ErrNotFound. Every other
// response, which includes the error codes 'invalid_request' and 'invalid_client' and a redirect, is an
// ErrTemporarilyUnavailable: the error of another Entity is never an ErrServerError, an ErrInvalidClient or an
// ErrInvalidRequest of this one. An ErrTemporarilyUnavailable is therefore also a refusal which is final, and the
// Status and the Code of the EndpointError tell a caller whether the request is worth making again. The Error has a
// description of this package. The 'error_description' of the response is only in the text of the EndpointError. An
// error response is not signed, and MUST NOT change stored state.
//
// The requests are made to hosts which the Entities of a federation choose. The Client MUST refuse to connect to a
// special-use address after name resolution, as those of package addressguard do. One which evidently can not is an
// ErrServerError, as for an HTTPFetcher.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.2
type EndpointClient struct {
	// Client is the HTTP client, which is required and has an HTTPClient. Its transport and its timeout are used, its
	// hooks are for a request without a client authentication JWT, and its cookie jar is not used.
	//
	// A cache which it has from resilient.WithETagCache is used. With resilient.WithFreshness the cache answers from a
	// response it stored, without a request, for as long as the headers of that response permit: a list, a status or a
	// resolve response which changed is then seen only afterwards.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Client *resilient.Client

	// Signer provides the Federation Entity Key which signs the client authentication JWT of every request, and is
	// optional. Without it no request is authenticated. With it every request is, whatever the endpoint accepts: such a
	// client is only used through ForEndpoint, which applies the client authentication methods of the endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
	Signer Signer

	// EntityID is the Entity Identifier of the Entity which makes the requests, which is the 'iss' Claim and the 'sub'
	// Claim of the client authentication JWT. It is required with a Signer.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
	EntityID string

	// Timeout is the time which a request and the reading of its response is permitted to take. The default is
	// DefaultFetchTimeout.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Timeout time.Duration

	// MaxBodyBytes is the size of the largest response body which is accepted from every endpoint. The default is
	// 65536 bytes for a Trust Mark, 262144 bytes for a Trust Mark status response and for historical keys, and
	// 1048576 bytes for a resolve response and for a list.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxBodyBytes int64

	// MaxListEntries is the number of the Entity Identifiers of the largest list which is accepted. The default is
	// DefaultMaxListEntries.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2
	MaxListEntries int
}

// ListFilter is the parameters which filter a Subordinate listing. A field without a value is not sent.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
type ListFilter struct {
	// EntityTypes are the values of 'entity_type', which is sent once for each: the Entity Type Identifiers which a
	// listed Entity has.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	EntityTypes []string

	// TrustMarked is the value of 'trust_marked': whether only the Entities for which a Trust Mark is issued and
	// still valid are listed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	TrustMarked *bool

	// Intermediate is the value of 'intermediate': whether the Entities are filtered for being Intermediates.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	Intermediate *bool

	// TrustMarkType is the value of 'trust_mark_type': the Trust Mark type identifier for which a Trust Mark of a
	// listed Entity is issued and still valid.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
	TrustMarkType string
}

// EndpointError is the error response of a federation endpoint of another Entity. It is not signed. Its text has the
// status code, the error code and the 'error_description' of the response, of which at most 256 bytes are kept, and
// which is quoted as ASCII. An error code or an 'error_description' which has 16 or more consecutive bytes of the
// client authentication JWT of the request, or of its 'jti' Claim, is not kept. The text MUST NOT be sent to a client.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.2
type EndpointError struct {
	// Code is the value of 'error' of a response with the content type application/json which is a JSON object of at
	// most 4096 bytes without duplicate member names, when the value is a string of 1 to 64 of the characters which
	// RFC 6749 Section 5.2 permits and does not repeat the client authentication JWT. It is empty for every other
	// response, and for one whose body did not end within the Timeout of the EndpointClient.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	Code string

	// Status is the HTTP response status code.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	Status int

	description string
}

// Error returns the status code, the error code and the quoted description.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *EndpointError) Error() (message string) {
	if e == nil {
		return ""
	}

	message = "federation: the federation endpoint answered with the status code " + strconv.Itoa(e.Status)

	if e.Code != "" {
		message += " and the error " + strconv.QuoteToASCII(e.Code)
	}

	if e.description != "" {
		message += ": " + e.description
	}

	return message
}

// ListSubordinates returns the Entity Identifiers which the list endpoint of the Entity answers with, in the order of
// the response. The response has the content type application/json and is a JSON array of at most MaxListEntries
// strings, which is counted before duplicates are removed. A response with an element which is not an Entity Identifier
// is refused as a whole. An element which is the exact string of an earlier one is removed. The response is not signed:
// the list is not verified, and an Entity of it is a Subordinate only when the Entity issues a Subordinate Statement
// about it which VerifySignature accepts.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.2
func (c *EndpointClient) ListSubordinates(ctx context.Context, entity, endpoint string, filter ListFilter) (ids []string, err error) {
	r := &endpointRequest{entity: entity, endpoint: endpoint, defined: listParameters, accept: mediaTypeJSON, limit: maxResolveResponseLength}

	for _, entityType := range filter.EntityTypes {
		r.required(parameterEntityType, entityType)
	}

	if filter.TrustMarked != nil {
		r.add(parameterTrustMarked, strconv.FormatBool(*filter.TrustMarked))
	}

	if filter.TrustMarkType != "" {
		r.add(claimTrustMarkType, filter.TrustMarkType)
	}

	if filter.Intermediate != nil {
		r.add(parameterIntermediate, strconv.FormatBool(*filter.Intermediate))
	}

	var body []byte

	if body, err = c.do(ctx, r); err != nil {
		return nil, err
	}

	return c.identifiers(body, "")
}

// Resolve returns the resolve response which the resolve endpoint of the Entity answers with for the subject, which
// is an Entity Identifier, one or more Trust Anchors, which are Entity Identifiers, and the Entity Type Identifiers,
// which are optional. The response has the content type 'application/resolve-response+jwt'. It is returned as it is
// and is not verified: VerifyResolveResponse verifies it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
func (c *EndpointClient) Resolve(ctx context.Context, entity, endpoint, subject string, anchors, entityTypes []string) (compact string, err error) {
	r := &endpointRequest{entity: entity, endpoint: endpoint, defined: resolveParameters, accept: MediaTypeResolveResponse, limit: maxResolveResponseLength}

	r.identifier(claimSubject, subject)

	if len(anchors) == 0 {
		r.refuse(claimTrustAnchor)
	}

	for _, anchor := range anchors {
		r.identifier(claimTrustAnchor, anchor)
	}

	for _, entityType := range entityTypes {
		r.required(parameterEntityType, entityType)
	}

	return c.token(ctx, r)
}

// TrustMarkStatus returns the Trust Mark status response which the Trust Mark status endpoint of the Entity answers
// with for the Trust Mark. The request is always an HTTP POST request. The response has the content type
// 'application/trust-mark-status-response+jwt'. It is returned as it is and is not verified:
// VerifyTrustMarkStatusResponse verifies it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func (c *EndpointClient) TrustMarkStatus(ctx context.Context, entity, endpoint, mark string) (compact string, err error) {
	r := &endpointRequest{entity: entity, endpoint: endpoint, defined: statusParameters, accept: MediaTypeTrustMarkStatusResponse, limit: maxKeysJWTLength, post: true}

	r.required(claimTrustMark, mark)

	return c.token(ctx, r)
}

// TrustMark returns the Trust Mark which the Trust Mark endpoint of the Entity answers with for the Trust Mark type
// identifier and the subject, which is an Entity Identifier. The response has the content type
// 'application/trust-mark+jwt'. It is returned as it is and is not verified: TrustMarkValidator.Validate verifies it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.6.2
func (c *EndpointClient) TrustMark(ctx context.Context, entity, endpoint, markType, subject string) (compact string, err error) {
	r := &endpointRequest{entity: entity, endpoint: endpoint, defined: markParameters, accept: MediaTypeTrustMark, limit: int64(maxTrustMarkLength)}

	r.required(claimTrustMarkType, markType)
	r.identifier(claimSubject, subject)

	return c.token(ctx, r)
}

// TrustMarkedEntities returns the Entity Identifiers which the Trust Marked Entities listing endpoint of the Entity
// answers with for the Trust Mark type identifier, in the order of the response. The subject is optional and is an
// Entity Identifier. The response has the content type application/json and is a JSON array of at most
// MaxListEntries strings, which is counted before duplicates are removed. A response with an element which is not an
// Entity Identifier, or with a subject and an element which is not the subject, is refused as a whole. An element
// which is the exact string of an earlier one is removed. The response is not signed: the list is not verified, and
// an Entity of it has the Trust Mark only when TrustMarkValidator.Validate accepts its Trust Mark.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.5.2
func (c *EndpointClient) TrustMarkedEntities(ctx context.Context, entity, endpoint, markType, subject string) (ids []string, err error) {
	r := &endpointRequest{entity: entity, endpoint: endpoint, defined: markParameters, accept: mediaTypeJSON, limit: maxResolveResponseLength}

	r.required(claimTrustMarkType, markType)

	if subject != "" {
		r.identifier(claimSubject, subject)
	}

	var body []byte

	if body, err = c.do(ctx, r); err != nil {
		return nil, err
	}

	return c.identifiers(body, subject)
}

// HistoricalKeys returns the historical keys JWT which the historical keys endpoint of the Entity answers with. The
// response has the content type 'application/jwk-set+jwt'. It is returned as it is and is not verified:
// VerifyHistoricalKeys verifies it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
func (c *EndpointClient) HistoricalKeys(ctx context.Context, entity, endpoint string) (compact string, err error) {
	return c.token(ctx, &endpointRequest{entity: entity, endpoint: endpoint, accept: MediaTypeJWKSet, limit: maxKeysJWTLength})
}

// NewEndpointClientAssertion returns the client authentication JWT of the private_key_jwt method with which the
// Entity authenticates one request to a federation endpoint of the audience, signed with the Federation Entity Key of
// the Signer. The Claims 'iss' and 'sub' are the Entity Identifier of the Entity, 'aud' is the Entity Identifier of
// the Entity whose endpoint it is as a string, 'jti' is 32 random bytes which are base64url encoded, 'iat' is the
// current time and 'exp' is the current time and the lifespan. A lifespan of zero is
// DefaultEndpointClientAssertionLifespan, and a lifespan which is less than a second or more than
// MaxEndpointClientAssertionLifespan is refused. The 'typ' header parameter is 'JWT', which no other JWT of this
// package has. An assertion is for one request and MUST NOT be sent again. Every error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
func NewEndpointClientAssertion(ctx context.Context, signer Signer, entityID, audience string, lifespan time.Duration, opts *Options) (assertion string, err error) {
	var (
		seconds int64
		t       *tokenClaims
	)

	if err = kindClientAssertion.issuer(entityID); err != nil {
		return "", err
	}

	if err = ValidateEntityIdentifier(audience); err != nil {
		return "", kindClientAssertion.unsigned(fmt.Errorf("the audience is not an Entity Identifier: %w", withoutCode(err)))
	}

	if lifespan == 0 {
		lifespan = DefaultEndpointClientAssertionLifespan
	}

	if seconds, err = lifespanSeconds(lifespan); err != nil {
		return "", kindClientAssertion.unsigned(err)
	}

	// ASVS v5.0.0-13.2.1: Communication between backend components is authenticated with short-term tokens. An
	// assertion with a longer lifespan is not signed.
	if lifespan > MaxEndpointClientAssertionLifespan {
		return "", kindClientAssertion.unsigned(fmt.Errorf("it has a lifespan which is more than %s", MaxEndpointClientAssertionLifespan))
	}

	id := make([]byte, assertionIDBytes)

	// ASVS v5.0.0-11.5.1: Values which are not to be guessed come from a cryptographically secure generator with at
	// least 128 bits of entropy. The 'jti' is 32 bytes of crypto/rand.
	if _, err = rand.Read(id); err != nil {
		return "", kindClientAssertion.unsigned(fmt.Errorf("the random bytes of the Claim '%s' could not be read: %w", claimJWTID, err))
	}

	opts = opts.signing()

	now := opts.now()

	// ASVS v5.0.0-9.2.4: Tokens which one key issues for several audiences name the audience. The assertion is for
	// the one Entity whose endpoint is requested, which cannot use it at another.
	claims := map[string]any{
		claimIssuer:    entityID,
		claimSubject:   entityID,
		claimAudience:  audience,
		claimJWTID:     base64.RawURLEncoding.EncodeToString(id),
		claimIssuedAt:  now.Unix(),
		claimExpiresAt: now.Unix() + seconds,
	}

	if t, err = kindClientAssertion.check(claims, opts); err != nil {
		return "", err
	}

	if _, _, _, err = t.clientAssertion(audience); err != nil {
		return "", kindClientAssertion.unsigned(err)
	}

	return kindClientAssertion.sign(ctx, signer, claims, opts)
}

// VerifyEndpointClientAssertion returns the issuer, the 'jti' Claim and the last time of acceptance of the client
// authentication JWT of the private_key_jwt method of a request to a federation endpoint of the audience, which is the
// Entity Identifier of the Entity which verifies. The signature is verified with the one of the keys which has the
// 'kid' of the JWT before any Claim is read, and never with a key of the JWT.
//
// The keys are the Federation Entity Keys of the issuer: the 'jwks' Claim of the first statement of a Trust Chain of
// the issuer which ValidateTrustChain accepted. The caller learns which Entity that is from
// UnverifiedEndpointClientAssertionIssuer, whose result selects the Trust Chain and nothing else, and MUST refuse an
// assertion whose returned issuer is not the subject of that Trust Chain. The caller MUST refuse an assertion whose
// issuer and 'jti' it accepted before, and MUST remember them until the returned time, which is the 'exp' Claim, of
// which a value with a fraction is rounded up, and Options.ClockSkew.
//
// The JWT is no larger than 16384 bytes. Its 'typ' header parameter is absent or exactly 'JWT', which no other JWT of
// this package has, its 'alg' is in Options.Algorithms, which the caller sets to the algorithms of its
// 'endpoint_auth_signing_alg_values_supported', and its 'kid' has a value. The Claim 'iss' is an Entity Identifier and
// the Claim 'sub' is the same string. The Claim 'aud' is the audience as a string or as an array of that one string,
// and no other value. The Claim 'jti' is a string of 1 to 256 bytes. The Claim 'exp' is present, not in the past and
// not later than MaxEndpointClientAssertionLifespan after the current time, and 'iat' and 'nbf' are absent or not in
// the future, within Options.ClockSkew of the current time, which is taken once. Every other Claim is ignored.
//
// An assertion which is refused is an ErrInvalidClient. An audience which is not an Entity Identifier, and keys
// which are nil or empty, are an ErrServerError. No error has the assertion in its text.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
func VerifyEndpointClientAssertion(assertion, audience string, keys *jose.JSONWebKeySet, opts *Options) (issuer, jti string, expires time.Time, err error) {
	var t *tokenClaims

	if err = checkExpectedEntity(audience, nameClientAssertion); err != nil {
		return "", "", time.Time{}, err
	}

	// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: A confidential client is authenticated with a method which is based on
	// public-key cryptography. The signature of the private_key_jwt assertion is verified before a Claim is read. The
	// caller refuses a 'jti' which was used before.
	if t, err = kindClientAssertion.openTyped(assertion, clientAssertionType, keys, opts); err != nil {
		return "", "", time.Time{}, err
	}

	return t.clientAssertion(audience)
}

// UnverifiedEndpointClientAssertionIssuer returns the 'iss' Claim of a client authentication JWT of at most 16384
// bytes, which is an Entity Identifier. Nothing of the JWT is verified: the result is the Entity which the JWT claims
// to be from, MUST NOT be trusted, and is only for the choice of the Trust Chain whose keys
// VerifyEndpointClientAssertion verifies the JWT with. A JWT which is refused is an ErrInvalidClient.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
func UnverifiedEndpointClientAssertionIssuer(assertion string) (issuer string, err error) {
	var (
		payload []byte
		claims  map[string]json.RawMessage
	)

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. An assertion which is too
	// large is refused before it is decoded.
	if len(assertion) > maxClientAssertionLength {
		return "", kindClientAssertion.refuse(nil, "The %s is larger than is permitted.", nameClientAssertion)
	}

	segments := strings.Split(assertion, ".")

	if len(segments) != 3 {
		return "", kindClientAssertion.refuse(nil, "The JWT is not a JWS in the JWS Compact Serialization.")
	}

	// ASVS v5.0.0-1.5.3: Parsers of one data type behave consistently. Only the strict base64url encoding is accepted,
	// as it is when the signature is verified.
	if payload, err = base64.RawURLEncoding.Strict().DecodeString(segments[1]); err != nil {
		return "", kindClientAssertion.refuse(errors.New("federation: the payload is not base64url encoded"), "The JWT payload is not base64url encoded.")
	}

	if claims, err = decodeObject(payload); err != nil {
		return "", kindClientAssertion.refuse(err, "The JWT payload is not a JSON object without duplicate member names.")
	}

	if issuer, err = decodeIdentifier(claims[claimIssuer]); err != nil {
		return "", kindClientAssertion.refuse(err, "The Claim '%s' of the %s is not an Entity Identifier.", claimIssuer, nameClientAssertion)
	}

	return issuer, nil
}

// EndpointTrustMarkStatusClient is a TrustMarkStatusClient which asks the Trust Mark status endpoint of the issuer of
// a Trust Mark. It is safe for concurrent use when its fields are not changed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
type EndpointTrustMarkStatusClient struct {
	// Client makes the request, and is required.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.1
	Client *EndpointClient
}

// TrustMarkStatus returns the 'status' Claim of the Trust Mark status response of the issuer for the Trust Mark. The
// Trust Chain is one which ValidateTrustChain accepted for the issuer. The endpoint is the
// 'federation_trust_mark_status_endpoint' of the 'federation_entity' metadata of the Entity Configuration of the
// issuer as the issuer published it, and never of the Resolved Metadata, since the endpoint "MUST be published
// directly in Entity Configuration metadata and not in Subordinate Statements". The response is one which
// VerifyTrustMarkStatusResponse accepts from the issuer, about the Trust Mark, with the Federation Entity Keys of the
// Entity Configuration and with the options, which are those of the validation which asks: a TrustMarkValidator gives
// its own, and the current time is taken when the response is validated.
//
// The request is authenticated only as the 'federation_trust_mark_status_endpoint_auth_methods' of the same metadata
// permits, which is 'none' alone when it is absent. With 'private_key_jwt', a Signer of the Client, and a signing key
// whose algorithm is in 'endpoint_auth_signing_alg_values_supported' or that parameter absent, the request is
// authenticated, also when 'none' is listed. Otherwise, with 'none', the request is made by a copy of the Client
// without its Signer. Otherwise no request is made and the error is an ErrServerError: the Client does not have a
// method which the endpoint requires. A parameter which is not an array of strings with a value, or a list of methods
// which is empty, is an ErrInvalidMetadata without a request. The Client is not modified.
//
// An issuer which does not publish the endpoint as a string with a value is an ErrInvalidMetadata, without a
// request. An ErrInvalidMetadata and an ErrServerError are a status which was not obtained, which
// TrustMarkValidator reports as an ErrTemporarilyUnavailable: the Trust Mark is neither active nor refused as not
// active. An ErrNotFound is only a response of the endpoint with the status code 404, whatever its error code. A
// Client or a Trust Chain which is nil or was not validated is an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
func (c *EndpointTrustMarkStatusClient) TrustMarkStatus(ctx context.Context, issuer *TrustChain, mark string, opts *Options) (status string, err error) {
	if c == nil || c.Client == nil {
		return "", ErrServerError.WithCause(errors.New("federation: the endpoint client of the Trust Mark status client is nil"))
	}

	configuration := issuer.validatedConfiguration()

	if configuration == nil {
		return "", ErrServerError.WithCause(errors.New("federation: the Trust Chain of the issuer of the Trust Mark is not one which was validated"))
	}

	endpoint, ok := configuration.Metadata[EntityTypeFederationEntity][MetadataTrustMarkStatusEndpoint].(string)
	if !ok || endpoint == "" {
		return "", ErrInvalidMetadata.WithDescription("The issuer of the Trust Mark does not publish a Trust Mark status endpoint in its Entity Configuration.")
	}

	var (
		client   *EndpointClient
		compact  string
		response *TrustMarkStatusResponse
	)

	if client, err = c.Client.ForEndpoint(ctx, configuration.Metadata[EntityTypeFederationEntity], MetadataTrustMarkStatusEndpoint); err != nil {
		return "", err
	}

	if compact, err = client.TrustMarkStatus(ctx, issuer.Subject, endpoint, mark); err != nil {
		remote, ok := errors.AsType[*EndpointError](err)
		if ok && remote.Status == http.StatusNotFound {
			return "", ErrNotFound.WithDescription("The Trust Mark status endpoint does not know the Trust Mark.").WithCause(remote)
		}

		// A Trust Mark which is not known is the status code 404 only.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
		if errors.Is(err, ErrNotFound) {
			cause := withoutCode(err)

			if remote != nil {
				cause = remote
			}

			return "", ErrTemporarilyUnavailable.WithDescription("The Trust Mark status endpoint did not accept the request.").WithCause(cause)
		}

		return "", err
	}

	if response, err = VerifyTrustMarkStatusResponse(compact, issuer.Subject, mark, configuration.JWKS, opts); err != nil {
		return "", err
	}

	return response.Status, nil
}

func (c *TrustChain) validatedConfiguration() (configuration *EntityStatement) {
	if c == nil || c.registration || len(c.raw) == 0 || len(c.Statements) == 0 {
		return nil
	}

	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted sources. Keys are taken only from the Entity
	// Configuration of a Trust Chain which was validated, and not from a registration request.
	if configuration = c.Statements[0]; !configuration.verified() || !configuration.IsEntityConfiguration() || configuration.Issuer != c.Subject {
		return nil
	}

	return configuration
}

// ForEndpoint returns the client which requests a federation endpoint as its client authentication methods permit. The
// metadata is the 'federation_entity' metadata of the Entity whose endpoint it is, and the endpoint is the name of the
// metadata parameter with its URL, such as MetadataListEndpoint. The methods are those of the parameter with that name
// and the MetadataAuthMethodsSuffix: "If omitted, the default value for these methods is ["none"], indicating that only
// unauthenticated requests are accepted."
//
// ListSubordinates, Resolve, TrustMarkStatus, TrustMark, TrustMarkedEntities and HistoricalKeys do not read the
// metadata: called on a client with a Signer and not on the result of this method, they authenticate whatever Section
// 8.8.1 says.
//
// With 'private_key_jwt', a Signer, and a signing key whose algorithm is in
// 'endpoint_auth_signing_alg_values_supported' or that parameter absent, the result is the client itself, which
// authenticates. Otherwise, with 'none', it is a copy without the Signer, which does not. Otherwise the error is an
// ErrServerError: the client does not have a method which the endpoint requires. A parameter which is not an array of
// strings with a value, or a list of methods which is empty, is an ErrInvalidMetadata. The client is not modified, and
// no request is made.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
func (c *EndpointClient) ForEndpoint(ctx context.Context, metadata map[string]any, endpoint string) (client *EndpointClient, err error) {
	if c == nil {
		return nil, ErrServerError.WithCause(fmt.Errorf("federation: the %s is nil", nameEndpointClient))
	}

	methods := []string{EndpointAuthMethodNone}

	if raw, ok := metadata[endpoint+MetadataAuthMethodsSuffix]; ok {
		if methods, ok = metadataStrings(raw); !ok || len(methods) == 0 {
			return nil, ErrInvalidMetadata.WithDescription("The Entity publishes client authentication methods of the federation endpoint which are not an array of strings with a value.")
		}
	}

	if c.Signer != nil && slices.Contains(methods, EndpointAuthMethodPrivateKeyJWT) {
		var supported bool

		if supported, err = c.signs(ctx, metadata); err != nil {
			return nil, err
		}

		if supported {
			return c, nil
		}
	}

	// ASVS v5.0.0-16.5.3: The application fails securely. An endpoint which requires authentication is not requested
	// without it.
	if !slices.Contains(methods, EndpointAuthMethodNone) {
		return nil, ErrServerError.WithCause(errors.New("federation: the federation endpoint requires a client authentication method which the endpoint client does not have: it has no Signer, the endpoint does not accept the algorithm of its signing key, or the method is not private_key_jwt"))
	}

	unauthenticated := *c

	unauthenticated.Signer, unauthenticated.EntityID = nil, ""

	return &unauthenticated, nil
}

func (c *EndpointClient) signs(ctx context.Context, metadata map[string]any) (supported bool, err error) {
	raw, ok := metadata[MetadataEndpointAuthSigningAlgValuesSupported]
	if !ok {
		return true, nil
	}

	algorithms, ok := metadataStrings(raw)
	if !ok {
		return false, ErrInvalidMetadata.WithDescription("The Entity publishes client authentication signing algorithms of its federation endpoints which are not an array of strings with a value.")
	}

	var (
		key *jose.JSONWebKey
		alg jose.SignatureAlgorithm
	)

	if key, err = c.Signer.SigningKey(ctx); err != nil {
		return false, ErrServerError.WithCause(fmt.Errorf("federation: the signing key could not be obtained: %w", err))
	}

	if key == nil {
		return false, ErrServerError.WithCause(errors.New("federation: the signer has no signing key"))
	}

	if alg, err = signingAlgorithm(key); err != nil {
		return false, ErrServerError.WithCause(err)
	}

	return slices.Contains(algorithms, string(alg)), nil
}

func metadataStrings(raw any) (values []string, ok bool) {
	elements, ok := raw.([]any)
	if !ok {
		return nil, false
	}

	values = make([]string, 0, len(elements))

	for _, element := range elements {
		value, ok := element.(string)
		if !ok || value == "" {
			return nil, false
		}

		values = append(values, value)
	}

	return values, true
}

type endpointRequest struct {
	entity   string
	endpoint string
	defined  []string
	accept   string
	limit    int64
	post     bool

	parameters []string
	err        error
}

func (r *endpointRequest) add(name, value string) {
	// ASVS v5.0.0-1.2.2: Untrusted data is encoded for its context when a URL is built. Every parameter value is URL
	// encoded.
	r.parameters = append(r.parameters, name+"="+url.QueryEscape(value))
}

func (r *endpointRequest) refuse(name string) {
	if r.err == nil {
		r.err = ErrInvalidRequest.WithDescription("The parameter '%s' of the request to the federation endpoint has no value.", name)
	}
}

func (r *endpointRequest) required(name, value string) {
	if value == "" {
		r.refuse(name)
	}

	r.add(name, value)
}

func (r *endpointRequest) identifier(name, value string) {
	if err := ValidateEntityIdentifier(value); err != nil && r.err == nil {
		r.err = ErrInvalidRequest.WithDescription("The parameter '%s' of the request to the federation endpoint is not an Entity Identifier.", name).WithCause(withoutCode(err))
	}

	r.add(name, value)
}

func (c *EndpointClient) token(ctx context.Context, r *endpointRequest) (compact string, err error) {
	var body []byte

	if body, err = c.do(ctx, r); err != nil {
		return "", err
	}

	if len(body) == 0 {
		return "", ErrInvalidTrustChain.WithDescription("The response of the federation endpoint is empty.")
	}

	return string(body), nil
}

func (c *EndpointClient) identifiers(body []byte, subject string) (ids []string, err error) {
	if ids, err = decodeStrings(body); err != nil {
		return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint is not a JSON array of strings.").WithCause(err)
	}

	limit := c.MaxListEntries

	if limit <= 0 {
		limit = DefaultMaxListEntries
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A list with more entries
	// than the limit is refused.
	if len(ids) > limit {
		return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint lists more Entities than is permitted.").WithCause(fmt.Errorf("federation: the list has more than %d elements", limit))
	}

	listed, seen := ids, make(map[string]struct{}, len(ids))

	ids = make([]string, 0, len(listed))

	for i, id := range listed {
		// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. Every entry which another Entity lists
		// is an Entity Identifier.
		if err = ValidateEntityIdentifier(id); err != nil {
			return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint lists a value which is not an Entity Identifier.").WithCause(fmt.Errorf("federation: the element at index %d is not valid: %w", i, withoutCode(err)))
		}

		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. A response to a request about one subject
		// lists no other.
		if subject != "" && id != subject {
			return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint lists an Entity which is not the subject of the request.").WithCause(fmt.Errorf("federation: the element at index %d is not the subject", i))
		}

		if _, ok := seen[id]; ok {
			continue
		}

		seen[id] = struct{}{}

		ids = append(ids, id)
	}

	return ids, nil
}

func (c *EndpointClient) do(ctx context.Context, r *endpointRequest) (body []byte, err error) {
	var (
		client *resilient.Client
		u      *url.URL
	)

	if c == nil {
		return nil, ErrServerError.WithCause(fmt.Errorf("federation: the HTTP client of the %s is nil", nameEndpointClient))
	}

	if client, err = scopedClient(c.Client, nameEndpointClient); err != nil {
		return nil, err
	}

	if err = ValidateEntityIdentifier(r.entity); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The Entity whose federation endpoint is requested is not named by an Entity Identifier.").WithCause(withoutCode(err))
	}

	// ASVS v5.0.0-15.3.7, v5.0.0-1.3.6: HTTP parameter pollution and server-side request forgery are prevented. The
	// endpoint is a canonical https URL whose query has none of the parameters which the request adds.
	if u, err = parseEndpoint(r.endpoint, append(slices.Clone(r.defined), parameterClientAssertion, parameterClientAssertionType)); err != nil {
		return nil, err
	}

	if r.err != nil {
		return nil, r.err
	}

	if ctx.Err() != nil {
		return nil, endpointContextError(ctx)
	}

	var assertion string

	parameters, post := slices.Clone(r.parameters), r.post

	if c.Signer != nil {
		if assertion, err = NewEndpointClientAssertion(ctx, c.Signer, c.EntityID, r.entity, DefaultEndpointClientAssertionLifespan, nil); err != nil {
			return nil, err
		}

		// ASVS v5.0.0-14.2.1: Sensitive data is sent in the body and not in the URL. A request with an assertion is an
		// HTTP POST request whose form has it.
		parameters, post = append(parameters, parameterClientAssertionType+"="+url.QueryEscape(clientAssertionTypeJWTBearer), parameterClientAssertion+"="+url.QueryEscape(assertion)), true

		// The assertion authenticates the Entity, so neither the logger nor the log hooks of the Client see the request.
		// ASVS v5.0.0-16.2.5: Credentials are not logged. The logger and the log hooks of the HTTP client do not see a
		// request with an assertion.
		client = httpguard.Unlogged(client)
	}

	var form []byte

	method, encoded := http.MethodGet, strings.Join(parameters, "&")

	switch {
	case post:
		method, form = http.MethodPost, []byte(encoded)
	case encoded != "" && u.RawQuery != "":
		u.RawQuery += "&" + encoded
	case encoded != "":
		u.RawQuery = encoded
	}

	return c.exchange(ctx, client, r, method, u.String(), form, assertion)
}

func (c *EndpointClient) exchange(ctx context.Context, client *resilient.Client, r *endpointRequest, method, location string, form []byte, assertion string) (body []byte, err error) {
	timeout, limit := c.Timeout, c.MaxBodyBytes

	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}

	if limit <= 0 {
		limit = r.limit
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when an external resource is slow or fails.
	// The request and the reading of its response end after the timeout.
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		request  *http.Request
		response *http.Response
		complete bool
	)

	if request, err = newRequest(requestCtx, method, location, r.accept, form); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The request to the federation endpoint could not be made.").WithCause(err)
	}

	if response, err = doRequest(client, request); err != nil {
		return nil, endpointFailure(ctx, err)
	}

	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, endpointRefusal(ctx, requestCtx, response, assertion)
	}

	if mediaType, _, _ := mime.ParseMediaType(response.Header.Get(headerContentType)); mediaType != r.accept {
		return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint does not have the content type of the endpoint.").WithCause(fmt.Errorf("federation: the response does not have the content type '%s'", r.accept))
	}

	if body, complete, err = readBody(requestCtx, response.Body, limit); err != nil {
		return nil, endpointFailure(ctx, err)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A response which is larger
	// than the limit is refused and is not read further.
	if !complete {
		return nil, ErrInvalidTrustChain.WithDescription("The response of the federation endpoint is larger than is permitted.").WithCause(fmt.Errorf("federation: the response body is larger than %d bytes", limit))
	}

	return body, nil
}

func endpointContextError(ctx context.Context) (err error) {
	return fmt.Errorf("federation: the context ended before the federation endpoint answered: %w", ctx.Err())
}

func endpointFailure(ctx context.Context, cause error) (err error) {
	// The Client has a limit of its own, which a response can exceed before MaxBodyBytes is checked.
	if errors.Is(cause, resilient.ErrBodyTooLarge) {
		return ErrInvalidTrustChain.WithDescription("The response of the federation endpoint is larger than is permitted.").WithCause(cause)
	}

	if ctx.Err() != nil {
		return endpointContextError(ctx)
	}

	return ErrTemporarilyUnavailable.WithDescription("The federation endpoint could not be requested.").WithCause(cause)
}

func endpointRefusal(ctx, requestCtx context.Context, response *http.Response, assertion string) (err error) {
	remote := &EndpointError{Status: response.StatusCode}

	if mediaType, _, _ := mime.ParseMediaType(response.Header.Get(headerContentType)); mediaType == mediaTypeJSON {
		if body, complete, err := readBody(requestCtx, response.Body, maxErrorBodyBytes); err == nil && complete {
			remote.read(body, assertion)
		}
	}

	if ctx.Err() != nil {
		return endpointContextError(ctx)
	}

	return remote.local().WithCause(remote)
}

func (e *EndpointError) read(body []byte, assertion string) {
	object, err := decodeObject(body)
	if err != nil {
		return
	}

	// ASVS v5.0.0-16.2.5, v5.0.0-16.5.1: Credentials are neither logged nor exposed by an error. A code or description
	// of the remote Entity which repeats a part of the assertion or its 'jti' is dropped below.
	secrets := assertionSecrets(assertion)

	if code, err := decodeString(object[errorMemberCode]); err == nil && isErrorCode(code) && !repeats(code, secrets) {
		e.Code = code
	}

	description, err := decodeString(object[errorMemberDescription])
	if err != nil || description == "" || repeats(description, secrets) {
		return
	}

	if len(description) > errorDescriptionLimit {
		end := errorDescriptionLimit

		for end > 0 && !utf8.RuneStart(description[end]) {
			end--
		}

		description = description[:end] + "..."
	}

	// ASVS v5.0.0-16.4.1: Log injection is prevented by encoding. The remote description is truncated and quoted, so
	// that it adds no line or control character to an error which is logged.
	e.description = strconv.QuoteToASCII(description)
}

func assertionSecrets(assertion string) (secrets []string) {
	if assertion == "" {
		return nil
	}

	secrets = []string{assertion}

	segments := strings.Split(assertion, ".")

	if len(segments) != 3 {
		return secrets
	}

	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return secrets
	}

	claims, err := decodeObject(payload)
	if err != nil {
		return secrets
	}

	if jti, err := decodeString(claims[claimJWTID]); err == nil {
		secrets = append(secrets, jti)
	}

	return secrets
}

func repeats(text string, secrets []string) (repeated bool) {
	for _, secret := range secrets {
		for i := 0; i+assertionRunLength <= len(secret); i++ {
			if strings.Contains(text, secret[i:i+assertionRunLength]) {
				return true
			}
		}
	}

	return false
}

func (e *EndpointError) local() (local *Error) {
	if e.Status == http.StatusRequestTimeout || e.Status == http.StatusTooManyRequests || e.Status >= http.StatusInternalServerError || e.Code == ErrServerError.Code || e.Code == ErrTemporarilyUnavailable.Code {
		return ErrTemporarilyUnavailable.WithDescription("The federation endpoint is not able to answer the request at this time.")
	}

	for _, kept := range endpointErrors {
		if e.Code == kept.Code {
			return kept
		}
	}

	if e.Status == http.StatusNotFound {
		return ErrNotFound.WithDescription("The federation endpoint does not have what was requested.")
	}

	return ErrTemporarilyUnavailable.WithDescription("The federation endpoint did not accept the request.")
}

func isErrorCode(code string) (valid bool) {
	if code == "" || len(code) > errorCodeLimit {
		return false
	}

	for i := range len(code) {
		// ASVS v5.0.0-16.4.1: Log injection is prevented. An error code of a remote Entity with a character which is
		// not printable ASCII, or a quote or backslash, is dropped.
		if c := code[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}

	return true
}

func clientAssertionType(header map[string]json.RawMessage) (err error) {
	if _, ok := header[headerType]; !ok {
		return nil
	}

	// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type. The 'typ' of an assertion is absent or exactly
	// 'JWT', which no other JWT of this package has.
	return exactType(typeClientAssertion)(header)
}

func (t *tokenClaims) clientAssertion(audience string) (issuer, jti string, expires time.Time, err error) {
	var (
		raw       json.RawMessage
		audiences []string
		expiry    *numericDate
	)

	if raw, err = t.required(claimIssuer); err != nil {
		return "", "", time.Time{}, err
	}

	if issuer, err = decodeIdentifier(raw); err != nil {
		return "", "", time.Time{}, t.fault(err, claimIssuer)
	}

	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. A client authentication JWT is about its own
	// issuer.
	if err = t.expected(claimSubject, issuer, "the value of the Claim '"+claimIssuer+"'"); err != nil {
		return "", "", time.Time{}, err
	}

	if raw, err = t.required(claimAudience); err != nil {
		return "", "", time.Time{}, err
	}

	if audiences, err = decodeAudience(raw); err != nil {
		return "", "", time.Time{}, t.fault(err, claimAudience)
	}

	// ASVS v5.0.0-9.2.3: A token is accepted only by the service which it is intended for. The audience is exactly this
	// Entity and no other.
	if len(audiences) != 1 || audiences[0] != audience {
		return "", "", time.Time{}, t.kind.refuse(nil, "The Claim '%s' of the %s is not the Entity Identifier of the Entity whose federation endpoint it is, and that alone.", claimAudience, t.kind.name)
	}

	if jti, err = t.value(claimJWTID); err != nil {
		return "", "", time.Time{}, err
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The identifier which a
	// caller remembers against replay is bounded.
	if len(jti) > maxAssertionIDLength {
		return "", "", time.Time{}, t.kind.refuse(nil, "The Claim '%s' of the %s is longer than is permitted.", claimJWTID, t.kind.name)
	}

	if _, expiry, err = t.times(false, true); err != nil {
		return "", "", time.Time{}, err
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The 'exp' is required, is compared by
	// times, and is refused when it is further away than the maximum lifespan.
	if expiry.after(t.opts.now().Add(t.opts.skew() + MaxEndpointClientAssertionLifespan)) {
		return "", "", time.Time{}, t.kind.refuse(nil, "The Claim '%s' of the %s is later than is permitted.", claimExpiresAt, t.kind.name)
	}

	return issuer, jti, time.Unix(expiry.ceil(), 0).Add(t.opts.overdue()), nil
}
