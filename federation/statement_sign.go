// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// StatementSigning is what SignEntityStatement signs with an Entity Statement and which is not a field of it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
type StatementSigning struct {
	// TrustChain is the value of the 'trust_chain' header parameter, the Trust Chain of the issuer of the statement.
	// It is absent when it is nil, and is permitted in an explicit registration request and response only.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
	TrustChain []string

	// PeerTrustChain is the value of the 'peer_trust_chain' header parameter, the Trust Chain of the Entity which the
	// statement is for. It is absent when it is nil, and is permitted in an explicit registration request and
	// response only.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
	PeerTrustChain []string

	// JWKS is the JSON value which is signed as the 'jwks' Claim in the place of the JWKS of the statement when it is
	// not nil, such as the value which EntityStatement.RawClaim returns for the 'jwks' Claim of an explicit
	// registration request. It is a JWK Set which ParseEntityStatement accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	JWKS json.RawMessage
}

// SignEntityStatement returns the Entity Statement in the JWS Compact Serialization, signed with the Federation
// Entity Key of the Signer. The kind is KindEntityStatement for an Entity Configuration and a Subordinate Statement,
// KindExplicitRegistrationRequest or KindExplicitRegistrationResponse, and gives the 'typ' header parameter. The
// parts are optional.
//
// Every field of the statement which has a value is signed as its Claim, and the 'metadata', 'metadata_policy' and
// 'constraints' Claims are signed exactly as they are given. A jose.JSONWebKey has no field for the 'exp', 'nbf' and
// 'iat' members of a key or for a member which is not registered, and the JWKS of a parsed statement does not have the
// keys which are not usable: only the JWKS of the parts, such as the value of EntityStatement.RawClaim, is signed with
// every key and member. The 'aud' Claim is a string when the Audience has one value. The 'iat' and 'exp' Claims are the
// IssuedAt and the ExpiresAt, which are not set here.
//
// The statement is one which ParseEntityStatement accepts for the kind at the time of Options.Clock, which is taken
// once, without Options.ClockSkew and whatever its Options.Algorithms are: it is refused otherwise, before it is
// signed. Options.CriticalClaims are the Claims of 'crit' which are understood, and a statement larger than
// Options.MaxStatementBytes permits is refused. An Extra Claim which the specification defines, a statement which is
// signed with a key which is not one of the public keys of the Signer, and an Entity Configuration or explicit
// registration request which is signed with a key which is not in its own 'jwks' are refused. No statement of a
// header parameter is parsed. The statement is not changed. Every error is an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
func SignEntityStatement(ctx context.Context, signer Signer, statement *EntityStatement, kind StatementKind, parts *StatementSigning, opts *Options) (compact string, err error) {
	var typ string

	switch kind {
	case KindEntityStatement, KindExplicitRegistrationRequest:
		typ = TypeEntityStatement
	case KindExplicitRegistrationResponse:
		typ = TypeExplicitRegistrationResponse
	default:
		return "", ErrServerError.WithCause(errors.New("federation: the kind of the Entity Statement is not known"))
	}

	switch {
	case signer == nil:
		return "", ErrServerError.WithCause(errors.New("federation: the signer is nil"))
	case statement == nil:
		return "", ErrServerError.WithCause(errors.New("federation: the Entity Statement is nil"))
	}

	if err = opts.check(); err != nil {
		return "", err
	}

	opts = opts.signing()

	var (
		claims map[string]any
		header map[string]any
	)

	if claims, header, err = statement.unsigned(kind, parts, opts); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the Entity Statement is not valid: %w", withoutCode(err)))
	}

	if compact, err = signBounded(ctx, signer, typ, claims, header, int(opts.statementLimit(kind))); err != nil {
		return "", err
	}

	var parsed *EntityStatement

	if parsed, err = ParseEntityStatement(compact, kind, opts); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the Entity Statement is not valid: %w", withoutCode(err)))
	}

	if err = checkSigner(ctx, signer, parsed.jws); err != nil {
		return "", err
	}

	if kind != KindExplicitRegistrationResponse && parsed.IsEntityConfiguration() {
		if err = parsed.jws.verify(parsed.JWKS); err != nil {
			return "", ErrServerError.WithCause(fmt.Errorf("federation: the key which signs is not a key of the Claim '%s' of the Entity Statement: %w", claimJWKS, withoutCode(err)))
		}
	}

	return compact, nil
}

func (s *EntityStatement) unsigned(kind StatementKind, parts *StatementSigning, opts *Options) (claims, header map[string]any, err error) {
	for name := range s.Extra {
		if slices.Contains(statementClaimNames, name) {
			return nil, nil, fmt.Errorf("it has the Claim '%s' among the Claims which the specification does not define", name)
		}
	}

	claims, header = s.claims(), map[string]any{}

	raw := map[string]json.RawMessage{}

	if parts != nil {
		if parts.JWKS != nil {
			claims[claimJWKS] = parts.JWKS
		}

		for name, chain := range map[string][]string{headerTrustChain: parts.TrustChain, headerPeerTrustChain: parts.PeerTrustChain} {
			if chain == nil {
				continue
			}

			header[name] = chain

			if raw[name], err = json.Marshal(chain); err != nil {
				return nil, nil, fmt.Errorf("the header parameter '%s' could not be marshaled: %w", name, err)
			}
		}
	}

	var payload []byte

	if payload, err = json.Marshal(claims); err != nil {
		return nil, nil, fmt.Errorf("the Claims could not be marshaled: %w", err)
	}

	p := &statementParser{statement: &EntityStatement{jws: &parsedJWS{header: raw}}, kind: kind, opts: opts}

	if err = p.read(payload); err != nil {
		return nil, nil, err
	}

	return claims, header, nil
}
