// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"authelia.com/provider/jose"
)

// TrustMarkStatusResponse is the Claims of a Trust Mark status response. The response has no expiry and no bound on
// its age: its 'iat' Claim is only not in the future, and a response is accepted however long ago it was issued. A
// caller which needs a status of a certain age compares the IssuedAt, and one which asks the endpoint itself over TLS
// has the status of the time of its request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
type TrustMarkStatusResponse struct {
	// Issuer is the value of 'iss', the Entity Identifier of the issuer of the response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	Issuer string

	// IssuedAt is the value of 'iat' in seconds since the epoch. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	IssuedAt int64

	// TrustMark is the value of 'trust_mark', the Trust Mark which the response is about.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	TrustMark string

	// Status is the value of 'status', as it is in the response. The Trust Mark is active only when the value is
	// exactly StatusActive: the value is case-sensitive, and a value which this package does not define is one which
	// a federation defines and is not active.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	Status string
}

// VerifyTrustMarkStatusResponse returns the Trust Mark status response of the issuer about the Trust Mark. The keys
// are the Federation Entity Keys of the issuer, from a Trust Chain which ValidateTrustChain accepted or from a
// TrustAnchor. The signature is verified with the one of them which has the 'kid' of the JWT before any Claim is
// read, and never with a key of the JWT.
//
// The JWT is no larger than 262144 bytes. Its 'typ' header parameter is exactly 'trust-mark-status-response+jwt', its
// 'alg' is in Options.Algorithms and its 'kid' has a value. The Claim 'iss' is the issuer and the Claim 'trust_mark'
// is the Trust Mark, each as an exact string. The Claim 'iat' is present, after the epoch and not in the future, and
// 'nbf' is absent or not in the future and 'exp' is absent or not in the past, within Options.ClockSkew of the
// current time, which is taken once. The Claim 'status' is a string with a value, which is returned as it is. The
// Trust Mark is not parsed. The response has no expiry and no bound on its age beyond the 'iat' Claim.
//
// A response which is refused is an ErrInvalidTrustChain. An issuer which is not an Entity Identifier, a Trust Mark
// which is empty, and keys which are nil or empty, are an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func VerifyTrustMarkStatusResponse(compact, issuer, mark string, keys *jose.JSONWebKeySet, opts *Options) (response *TrustMarkStatusResponse, err error) {
	var t *tokenClaims

	if err = checkExpectedEntity(issuer, nameStatusResponse); err != nil {
		return nil, err
	}

	if mark == "" {
		return nil, ErrServerError.WithCause(fmt.Errorf("federation: the Trust Mark which the %s is expected to be about is empty", nameStatusResponse))
	}

	if t, err = kindStatusResponse.open(compact, keys, opts); err != nil {
		return nil, err
	}

	return t.statusResponse(issuer, mark)
}

// SignTrustMarkStatusResponse returns the Trust Mark status response of the issuer about the Trust Mark, signed with
// the Federation Entity Key of the Signer. The Claims are 'iss', which is the issuer, 'iat', which is the current
// time, 'trust_mark' and 'status'. The status is StatusActive, StatusExpired, StatusRevoked, StatusInvalid or a
// value which a federation defines. An issuer which is not an Entity Identifier, a Trust Mark which is not a signed
// JWT whose 'iss' Claim is the issuer, which an issuer answers with the status code 404, and a status which is empty
// are refused. A response which is larger than 262144 bytes when it is signed is refused before it is signed. The
// signature of the Trust Mark is not verified. Every error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func SignTrustMarkStatusResponse(ctx context.Context, signer Signer, issuer, mark, status string, opts *Options) (compact string, err error) {
	var (
		marked map[string]json.RawMessage
		t      *tokenClaims
	)

	if err = kindStatusResponse.issuer(issuer); err != nil {
		return "", err
	}

	if marked, err = unverifiedTrustMarkClaims(mark); err != nil {
		return "", kindStatusResponse.unsigned(err)
	}

	// ASVS v5.0.0-9.2.2: A token is validated to be the intended one. An issuer states the status of its own Trust
	// Marks only.
	if by, err := decodeString(marked[claimIssuer]); err != nil || by != issuer {
		return "", kindStatusResponse.unsigned(errors.New("the Trust Mark is not one which the issuer issued"))
	}

	opts = opts.signing()

	now := opts.now()

	claims := map[string]any{claimIssuer: issuer, claimIssuedAt: now.Unix(), claimTrustMark: mark, claimStatus: status}

	if t, err = kindStatusResponse.check(claims, opts); err != nil {
		return "", err
	}

	if _, err = t.statusResponse(issuer, mark); err != nil {
		return "", kindStatusResponse.unsigned(err)
	}

	return kindStatusResponse.sign(ctx, signer, claims, opts)
}

func (t *tokenClaims) statusResponse(issuer, mark string) (response *TrustMarkStatusResponse, err error) {
	var issued *numericDate

	response = &TrustMarkStatusResponse{Issuer: issuer, TrustMark: mark}

	if err = t.expected(claimIssuer, issuer, "the Entity Identifier of the issuer which the response is expected from"); err != nil {
		return nil, err
	}

	if issued, _, err = t.times(true, false); err != nil {
		return nil, err
	}

	response.IssuedAt = issued.ceil()

	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. The response is about exactly the Trust Mark
	// which was asked about, so that one for another cannot be substituted.
	if err = t.expected(claimTrustMark, mark, "the Trust Mark which the response is expected to be about"); err != nil {
		return nil, err
	}

	if response.Status, err = t.value(claimStatus); err != nil {
		return nil, err
	}

	return response, nil
}
