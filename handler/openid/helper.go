// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"hash"
	"slices"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// IDTokenHandleHelper generates ID Tokens on behalf of the OpenID Connect handlers.
type IDTokenHandleHelper struct {
	IDTokenStrategy OpenIDConnectTokenStrategy
}

// IDTokenSigningAlgValuesSupported returns the JWS algorithms the ID Token strategy can sign with, or nil when the
// strategy does not report them.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (i *IDTokenHandleHelper) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	if i == nil || i.IDTokenStrategy == nil {
		return nil
	}

	if s, ok := i.IDTokenStrategy.(interface {
		SigningAlgValues(ctx context.Context) (algs []string)
	}); ok {
		return s.SigningAlgValues(ctx)
	}

	return nil
}

// GetAccessTokenHash returns the 'at_hash' claim value for the access token in the response. See ComputeHash.
func (i *IDTokenHandleHelper) GetAccessTokenHash(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (sum string) {
	var err error

	if sum, err = i.ComputeHash(ctx, request.GetClient(), response.GetAccessToken()); err != nil {
		// The only error ComputeHash returns comes from hash.Hash.Write, which is documented never to return one.
		panic(err)
	}

	return sum
}

func (i *IDTokenHandleHelper) generateIDToken(ctx context.Context, lifespan time.Duration, request oauth2.Requester) (token string, err error) {
	if token, err = i.IDTokenStrategy.GenerateIDToken(ctx, lifespan, request); err != nil {
		return "", err
	}

	return token, nil
}

// IssueImplicitIDToken generates an ID Token for the request and adds it to the authorize response as the 'id_token'
// parameter.
func (i *IDTokenHandleHelper) IssueImplicitIDToken(ctx context.Context, lifespan time.Duration, request oauth2.Requester, response oauth2.AuthorizeResponder) (err error) {
	var token string

	if token, err = i.generateIDToken(ctx, lifespan, request); err != nil {
		return err
	}

	response.AddParameter(consts.AccessResponseIDToken, token)

	return nil
}

// IssueExplicitIDToken generates an ID Token for the request and adds it to the token response as the 'id_token' value.
func (i *IDTokenHandleHelper) IssueExplicitIDToken(ctx context.Context, lifespan time.Duration, request oauth2.Requester, response oauth2.AccessResponder) (err error) {
	var token string

	if token, err = i.generateIDToken(ctx, lifespan, request); err != nil {
		return err
	}

	response.SetExtra(consts.AccessResponseIDToken, token)

	return nil
}

// ComputeHash computes the 'at_hash', 'c_hash', or 's_hash' value for token. The hash algorithm is resolved from the
// client's registered 'id_token_signed_response_alg', as the session's ID Token headers never carry 'alg'.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#HybridIDToken
// See: https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
func (i *IDTokenHandleHelper) ComputeHash(_ context.Context, client oauth2.Client, token string) (sum string, err error) {
	alg := idTokenSigningAlg(client)

	var digest []byte

	if slices.Contains(jwt.MLDSASignatureAlgorithms, jose.SignatureAlgorithm(alg)) {
		// OpenID Connect Token Hash Algorithm Implementer's Guide 1.0.
		// ASVS v5.0.0-11.4.3: a hash which binds data must be collision resistant, and this binds the token or code to
		// the ID Token with SHAKE256.
		digest = sha3.SumSHAKE256([]byte(token), mldsaTokenHashSize)
	} else {
		// ASVS v5.0.0-11.4.3: a hash which binds data must be collision resistant, and this binds the token or code to
		// the ID Token. OpenID Connect uses the left half, which leaves at least 128 bits.
		h := hashFor(alg)

		if _, err = h.Write([]byte(token)); err != nil {
			return "", err
		}

		digest = h.Sum(nil)
	}

	// The left-most half of the hash octets, not of their encoded representation.

	return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2]), nil
}

// idTokenSigningAlg returns the JWS algorithm the ID Token issued to this client is signed with, defaulting to RS256
// which OpenID Connect Dynamic Client Registration 1.0 Section 2 makes the default for 'id_token_signed_response_alg'
// and OpenID Connect Core 1.0 Section 15.1 requires an OpenID Provider support.
func idTokenSigningAlg(client oauth2.Client) (alg string) {
	if c := jwt.NewIDTokenClient(client); c != nil {
		if alg = c.GetSigningAlg(); len(alg) != 0 {
			return alg
		}
	}

	return string(jose.RS256)
}

// hashFor returns the hash paired with a JWS signing algorithm by OpenID Connect Core 1.0 Section 3.3.2.11.
func hashFor(alg string) (h hash.Hash) {
	switch jose.SignatureAlgorithm(alg) {
	case jose.RS256, jose.PS256, jose.ES256, jose.HS256:
		return sha256.New()
	case jose.RS384, jose.PS384, jose.ES384, jose.HS384:
		return sha512.New384()
	case jose.RS512, jose.PS512, jose.ES512, jose.HS512:
		return sha512.New()
	case jose.EdDSA, jose.Ed25519:
		// RFC 8037 Section 3.1 defines EdDSA for JOSE in terms of Ed25519, which uses SHA-512 internally.
		return sha512.New()
	default:
		// SHA-256 is the fallback as it pairs with RS256, the 'id_token_signed_response_alg' default. An error cannot
		// be reported here as GetAccessTokenHash panics on one.
		return sha256.New()
	}
}

func isAuthTimeRequired(client oauth2.Client) bool {
	c, ok := client.(oauth2.RequireAuthTimeClient)

	return ok && c.GetRequireAuthTime()
}

func isClaimsParameterEnforced(ctx context.Context, config any) bool {
	provider, ok := config.(oauth2.ClaimsParameterEnforcementProvider)

	return ok && provider.GetEnforceClaimsParameter(ctx)
}

func isNullClaimsPreserved(ctx context.Context, config any) bool {
	provider, ok := config.(oauth2.IDTokenNullClaimsProvider)

	return ok && provider.GetPreserveIDTokenNullClaims(ctx)
}

func isAuthTimeEssential(request oauth2.Requester) bool {
	requester, ok := request.(oauth2.ClaimsRequester)
	if !ok {
		return false
	}

	claims := requester.GetClaims()
	if claims == nil {
		return false
	}

	authTime := claims.IDToken[consts.ClaimAuthenticationTime]

	return authTime != nil && authTime.Essential
}

func isAuthTimeUnknown(claims *jwt.IDTokenClaims) bool {
	return claims.AuthTime == nil || claims.AuthTime.IsZero()
}

// The authorization server makes a reasonable effort at detecting and preventing the use of a constant OpenID Connect
// nonce.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
func getIDTokenExpiresAt(session any, lifespan time.Duration, now time.Time) (expiresAt time.Time) {
	if lifespan == 0 {
		lifespan = defaultExpiryTime
	}

	expiresAt = now.Add(lifespan)

	if s, ok := session.(Session); ok {
		if claims := s.IDTokenClaims(); claims != nil && claims.ExpirationTime != nil && claims.ExpirationTime.After(expiresAt) {
			expiresAt = claims.ExpirationTime.UTC()
		}
	}

	return expiresAt
}

func setIDTokenExpiresAt(session any, expiresAt time.Time) {
	s, ok := session.(Session)
	if !ok {
		return
	}

	if claims := s.IDTokenClaims(); claims != nil && (claims.ExpirationTime == nil || claims.ExpirationTime.IsZero()) {
		claims.ExpirationTime = jwt.NewNumericDate(expiresAt)
	}
}

func setNonceUsed(ctx context.Context, storage OpenIDConnectRequestStorage, request oauth2.Requester, expiresAt time.Time) (err error) {
	nonce := request.GetRequestForm().Get(consts.FormParameterNonce)

	if len(nonce) == 0 {
		return nil
	}

	if reflection.IsNil(storage) {
		return errorsx.WithStack(oauth2.ErrMisconfiguration.WithDebug("The OpenID Connect request storage is not configured, so the nonce cannot be recorded."))
	}

	client := request.GetClient()

	// ASVS v5.0.0-10.1.2, v5.0.0-15.4.2: a 'nonce' must be specific to one transaction, so its use is recorded
	// atomically and a second use is refused.
	if err = storage.SetOpenIDConnectNonceUsed(ctx, client.GetID(), nonce, expiresAt); err != nil {
		if errors.Is(err, oauth2.ErrOpenIDConnectNonceReused) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHint("The 'nonce' was already used by this client, a new nonce must be generated for every authentication request.").
				WithDebugf("The client with id '%s' used a 'nonce' value which it used in an earlier authentication request.", client.GetID()))
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("Error occurred attempting to record the nonce: %s.", err.Error()))
	}

	return nil
}

func getSessionApprovalID(session any) (id string, ok bool) {
	var approval ApprovalSession

	if approval, ok = session.(ApprovalSession); !ok || reflection.IsNil(approval) {
		return "", false
	}

	return approval.GetApprovalID(), true
}

func getSessionSubject(request oauth2.Requester) (subject string) {
	if session := request.GetSession(); !reflection.IsNil(session) {
		return session.GetSubject()
	}

	return ""
}

func getSessionExpiresAt(request oauth2.Requester, key oauth2.TokenType, fallback time.Duration, now time.Time) (expiresAt time.Time) {
	if session := request.GetSession(); !reflection.IsNil(session) {
		if expiresAt = session.GetExpiresAt(key); !expiresAt.IsZero() {
			return expiresAt
		}
	}

	return now.Add(fallback)
}

func getOpenIDConnectSession(ctx context.Context, storage OpenIDConnectRequestStorage, signature string, request oauth2.AccessRequester, missing string) (session oauth2.Requester, err error) {
	if session, err = storage.GetOpenIDConnectSession(ctx, signature, request); oauth2.IsOutermostError(err, ErrNoSessionFound) {
		if request.GetGrantedScopes().Has(consts.ScopeOpenID) {
			return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebug(missing))
		}

		return nil, errorsx.WithStack(oauth2.ErrUnknownRequest.WithWrap(err).WithDebugError(err))
	} else if err != nil {
		return nil, errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return session, nil
}

func deleteOpenIDConnectSession(ctx context.Context, storage OpenIDConnectRequestStorage, signature string, claims *jwt.IDTokenClaims) (err error) {
	if claims.Subject == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("Failed to generate ID Token because subject is an empty string."))
	}

	// ASVS v5.0.0-14.2.7: data must not be kept longer than needed, so the session is deleted once the ID Token is
	// issued.
	if err = storage.DeleteOpenIDConnectSession(ctx, signature); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}
