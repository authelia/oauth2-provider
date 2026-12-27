// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// JWTProfileCoreStrategy is a JWT RS256 strategy.
type JWTProfileCoreStrategy struct {
	jwt.Strategy

	HMACCoreStrategy *HMACCoreStrategy
	Config           interface {
		oauth2.IssuerProvider
		oauth2.JWTScopeFieldProvider
		oauth2.JWTProfileAccessTokensProvider
		oauth2.ConfirmationConfigProvider
	}
}

// IsOpaqueAccessToken reports whether the token has the format of an opaque access token issued by the HMAC strategy.
func (s *JWTProfileCoreStrategy) IsOpaqueAccessToken(ctx context.Context, tokenString string) bool {
	return s.HMACCoreStrategy.IsOpaqueAccessToken(ctx, tokenString)
}

// AccessTokenSignature returns the JWS signature segment when the token has the shape of a signed JWT Profile access
// token, the SHA-256 digest of the token when it has the shape of an encrypted one, and the HMAC strategy signature
// otherwise. An encrypted token is stored under that digest, as the server cannot always decrypt it.
func (s *JWTProfileCoreStrategy) AccessTokenSignature(ctx context.Context, tokenString string) (signature string) {
	var possible bool

	if possible, signature = s.IsPossiblyJWTProfileAccessToken(ctx, tokenString); possible {
		return
	}

	return s.HMACCoreStrategy.AccessTokenSignature(ctx, tokenString)
}

// GenerateAccessToken generates a JWT Profile access token when the configuration enforces them or the client has
// enabled them, and an opaque access token from the HMAC strategy otherwise.
func (s *JWTProfileCoreStrategy) GenerateAccessToken(ctx context.Context, request oauth2.Requester) (token string, signature string, err error) {
	var (
		client oauth2.JWTProfileClient
		ok     bool
	)

	enforce := s.Config.GetEnforceJWTProfileAccessTokens(ctx)

	if client, ok = request.GetClient().(oauth2.JWTProfileClient); ok && (enforce || client.GetEnableJWTProfileOAuthAccessTokens()) {
		return s.GenerateJWT(ctx, oauth2.AccessToken, request, client)
	} else if enforce {
		return s.GenerateJWT(ctx, oauth2.AccessToken, request, nil)
	}

	return s.HMACCoreStrategy.GenerateAccessToken(ctx, request)
}

// ValidateAccessToken validates the token as a JWT when it has the shape of a signed JWT Profile access token, and with
// the HMAC strategy otherwise. An encrypted one, which the server cannot always decrypt, must match the digest its
// session records as an EncryptedAccessTokenSession, and is then validated against the expiry of the request. One with
// no session is refused, as nothing records its digest; see VerifyAccessTokenSignature. A signed one is rejected when
// the client of the request registered for encrypted access tokens, as RFC 9068 Section 4 asks.
//
// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
func (s *JWTProfileCoreStrategy) ValidateAccessToken(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	if possible, _ := s.IsPossiblyJWTProfileAccessToken(ctx, tokenString); possible && jwt.IsEncryptedJWT(tokenString) {
		return s.validateEncryptedAccessToken(ctx, request, tokenString)
	} else if possible {
		if requiresEncryptedAccessToken(request.GetClient()) {
			return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("The Access Token is not encrypted, but the client registered for encrypted Access Tokens."))
		}

		_, err = validateJWT(ctx, oauth2.GetClock(ctx, s.Config), s.Strategy, jwt.NewJWTProfileAccessTokenClient(request.GetClient()), tokenString)

		return
	}

	return s.HMACCoreStrategy.ValidateAccessToken(ctx, request, tokenString)
}

// IsOpaqueClientRegistrationToken implements the client registration token strategy by delegation. Client
// registration tokens are always opaque and never follow the JWT profile, so every method here defers to the HMAC
// strategy unconditionally rather than branching on GetEnforceJWTProfileAccessTokens the way the access token
// methods do.
func (s *JWTProfileCoreStrategy) IsOpaqueClientRegistrationToken(ctx context.Context, tokenString string) bool {
	return s.HMACCoreStrategy.IsOpaqueClientRegistrationToken(ctx, tokenString)
}

// ClientRegistrationTokenSignature returns the client registration token signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) ClientRegistrationTokenSignature(ctx context.Context, tokenString string) (signature string) {
	return s.HMACCoreStrategy.ClientRegistrationTokenSignature(ctx, tokenString)
}

// GenerateClientRegistrationToken generates a client registration token with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateClientRegistrationToken(ctx context.Context, requester oauth2.Requester) (tokenString string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateClientRegistrationToken(ctx, requester)
}

// ValidateClientRegistrationToken validates a client registration token with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateClientRegistrationToken(ctx context.Context, r oauth2.Requester, tokenString string) (err error) {
	return s.HMACCoreStrategy.ValidateClientRegistrationToken(ctx, r, tokenString)
}

// IsOpaqueRefreshToken reports whether the token has the format of an opaque refresh token issued by the HMAC strategy.
func (s *JWTProfileCoreStrategy) IsOpaqueRefreshToken(ctx context.Context, tokenString string) bool {
	return s.HMACCoreStrategy.IsOpaqueRefreshToken(ctx, tokenString)
}

// RefreshTokenSignature returns the refresh token signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) RefreshTokenSignature(ctx context.Context, tokenString string) string {
	return s.HMACCoreStrategy.RefreshTokenSignature(ctx, tokenString)
}

// GenerateRefreshToken generates a refresh token with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateRefreshToken(ctx context.Context, request oauth2.Requester) (tokenString string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateRefreshToken(ctx, request)
}

// ValidateRefreshToken validates a refresh token with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateRefreshToken(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	return s.HMACCoreStrategy.ValidateRefreshToken(ctx, request, tokenString)
}

// AuthorizeCodeSignature returns the authorization code signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) AuthorizeCodeSignature(ctx context.Context, tokenString string) string {
	return s.HMACCoreStrategy.AuthorizeCodeSignature(ctx, tokenString)
}

// IsOpaqueAuthorizeCode reports whether the token has the format of an opaque authorization code issued by the HMAC
// strategy.
func (s *JWTProfileCoreStrategy) IsOpaqueAuthorizeCode(ctx context.Context, tokenString string) bool {
	return s.HMACCoreStrategy.IsOpaqueAuthorizeCode(ctx, tokenString)
}

// GenerateAuthorizeCode generates an authorization code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateAuthorizeCode(ctx context.Context, request oauth2.Requester) (tokenString string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateAuthorizeCode(ctx, request)
}

// ValidateAuthorizeCode validates an authorization code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateAuthorizeCode(ctx context.Context, request oauth2.Requester, tokenString string) error {
	return s.HMACCoreStrategy.ValidateAuthorizeCode(ctx, request, tokenString)
}

// RFC8628UserCodeFallbackSignatures returns the RFC 8628 user code fallback signatures from the HMAC strategy.
func (s *JWTProfileCoreStrategy) RFC8628UserCodeFallbackSignatures(ctx context.Context, tokenString string) (signatures []string, err error) {
	return s.HMACCoreStrategy.RFC8628UserCodeFallbackSignatures(ctx, tokenString)
}

// RFC8628UserCodeSignature returns the RFC 8628 user code signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) RFC8628UserCodeSignature(ctx context.Context, tokenString string) (signature string, err error) {
	return s.HMACCoreStrategy.RFC8628UserCodeSignature(ctx, tokenString)
}

// GenerateRFC8628UserCode generates an RFC 8628 user code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateRFC8628UserCode(ctx context.Context) (tokenString string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateRFC8628UserCode(ctx)
}

// ValidateRFC8628UserCode validates an RFC 8628 user code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateRFC8628UserCode(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	return s.HMACCoreStrategy.ValidateRFC8628UserCode(ctx, request, tokenString)
}

// IsOpaqueRFC8628DeviceCode reports whether the token has the format of an opaque RFC 8628 device code issued by the
// HMAC strategy.
func (s *JWTProfileCoreStrategy) IsOpaqueRFC8628DeviceCode(ctx context.Context, tokenString string) bool {
	return s.HMACCoreStrategy.IsOpaqueRFC8628DeviceCode(ctx, tokenString)
}

// RFC8628DeviceCodeSignature returns the RFC 8628 device code signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) RFC8628DeviceCodeSignature(ctx context.Context, tokenString string) (signature string, err error) {
	return s.HMACCoreStrategy.RFC8628DeviceCodeSignature(ctx, tokenString)
}

// GenerateRFC8628DeviceCode generates an RFC 8628 device code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateRFC8628DeviceCode(ctx context.Context) (tokenString string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateRFC8628DeviceCode(ctx)
}

// ValidateRFC8628DeviceCode validates an RFC 8628 device code with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateRFC8628DeviceCode(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	return s.HMACCoreStrategy.ValidateRFC8628DeviceCode(ctx, request, tokenString)
}

// IsPossiblyJWTProfileAccessToken reports whether the token has the shape of a JWT Profile access token, that is it is
// not an opaque access token and is either a compact serialized JWS, whose third segment is returned as the signature,
// or a compact serialized JWE, whose SHA-256 digest is returned as the signature. The token is not validated.
func (s *JWTProfileCoreStrategy) IsPossiblyJWTProfileAccessToken(ctx context.Context, tokenString string) (possible bool, signature string) {
	if s.HMACCoreStrategy.IsOpaqueAccessToken(ctx, tokenString) {
		return false, ""
	}

	parts := strings.SplitN(tokenString, ".", 6)

	switch {
	case len(parts) == 3:
		return true, parts[2]
	case len(parts) == 5 && jwt.IsEncryptedJWT(tokenString):
		return true, encryptedAccessTokenSignature(tokenString)
	default:
		return false, ""
	}
}

func requiresEncryptedAccessToken(client oauth2.Client) bool {
	c, ok := client.(oauth2.JWTProfileClient)

	return ok && !jwt.IsNoneAlg(c.GetAccessTokenEncryptedResponseAlg())
}

func encryptedAccessTokenSignature(tokenString string) string {
	// ASVS v5.0.0-11.4.3: a hash which binds data must be collision resistant with at least 256 bits, and this is
	// SHA-256.
	digest := sha256.Sum256([]byte(tokenString))

	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// VerifyAccessTokenSignature implements AccessTokenSignatureVerifier. An encrypted token must have the signature as its
// digest, and any other token is validated by ValidateAccessToken.
func (s *JWTProfileCoreStrategy) VerifyAccessTokenSignature(ctx context.Context, request oauth2.Requester, tokenString, signature string) (err error) {
	if possible, _ := s.IsPossiblyJWTProfileAccessToken(ctx, tokenString); !possible || !jwt.IsEncryptedJWT(tokenString) {
		return s.ValidateAccessToken(ctx, request, tokenString)
	}

	// ASVS v5.0.0-11.2.4, v5.0.0-9.1.1: a token must be verified before use without leaking timing, so its digest is
	// compared in constant time.
	if subtle.ConstantTimeCompare([]byte(signature), []byte(encryptedAccessTokenSignature(tokenString))) != 1 {
		return errorsx.WithStack(oauth2.ErrTokenSignatureMismatch.WithDebug("The encrypted access token is not the one stored under the signature."))
	}

	return nil
}

func (s *JWTProfileCoreStrategy) validateEncryptedAccessToken(ctx context.Context, request oauth2.Requester, tokenString string) (err error) {
	session := request.GetSession()

	recorder, ok := session.(EncryptedAccessTokenSession)
	// ASVS v5.0.0-11.2.4, v5.0.0-9.1.1: a token must be verified before use without leaking timing, so it is compared
	// in constant time with the digest recorded at issuance.
	if !ok || subtle.ConstantTimeCompare([]byte(recorder.GetAccessTokenDigest()), []byte(encryptedAccessTokenSignature(tokenString))) != 1 {
		return errorsx.WithStack(oauth2.ErrTokenSignatureMismatch.WithDebug("The encrypted access token is not the one issued with the session."))
	}

	exp := session.GetExpiresAt(oauth2.AccessToken)

	if exp.IsZero() {
		exp = request.GetRequestedAt().Add(s.HMACCoreStrategy.Config.GetAccessTokenLifespan(ctx))
	}

	clock := oauth2.GetClock(ctx, s.Config)

	// ASVS v5.0.0-9.2.1: a token is only valid within its validity period, so an expired one is refused.
	if exp.Before(clock.NowUTC()) {
		return errorsx.WithStack(oauth2.ErrTokenExpired.WithHintf("Access Token expired at '%s'.", exp))
	}

	return nil
}

// GenerateJWT encodes the claims of the request session, which must be a JWTSessionContainer, as a signed JWT and
// returns the token and its signature, which for an encrypted token is the SHA-256 digest of the token
// AccessTokenSignature returns for it. The 'client_id' claim is taken from the request client, the
// 'authorization_details' claim from the granted authorization details, and the 'cnf' claim is rebuilt from the
// bindings recorded on the session. An encrypted token is only issued on a session implementing
// EncryptedAccessTokenSession, which records its digest, as without it the token cannot be validated; otherwise
// oauth2.ErrMisconfiguration is returned.
//
// RFC 9068 Section 2.2 requires the 'iss', 'exp', 'aud' and 'sub' claims, so a token that would have no value for one of
// them nor a default is not issued. The 'aud' claim defaults to oauth2.JWTProfileAccessTokenDefaultAudienceProvider,
// which is also recorded as granted. The 'sub' claim defaults to the session subject, then for a grant with no resource
// owner the client identifier.
//
// A failure to retrieve the JSON Web Key Set of a client the token is encrypted to is returned with its own error name
// and status, and a hint which names neither the location nor the reason; see oauth2.ClientKeySetEncodeError.
//
// See: https://www.rfc-editor.org/rfc/rfc9068#section-2.2
// See: https://www.rfc-editor.org/rfc/rfc9068#section-3
func (s *JWTProfileCoreStrategy) GenerateJWT(ctx context.Context, tokenType oauth2.TokenType, request oauth2.Requester, client oauth2.JWTProfileClient) (tokenString string, signature string, err error) {
	clock := oauth2.GetClock(ctx, s.Config)

	var (
		session JWTSessionContainer
		ok      bool
		claims  jwt.JWTClaimsContainer
		header  *jwt.Headers
	)

	if session, ok = request.GetSession().(JWTSessionContainer); !ok {
		return "", "", errors.Errorf("Session must be of type JWTSessionContainer but got type: %T", request.GetSession())
	}

	if claims = session.GetJWTClaims(); claims == nil {
		return "", "", errors.New("JWT Claims must not be nil")
	}

	header = session.GetJWTHeader()

	// ASVS v5.0.0-9.2.4: tokens signed with one key for several audiences must name theirs, so a token without an
	// audience gets the configured default.
	if err = s.applyDefaultAudience(ctx, request); err != nil {
		return "", "", err
	}

	claims = claims.
		Sanitize().
		With(
			session.GetExpiresAt(tokenType),
			request.GetGrantedScopes(),
			oauth2.JoinGrantedAudienceAndResource(request.GetGrantedAudience(), request.GetGrantedResource()),
		).
		WithDefaults(
			clock.NowUTC(),
			clock.NowUTC(),
			s.Config.GetIssuer(ctx),
		).
		WithScopeField(
			s.Config.GetJWTScopeField(ctx),
		)

	mapClaims := claims.ToMapClaims()

	if issuer, _ := mapClaims[consts.ClaimIssuer].(string); issuer == "" {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("A JWT profile access token requires an 'iss' claim, but neither the session nor the configured access token issuer provides one."))
	}

	// ASVS v5.0.0-9.2.1: a token needs a validity period which can be verified, so none is issued without an expiry.
	if session.GetExpiresAt(tokenType).Unix() <= 0 {
		return "", "", errorsx.WithStack(oauth2.ErrServerError.WithDebug("A JWT profile access token requires an 'exp' claim, but the session has no expiry for it."))
	}

	if err = applyDefaultSubject(mapClaims, request, session); err != nil {
		return "", "", err
	}

	// RFC 9068 Section 2.2 requires 'client_id'. It identifies the client the token was issued to, so it is taken
	// from the request rather than the session, whose extra claims are not authoritative for it. StatelessJWTValidator
	// reads it back to reconstruct that client.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9068#section-2.2
	if requestClient := request.GetClient(); requestClient != nil {
		mapClaims[consts.ClaimClientIdentifier] = requestClient.GetID()
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.1
	audience, _ := mapClaims.GetAudience()

	// ASVS v5.0.0-14.2.6: only the minimum sensitive data may be returned, so authorization details can be reduced to
	// what the audience needs by their type handler.
	details, err := oauth2.DiscloseAuthorizationDetails(ctx, s.Config, request, oauth2.AuthorizationDetailsRecipient{Audience: audience})
	if err != nil {
		return "", "", err
	}

	if len(details) != 0 {
		mapClaims[consts.ClaimAuthorizationDetails] = details
	} else {
		delete(mapClaims, consts.ClaimAuthorizationDetails)
	}

	oauth2.ApplyAuthenticationContext(mapClaims, request.GetSession(), request.GetClient())

	// The claims above include the session's extra claims, which may carry a 'cnf' of their own. This rebuilds the
	// claim from the session so the token asserts only the bindings the server actually established, and only for
	// binding methods that are currently enabled.
	// ASVS v5.0.0-10.4.14: an access token must be sender-constrained, so 'cnf' states the key the server verified and
	// never one supplied by the session. Binding is only required when configured, which is not the default.
	oauth2.ApplyConfirmation(ctx, s.Config, mapClaims, request.GetSession())

	if tokenString, signature, err = s.Encode(ctx, mapClaims, slices.Concat(oauth2.SecurityProfileEncodeOptions(ctx, s.Config, request.GetClient()), oauth2.ResponseEncryptionEncodeOptions(ctx, s.Config, oauth2.ResponseEncryptionTargetAccessToken), []jwt.StrategyOpt{jwt.WithHeaders(header), jwt.WithJWTProfileAccessTokenClient(client)})...); err != nil {
		return "", "", oauth2.ClientKeySetEncodeError(err)
	}

	if jwt.IsEncryptedJWT(tokenString) {
		recorder, ok := request.GetSession().(EncryptedAccessTokenSession)
		if !ok {
			return "", "", errorsx.WithStack(oauth2.ErrMisconfiguration.WithDebugf("The access token is encrypted, but the session of type '%T' does not implement EncryptedAccessTokenSession, so the token could not be validated.", request.GetSession()))
		}

		signature = encryptedAccessTokenSignature(tokenString)

		recorder.SetAccessTokenDigest(signature)
	}

	return tokenString, signature, nil
}

func (s *JWTProfileCoreStrategy) applyDefaultAudience(ctx context.Context, request oauth2.Requester) (err error) {
	if len(request.GetGrantedAudience()) != 0 || len(request.GetGrantedResource()) != 0 {
		return nil
	}

	var audience []string

	if provider, ok := s.Config.(oauth2.JWTProfileAccessTokenDefaultAudienceProvider); ok {
		for _, value := range provider.GetJWTProfileAccessTokenDefaultAudience(ctx) {
			if value != "" {
				audience = append(audience, value)
			}
		}
	}

	if len(audience) == 0 {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("A JWT profile access token requires an 'aud' claim, but the request granted no audience or resource and no default audience is configured."))
	}

	for _, value := range audience {
		request.GrantAudience(value)
	}

	return nil
}

func applyDefaultSubject(claims jwt.MapClaims, request oauth2.Requester, session oauth2.Session) (err error) {
	if subject, _ := claims[consts.ClaimSubject].(string); subject != "" {
		return nil
	}

	if subject := session.GetSubject(); subject != "" {
		claims[consts.ClaimSubject] = subject

		return nil
	}

	if access, ok := request.(oauth2.AccessRequester); ok && access.GetGrantTypes().ExactOne(consts.GrantTypeClientCredentials) && request.GetClient() != nil {
		claims[consts.ClaimSubject] = request.GetClient().GetID()

		return nil
	}

	return errorsx.WithStack(oauth2.ErrServerError.WithDebug("A JWT profile access token requires a 'sub' claim, but the session has no subject."))
}

func validateJWT(ctx context.Context, clock oauth2.Clock, strategy jwt.Strategy, client jwt.Client, tokenString string) (token *jwt.Token, err error) {
	// ASVS v5.0.0-9.1.1: a token must be authenticated before its contents are accepted, so its signature is verified.
	if token, err = strategy.Decode(ctx, tokenString, jwt.WithClient(client)); err != nil {
		return nil, fmtValidateJWTError(token, client, err)
	}

	// ASVS v5.0.0-9.2.1: a token is only valid within its validity period, so its time claims are verified.
	if err = token.Claims.Valid(jwt.ValidateTimeFunc(clock.NowUTC)); err != nil {
		return token, fmtValidateJWTError(token, client, err)
	}

	return token, nil
}

//nolint:gocyclo
func fmtValidateJWTError(token *jwt.Token, client jwt.Client, inner error) (err error) {
	var (
		clientText          string
		sigKID, sigAlg      string
		encKID, encAlg, enc string
		date                *jwt.NumericDate
	)

	if client != nil {
		clientText = fmt.Sprintf("provided by client with id '%s' ", client.GetID())
		sigKID, sigAlg = client.GetSigningKeyID(), client.GetSigningAlg()
		encKID, encAlg, enc = client.GetEncryptionKeyID(), client.GetEncryptionAlg(), client.GetEncryptionEnc()
	}

	if errJWTValidation, ok := stderrors.AsType[*jwt.ValidationError](inner); ok {
		switch {
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyIDInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be signed with the 'kid' header value '%s' but it was signed with the 'kid' header value '%s'.", clientText, sigKID, token.KeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderAlgorithmInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be signed with the 'alg' header value '%s' but it was signed with the 'alg' header value '%s'.", clientText, sigAlg, token.SignatureAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderTypeInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be signed with the 'typ' header value '%s' but it was signed with the 'typ' header value '%s'.", clientText, consts.JSONWebTokenTypeJWT, token.Header[consts.JSONWebTokenHeaderType])
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionTypeInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be encrypted without a 'typ' header or with the 'typ' header value '%s' or that of the signed token but it was encrypted with the 'typ' header value '%s'.", clientText, consts.JSONWebTokenTypeJWT, token.HeaderJWE[consts.JSONWebTokenHeaderType])
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentTypeInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be encrypted with the 'cty' header value '%s' but it was encrypted with the 'cty' header value '%s'.", clientText, consts.JSONWebTokenTypeJWT, token.HeaderJWE[consts.JSONWebTokenHeaderContentType])
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionKeyIDInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be encrypted with the 'kid' header value '%s' but it was encrypted with the 'kid' header value '%s'.", clientText, encKID, token.EncryptionKeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyAlgorithmInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be encrypted with the 'alg' header value '%s' but it was encrypted with the 'alg' header value '%s'.", clientText, encAlg, token.KeyAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentEncryptionInvalid):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis expected to be encrypted with the 'enc' header value '%s' but it was encrypted with the 'enc' header value '%s'.", clientText, enc, token.ContentEncryption)
		case errJWTValidation.Has(jwt.ValidationErrorMalformedNotCompactSerialized):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis malformed. The token does not appear to be a JWE or JWS compact serialized JWT.", clientText)
		case errJWTValidation.Has(jwt.ValidationErrorMalformed):
			return oauth2.ErrInvalidTokenFormat.WithDebugf("Token %sis malformed. %s.", clientText, strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorUnverifiable):
			// A failure of the issuer to provide the key says nothing about the token, so it is not a validation
			// failure answered as an invalid token.
			//
			// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
			if failure, ok := oauth2.IssuerKeySourceFailure(inner); ok {
				return failure
			}

			return oauth2.ErrTokenSignatureMismatch.WithDebugf("Token %sis not able to be verified. %s.", clientText, strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorSignatureInvalid):
			return oauth2.ErrTokenSignatureMismatch.WithDebugf("Token %shas an invalid signature.", clientText)
		case errJWTValidation.Has(jwt.ValidationErrorExpired):
			if date, err = token.Claims.GetExpirationTime(); err == nil {
				return oauth2.ErrTokenExpired.WithDebugf("Token %sexpired at %d.", clientText, date.Int64())
			} else {
				return oauth2.ErrTokenExpired.WithDebugf("Token %sdoes not have an 'exp' claim or it has an invalid type.", clientText)
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuedAt):
			if date, err = token.Claims.GetIssuedAt(); err == nil {
				return oauth2.ErrTokenClaim.WithDebugf("Token %sis issued in the future. The token was issued at %d.", clientText, date.Int64())
			} else {
				return oauth2.ErrTokenClaim.WithDebugf("Token %sis issued in the future. The token does not have an 'iat' claim or it has an invalid type.", clientText)
			}
		case errJWTValidation.Has(jwt.ValidationErrorNotValidYet):
			if date, err = token.Claims.GetNotBefore(); err == nil {
				return oauth2.ErrTokenClaim.WithDebugf("Token %sis not valid yet. The token is not valid before %d.", clientText, date.Int64())
			} else {
				return oauth2.ErrTokenClaim.WithDebugf("Token %sis not valid yet. The token does not have an 'nbf' claim or it has an invalid type.", clientText)
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuer):
			var iss string

			if iss, err = token.Claims.GetIssuer(); err == nil {
				return oauth2.ErrTokenClaim.WithDebugf("Token %shas an invalid issuer. The token was expected to have an 'iss' claim with one of the following values: ''. The 'iss' claim has a value of '%s'.", clientText, iss)
			} else {
				return oauth2.ErrTokenClaim.WithDebugf("Token %shas an invalid issuer. The token does not have an 'iss' claim or it has an invalid type.", clientText)
			}
		case errJWTValidation.Has(jwt.ValidationErrorAudience):
			var aud jwt.ClaimStrings

			if aud, err = token.Claims.GetAudience(); err == nil {
				return oauth2.ErrTokenClaim.WithDebugf("Token %shas an invalid audience. The token was expected to have an 'iss' claim with one of the following values: ''. The 'aud' claim has a value of '%s'.", clientText, aud)
			} else {
				return oauth2.ErrTokenClaim.WithDebugf("Token %shas an invalid audience. The token does not have an 'aud' claim or it has an invalid type.", clientText)
			}
		case errJWTValidation.Has(jwt.ValidationErrorClaimsInvalid):
			return oauth2.ErrTokenClaim.WithDebugf("Token %shas invalid claims. Error occurred trying to validate the request objects claims: %s", clientText, strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		default:
			return oauth2.ErrTokenClaim.WithDebugf("Token %scould not be validated. Error occurred trying to validate the token: %s", clientText, strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		}
	} else if errJWKLookup, ok := stderrors.AsType[*jwt.JWKLookupError](inner); ok {
		return oauth2.ErrRequestUnauthorized.WithDebugf("Token %scould not be validated due to a key lookup error. %s.", clientText, errJWKLookup.Description)
	} else {
		return oauth2.ErrRequestUnauthorized.WithDebugf("Token %scould not be validated. %s", clientText, oauth2.ErrorToDebugRFC6749Error(inner).Error())
	}
}

// IsOpaqueCIBAAuthRequestID reports whether the token has the format of an opaque CIBA 'auth_req_id' issued by the HMAC
// strategy.
func (s *JWTProfileCoreStrategy) IsOpaqueCIBAAuthRequestID(ctx context.Context, id string) bool {
	return s.HMACCoreStrategy.IsOpaqueCIBAAuthRequestID(ctx, id)
}

// CIBAAuthRequestIDSignature returns the CIBA 'auth_req_id' signature from the HMAC strategy.
func (s *JWTProfileCoreStrategy) CIBAAuthRequestIDSignature(ctx context.Context, id string) (signature string, err error) {
	return s.HMACCoreStrategy.CIBAAuthRequestIDSignature(ctx, id)
}

// GenerateCIBAAuthRequestID generates a CIBA 'auth_req_id' with the HMAC strategy.
func (s *JWTProfileCoreStrategy) GenerateCIBAAuthRequestID(ctx context.Context) (id string, signature string, err error) {
	return s.HMACCoreStrategy.GenerateCIBAAuthRequestID(ctx)
}

// ValidateCIBAAuthRequestID validates a CIBA 'auth_req_id' with the HMAC strategy.
func (s *JWTProfileCoreStrategy) ValidateCIBAAuthRequestID(ctx context.Context, request oauth2.Requester, id string) (err error) {
	return s.HMACCoreStrategy.ValidateCIBAAuthRequestID(ctx, request, id)
}
