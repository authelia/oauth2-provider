// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/randx"
	"authelia.com/provider/oauth2/token/hmac"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewHMACCoreStrategy creates a new HMACCoreStrategy with the potential to include the prefix format. The prefix must
// include a single '%s' for the purpose of adding the token part (ac, dc, ar, at, rt, and cr; for the Authorize Code,
// Device Code, CIBA Auth Request ID, Access Token, Refresh Token, and Client Registration Token; respectively).
//
// A HMACCoreStrategy must be constructed with this function: a struct literal leaves the client registration token
// strategy nil, and GenerateClientRegistrationToken and ValidateClientRegistrationToken then return an error.
func NewHMACCoreStrategy(config HMACCoreStrategyConfigurator, prefix string) (strategy *HMACCoreStrategy) {
	return newHMACCoreStrategy(
		&hmac.HMACStrategy{Config: config},
		&hmac.HMACStrategy{Config: &clientRegistrationSecretConfig{HMACCoreStrategyConfigurator: config}},
		config, prefix,
	)
}

// NewHMACKeyIDCoreStrategy creates a new HMACCoreStrategy as NewHMACCoreStrategy does, except that its tokens are those
// of hmac.HMACKeyIDStrategy: each embeds the identifier of the key it was signed with, after the prefix if there is
// one, and is verified with that key alone rather than with each configured key in turn.
//
// The tokens are not interchangeable with those of a strategy from NewHMACCoreStrategy, and neither is the signature
// of an RFC 8628 user code unless the key has no algorithm and a secret of exactly 32 bytes, so replacing one strategy
// with the other invalidates everything outstanding; NewHMACKeyIDFallbackCoreStrategy avoids that. As with
// NewHMACCoreStrategy the signature of an RFC 8628 user code is computed with the current key and names no key, so a
// pending user code does not survive a rotation.
//
// An access token, refresh token or authorization code is signed with the key of the algorithm of its client when that
// is an oauth2.HMACAlgorithmClient with one, and every other token with the key of the configured algorithm. A token
// is not issued when the configuration has no key for the algorithm.
func NewHMACKeyIDCoreStrategy(config HMACCoreStrategyConfigurator, prefix string) (strategy *HMACCoreStrategy) {
	return newHMACCoreStrategy(
		&hmac.HMACKeyIDStrategy{Config: config},
		&hmac.HMACKeyIDStrategy{Config: &clientRegistrationSecretConfig{HMACCoreStrategyConfigurator: config}},
		config, prefix,
	)
}

// NewHMACKeyIDFallbackCoreStrategy creates a new HMACCoreStrategy as NewHMACKeyIDCoreStrategy does, except that it is
// backed by hmac.HMACKeyIDFallbackStrategy, so it also accepts what a strategy from NewHMACCoreStrategy issued with the
// same configuration. A token which is not valid as one of hmac.HMACKeyIDStrategy is validated as one of
// hmac.HMACStrategy, against the current key and each rotated key in turn, and RFC8628UserCodeFallbackSignatures
// returns the signature a pending RFC 8628 user code was stored under.
//
// It is for the transition from NewHMACCoreStrategy: everything already issued remains valid, and every token issued
// from then on names its key. Replace it with NewHMACKeyIDCoreStrategy once the tokens without a key identifier have
// expired, which invalidates nothing.
func NewHMACKeyIDFallbackCoreStrategy(config HMACCoreStrategyConfigurator, prefix string) (strategy *HMACCoreStrategy) {
	return newHMACCoreStrategy(
		&hmac.HMACKeyIDFallbackStrategy{Config: config},
		&hmac.HMACKeyIDFallbackStrategy{Config: &clientRegistrationSecretConfig{HMACCoreStrategyConfigurator: config}},
		config, prefix,
	)
}

func newHMACCoreStrategy(enigma, enigmaClientRegistration HMACTokenStrategy, config hmacCoreStrategyLifespanConfigurator, prefix string) (strategy *HMACCoreStrategy) {
	strategy = &HMACCoreStrategy{
		Enigma:                   enigma,
		enigmaClientRegistration: enigmaClientRegistration,
		Config:                   config,
	}

	if len(prefix) != 0 && strings.Count(prefix, "%s") == 1 {
		strategy.prefix, strategy.usePrefix = prefix, true
	}

	return strategy
}

// HMACTokenStrategy generates and validates the HMAC signed opaque values a HMACCoreStrategy issues. It is implemented
// by hmac.HMACStrategy, hmac.HMACKeyIDStrategy and hmac.HMACKeyIDFallbackStrategy.
type HMACTokenStrategy interface {
	// Generate returns a new token and its signature.
	Generate(ctx context.Context) (token string, signature string, err error)

	// Validate returns an error unless the token is well formed and its signature is valid.
	Validate(ctx context.Context, token string) (err error)

	// Signature returns the signature of a token without validating it, or an empty string if it is malformed.
	Signature(token string) (signature string)

	// GenerateHMACForString returns the encoded HMAC of text, computed with the current secret.
	GenerateHMACForString(ctx context.Context, text string) (signature string, err error)
}

// HMACAlgorithmTokenStrategy is a HMACTokenStrategy which signs with the key of an algorithm. It is implemented by
// hmac.HMACKeyIDStrategy and hmac.HMACKeyIDFallbackStrategy.
type HMACAlgorithmTokenStrategy interface {
	HMACTokenStrategy

	// GenerateWithAlgorithm returns a new token and its signature, signed with the key of the given algorithm, or of
	// the configured algorithm when it is empty.
	GenerateWithAlgorithm(ctx context.Context, algorithm string) (token string, signature string, err error)
}

// HMACFallbackTokenStrategy is a HMACTokenStrategy which also accepts the values of another strategy. It is implemented
// by hmac.HMACKeyIDFallbackStrategy.
type HMACFallbackTokenStrategy interface {
	HMACTokenStrategy

	// GenerateFallbackHMACForString returns the encoded HMAC of text as the other strategy computes it.
	GenerateFallbackHMACForString(ctx context.Context, text string) (signature string, err error)
}

// generate returns a new token of the Enigma, signed with the key of the algorithm of the client of the requester when
// the Enigma signs by algorithm and the client has one.
func (s *HMACCoreStrategy) generate(ctx context.Context, requester oauth2.Requester) (token string, signature string, err error) {
	enigma, ok := s.Enigma.(HMACAlgorithmTokenStrategy)
	if !ok || requester == nil {
		return s.Enigma.Generate(ctx)
	}

	var algorithm string

	if client, ok := requester.GetClient().(oauth2.HMACAlgorithmClient); ok {
		algorithm = client.GetHMACAlgorithm()
	}

	return enigma.GenerateWithAlgorithm(ctx, algorithm)
}

// clientRegistrationSecretConfig adapts an HMACCoreStrategyConfigurator so the embedded strategy of the hmac package
// signs and verifies with the client registration token secret keys instead of the global ones. Only the key getters
// are overridden; entropy and hashing come from the embedded configuration.
type clientRegistrationSecretConfig struct {
	HMACCoreStrategyConfigurator
}

func (c *clientRegistrationSecretConfig) GetGlobalSecretKey(ctx context.Context, algorithm string) (key *oauth2.HMACKey, err error) {
	return c.GetRFC7591ClientRegistrationGlobalSecretKey(ctx, algorithm)
}

func (c *clientRegistrationSecretConfig) GetGlobalSecretKeyByID(ctx context.Context, id string) (key *oauth2.HMACKey, err error) {
	return c.GetRFC7591ClientRegistrationGlobalSecretKeyByID(ctx, id)
}

func (c *clientRegistrationSecretConfig) GetRotatedGlobalSecretKeys(ctx context.Context) (keys []oauth2.HMACKey, err error) {
	return c.GetRFC7591ClientRegistrationRotatedGlobalSecretKeys(ctx)
}

// errHMACCoreStrategyMissingClientRegistrationSecret is returned by GenerateClientRegistrationToken and
// ValidateClientRegistrationToken when enigmaClientRegistration is nil, i.e. the HMACCoreStrategy was not built with
// NewHMACCoreStrategy. There is deliberately no fallback to Enigma's global secret.
func errHMACCoreStrategyMissingClientRegistrationSecret() error {
	return errorsx.WithStack(fmt.Errorf("oauth2: HMACCoreStrategy has no client registration token secret strategy configured; construct it with NewHMACCoreStrategy, not a struct literal, so the client registration secret is wired up"))
}

// HMACCoreStrategy implements the OAuth 2.0 and RFC 7591/7592 opaque token strategies backed by HMAC-signed tokens.
// Construct it with NewHMACCoreStrategy, not a struct literal, which leaves enigmaClientRegistration nil.
type HMACCoreStrategy struct {
	Enigma HMACTokenStrategy

	// enigmaClientRegistration signs client registration tokens with their own secret, so that rotating the global
	// secret does not invalidate tokens that never expire. It is nil unless this HMACCoreStrategy was built by
	// NewHMACCoreStrategy; GenerateClientRegistrationToken and ValidateClientRegistrationToken guard against that and
	// return a diagnosable error rather than panicking or falling back to Enigma.
	enigmaClientRegistration HMACTokenStrategy

	Config interface {
		oauth2.AccessTokenLifespanProvider
		oauth2.RefreshTokenLifespanProvider
		oauth2.AuthorizeCodeLifespanProvider
		oauth2.RFC8628DeviceAuthorizeConfigProvider
	}

	usePrefix bool
	prefix    string
}

// IsOpaqueAccessToken implements oauth2.AccessTokenStrategy.
func (s *HMACCoreStrategy) IsOpaqueAccessToken(ctx context.Context, tokenString string) bool {
	return s.usePrefix && s.hasPrefix(tokenString, tokenPrefixPartAccessToken)
}

// AccessTokenSignature implements oauth2.AccessTokenStrategy.
func (s *HMACCoreStrategy) AccessTokenSignature(ctx context.Context, tokenString string) (signature string) {
	if !s.usePrefix || s.IsOpaqueAccessToken(ctx, tokenString) {
		return s.Enigma.Signature(tokenString)
	}

	return
}

// GenerateAccessToken implements oauth2.AccessTokenStrategy.
func (s *HMACCoreStrategy) GenerateAccessToken(ctx context.Context, requester oauth2.Requester) (tokenString string, signature string, err error) {
	if tokenString, signature, err = s.generate(ctx, requester); err != nil {
		return "", "", err
	}

	return s.prependPrefix(tokenString, tokenPrefixPartAccessToken), signature, nil
}

// ValidateAccessToken implements oauth2.AccessTokenStrategy.
func (s *HMACCoreStrategy) ValidateAccessToken(ctx context.Context, r oauth2.Requester, tokenString string) (err error) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the access token prefix is accepted when
	// prefixes are in use.
	if s.usePrefix && !s.IsOpaqueAccessToken(ctx, tokenString) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be an Access Token."))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	if err = s.Enigma.Validate(ctx, s.trimPrefix(tokenString, tokenPrefixPartAccessToken)); err != nil {
		return err
	}

	session := r.GetSession()
	if session == nil {
		return nil
	}

	return validateHMACExpiry(r, oauth2.AccessToken, s.Config.GetAccessTokenLifespan(ctx), oauth2.GetClock(ctx, s.Config).NowUTC(), oauth2.ErrTokenExpired, "Access Token")
}

// IsOpaqueClientRegistrationToken returns true when the token carries this strategy's client registration token
// prefix. Client registration tokens are always opaque, so unlike access tokens there is no JWT alternative.
func (s *HMACCoreStrategy) IsOpaqueClientRegistrationToken(ctx context.Context, tokenString string) bool {
	return s.usePrefix && s.hasPrefix(tokenString, tokenPrefixPartClientRegistrationToken)
}

// ClientRegistrationTokenSignature returns the signature of an RFC 7591 / RFC 7592 client registration token, or an
// empty string when the token is not one or the strategy was not built with NewHMACCoreStrategy. An empty signature
// is never a valid storage key, so a caller may reject on it without a storage round trip.
func (s *HMACCoreStrategy) ClientRegistrationTokenSignature(ctx context.Context, tokenString string) (signature string) {
	if s.enigmaClientRegistration == nil {
		return ""
	}

	if !s.usePrefix || s.IsOpaqueClientRegistrationToken(ctx, tokenString) {
		return s.enigmaClientRegistration.Signature(tokenString)
	}

	return
}

// GenerateClientRegistrationToken mints an RFC 7591 / RFC 7592 client registration token.
func (s *HMACCoreStrategy) GenerateClientRegistrationToken(ctx context.Context, _ oauth2.Requester) (tokenString string, signature string, err error) {
	if s.enigmaClientRegistration == nil {
		return "", "", errHMACCoreStrategyMissingClientRegistrationSecret()
	}

	if tokenString, signature, err = s.enigmaClientRegistration.Generate(ctx); err != nil {
		return "", "", err
	}

	return s.prependPrefix(tokenString, tokenPrefixPartClientRegistrationToken), signature, nil
}

// ValidateClientRegistrationToken validates an RFC 7591 / RFC 7592 client registration token against its session.
//
// A session with no expiry is rejected as malformed: unlike ValidateAccessToken there is no fallback to the configured
// access token lifespan.
func (s *HMACCoreStrategy) ValidateClientRegistrationToken(ctx context.Context, r oauth2.Requester, tokenString string) (err error) {
	if s.enigmaClientRegistration == nil {
		return errHMACCoreStrategyMissingClientRegistrationSecret()
	}

	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the client registration token prefix is
	// accepted when prefixes are in use.
	if s.usePrefix && !s.IsOpaqueClientRegistrationToken(ctx, tokenString) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be a Client Registration Token."))
	}

	exp := r.GetSession().GetExpiresAt(oauth2.AccessToken)

	if exp.IsZero() {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be a Client Registration Token."))
	}

	clock := oauth2.GetClock(ctx, s.Config)

	// ASVS v5.0.0-9.2.1: a token is only valid within its validity period, so an expired one is refused.
	if exp.Before(clock.NowUTC()) {
		return errorsx.WithStack(oauth2.ErrTokenExpired.WithHintf("Client Registration Token expired at '%s'.", exp))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	return s.enigmaClientRegistration.Validate(ctx, s.trimPrefix(tokenString, tokenPrefixPartClientRegistrationToken))
}

// IsOpaqueRefreshToken implements oauth2.RefreshTokenStrategy.
func (s *HMACCoreStrategy) IsOpaqueRefreshToken(ctx context.Context, tokenString string) bool {
	return s.usePrefix && s.hasPrefix(tokenString, tokenPrefixPartRefreshToken)
}

// RefreshTokenSignature implements oauth2.RefreshTokenStrategy.
func (s *HMACCoreStrategy) RefreshTokenSignature(ctx context.Context, tokenString string) (signature string) {
	if !s.usePrefix || s.IsOpaqueRefreshToken(ctx, tokenString) {
		return s.Enigma.Signature(tokenString)
	}

	return
}

// GenerateRefreshToken implements oauth2.RefreshTokenStrategy.
func (s *HMACCoreStrategy) GenerateRefreshToken(ctx context.Context, requester oauth2.Requester) (tokenString string, signature string, err error) {
	if tokenString, signature, err = s.generate(ctx, requester); err != nil {
		return "", "", err
	}

	return s.prependPrefix(tokenString, tokenPrefixPartRefreshToken), signature, nil
}

// ValidateRefreshToken implements oauth2.RefreshTokenStrategy.
func (s *HMACCoreStrategy) ValidateRefreshToken(ctx context.Context, r oauth2.Requester, tokenString string) (err error) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the refresh token prefix is accepted
	// when prefixes are in use.
	if s.usePrefix && !s.IsOpaqueRefreshToken(ctx, tokenString) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be a Refresh Token."))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	if err = s.Enigma.Validate(ctx, s.trimPrefix(tokenString, tokenPrefixPartRefreshToken)); err != nil {
		return err
	}

	session := r.GetSession()
	if session == nil {
		return nil
	}

	clock := oauth2.GetClock(ctx, s.Config)

	// ASVS v5.0.0-9.2.1, v5.0.0-10.4.8: a token is only valid within its validity period, so a refresh token past its
	// own expiry or the deadline of the grant is refused.
	if exp := oauth2.GetRefreshTokenEffectiveExpiry(session); !exp.IsZero() && exp.Before(clock.NowUTC()) {
		return errorsx.WithStack(oauth2.ErrTokenExpired.WithHintf("Refresh Token expired at '%s'.", exp))
	}

	return nil
}

// IsOpaqueAuthorizeCode implements oauth2.AuthorizeCodeStrategy.
func (s *HMACCoreStrategy) IsOpaqueAuthorizeCode(ctx context.Context, tokenString string) bool {
	return s.usePrefix && s.hasPrefix(tokenString, tokenPrefixPartAuthorizeCode)
}

// AuthorizeCodeSignature implements oauth2.AuthorizeCodeStrategy.
func (s *HMACCoreStrategy) AuthorizeCodeSignature(ctx context.Context, tokenString string) (signature string) {
	if !s.usePrefix || s.IsOpaqueAuthorizeCode(ctx, tokenString) {
		return s.Enigma.Signature(tokenString)
	}

	return
}

// GenerateAuthorizeCode implements oauth2.AuthorizeCodeStrategy.
func (s *HMACCoreStrategy) GenerateAuthorizeCode(ctx context.Context, requester oauth2.Requester) (tokenString string, signature string, err error) {
	if tokenString, signature, err = s.generate(ctx, requester); err != nil {
		return "", "", err
	}

	return s.prependPrefix(tokenString, tokenPrefixPartAuthorizeCode), signature, nil
}

// ValidateAuthorizeCode implements oauth2.AuthorizeCodeStrategy.
func (s *HMACCoreStrategy) ValidateAuthorizeCode(ctx context.Context, r oauth2.Requester, tokenString string) (err error) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the authorization code prefix is
	// accepted when prefixes are in use.
	if s.usePrefix && !s.IsOpaqueAuthorizeCode(ctx, tokenString) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be an Authorization Code."))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	if err = s.Enigma.Validate(ctx, s.trimPrefix(tokenString, tokenPrefixPartAuthorizeCode)); err != nil {
		return err
	}

	return validateHMACExpiry(r, oauth2.AuthorizeCode, s.Config.GetAuthorizeCodeLifespan(ctx), oauth2.GetClock(ctx, s.Config).NowUTC(), oauth2.ErrTokenExpired, "Authorize Code")
}

// RFC8628UserCodeSignature implements rfc8628.UserCodeStrategy. The code is upper-cased and stripped of every character
// outside the user code character set before it is signed, as recommended by RFC 8628 Section 6.1.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-6.1
func (s *HMACCoreStrategy) RFC8628UserCodeSignature(ctx context.Context, tokenString string) (signature string, err error) {
	// ASVS v5.0.0-11.4.1: only approved hash functions may be used, so the user code is stored as an HMAC, which can
	// not be guessed offline without the secret key.
	return s.Enigma.GenerateHMACForString(ctx, normalizeRFC8628UserCode(tokenString))
}

// RFC8628UserCodeFallbackSignatures implements rfc8628.UserCodeFallbackStrategy. It returns the signature the user
// code has for the strategy the Enigma falls back to when it is a HMACFallbackTokenStrategy, unless that is the
// signature RFC8628UserCodeSignature returns, and otherwise none.
func (s *HMACCoreStrategy) RFC8628UserCodeFallbackSignatures(ctx context.Context, tokenString string) (signatures []string, err error) {
	enigma, ok := s.Enigma.(HMACFallbackTokenStrategy)
	if !ok {
		return nil, nil
	}

	code := normalizeRFC8628UserCode(tokenString)

	signature, err := enigma.GenerateHMACForString(ctx, code)
	if err != nil {
		return nil, err
	}

	fallback, err := enigma.GenerateFallbackHMACForString(ctx, code)
	if err != nil {
		return nil, err
	}

	if fallback == signature {
		return nil, nil
	}

	return []string{fallback}, nil
}

// GenerateRFC8628UserCode implements rfc8628.UserCodeStrategy.
func (s *HMACCoreStrategy) GenerateRFC8628UserCode(ctx context.Context) (tokenString string, signature string, err error) {
	// ASVS v5.0.0-6.5.3, v5.0.0-6.5.4: an out-of-band code must come from a CSPRNG and have at least 20 bits of
	// entropy, and 8 of 20 characters is about 34.
	seq, err := randx.RuneSequence(8, []rune(rfc8628UserCodeCharset))
	if err != nil {
		return "", "", err
	}

	userCode := string(seq)

	signUserCode, err := s.RFC8628UserCodeSignature(ctx, userCode)
	if err != nil {
		return "", "", err
	}

	return userCode, signUserCode, nil
}

// ValidateRFC8628UserCode implements rfc8628.UserCodeStrategy.
func (s *HMACCoreStrategy) ValidateRFC8628UserCode(ctx context.Context, r oauth2.Requester, code string) (err error) {
	return validateHMACExpiry(r, oauth2.UserCode, s.Config.GetRFC8628CodeLifespan(ctx), oauth2.GetClock(ctx, s.Config).NowUTC(), oauth2.ErrDeviceExpiredToken, "User Code")
}

// IsOpaqueRFC8628DeviceCode implements rfc8628.DeviceCodeStrategy.
func (s *HMACCoreStrategy) IsOpaqueRFC8628DeviceCode(ctx context.Context, tokenString string) bool {
	return s.usePrefix && s.hasPrefix(tokenString, tokenPrefixPartDeviceCode)
}

// RFC8628DeviceCodeSignature implements rfc8628.DeviceCodeStrategy.
func (s *HMACCoreStrategy) RFC8628DeviceCodeSignature(ctx context.Context, tokenString string) (signature string, err error) {
	if !s.usePrefix || s.IsOpaqueRFC8628DeviceCode(ctx, tokenString) {
		return s.Enigma.Signature(tokenString), nil
	}

	return "", errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be a Device Code."))
}

// GenerateRFC8628DeviceCode implements rfc8628.DeviceCodeStrategy.
func (s *HMACCoreStrategy) GenerateRFC8628DeviceCode(ctx context.Context) (tokenString string, signature string, err error) {
	tokenString, sig, err := s.Enigma.Generate(ctx)
	if err != nil {
		return "", "", err
	}

	return s.getPrefix(tokenPrefixPartDeviceCode) + tokenString, sig, nil
}

// ValidateRFC8628DeviceCode implements rfc8628.DeviceCodeStrategy.
func (s *HMACCoreStrategy) ValidateRFC8628DeviceCode(ctx context.Context, r oauth2.Requester, code string) (err error) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the device code prefix is accepted when
	// prefixes are in use.
	if s.usePrefix && !s.IsOpaqueRFC8628DeviceCode(ctx, code) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be a Device Code."))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	if err = s.Enigma.Validate(ctx, s.trimPrefix(code, tokenPrefixPartDeviceCode)); err != nil {
		return err
	}

	return validateHMACExpiry(r, oauth2.DeviceCode, s.Config.GetRFC8628CodeLifespan(ctx), oauth2.GetClock(ctx, s.Config).NowUTC(), oauth2.ErrDeviceExpiredToken, "Device Code")
}

// IsOpaqueCIBAAuthRequestID implements ciba.AuthRequestIDStrategy.
func (s *HMACCoreStrategy) IsOpaqueCIBAAuthRequestID(ctx context.Context, id string) bool {
	return s.usePrefix && s.hasPrefix(id, tokenPrefixPartCIBAAuthRequestID)
}

// CIBAAuthRequestIDSignature implements ciba.AuthRequestIDStrategy.
func (s *HMACCoreStrategy) CIBAAuthRequestIDSignature(ctx context.Context, id string) (signature string, err error) {
	if !s.usePrefix || s.IsOpaqueCIBAAuthRequestID(ctx, id) {
		return s.Enigma.Signature(s.trimPrefix(id, tokenPrefixPartCIBAAuthRequestID)), nil
	}

	return "", errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be an Authentication Request ID."))
}

// GenerateCIBAAuthRequestID implements ciba.AuthRequestIDStrategy. The value is the Enigma token, which is base64url
// encoded and holds at least 160 bits of entropy, so it only uses the characters A-Z, a-z, 0-9, '.', '-' and '_'.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#successful_authentication_request_acknowdlegment
func (s *HMACCoreStrategy) GenerateCIBAAuthRequestID(ctx context.Context) (id string, signature string, err error) {
	if id, signature, err = s.Enigma.Generate(ctx); err != nil {
		return "", "", err
	}

	id = s.prependPrefix(id, tokenPrefixPartCIBAAuthRequestID)

	// The prefix template is shared and unrestricted, but an auth_req_id is limited to these characters.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#successful_authentication_request_acknowdlegment
	for _, r := range id {
		if !isCIBAAuthRequestIDRune(r) {
			return "", "", errorsx.WithStack(fmt.Errorf("oauth2: the token prefix produces an auth_req_id containing the character %q, but only A-Z, a-z, 0-9, '.', '-' and '_' are permitted", r))
		}
	}

	return id, signature, nil
}

// ValidateCIBAAuthRequestID implements ciba.AuthRequestIDStrategy. Without an expiry on the session the lifespan from
// the CIBA configuration applies, or defaultCIBAAuthRequestLifespan when the configuration has none.
func (s *HMACCoreStrategy) ValidateCIBAAuthRequestID(ctx context.Context, r oauth2.Requester, id string) (err error) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the authentication request ID prefix is
	// accepted when prefixes are in use.
	if s.usePrefix && !s.IsOpaqueCIBAAuthRequestID(ctx, id) {
		return errorsx.WithStack(oauth2.ErrInvalidTokenFormat.WithHint("Provided Token does not appear to be an Authentication Request ID."))
	}

	// ASVS v5.0.0-9.1.1: a token must be authenticated before it is accepted, so its MAC is verified.
	if err = s.Enigma.Validate(ctx, s.trimPrefix(id, tokenPrefixPartCIBAAuthRequestID)); err != nil {
		return err
	}

	lifespan := defaultCIBAAuthRequestLifespan

	if config, ok := s.Config.(cibaAuthRequestLifespanProvider); ok {
		lifespan = config.GetCIBAAuthRequestLifespan(ctx)
	}

	return validateHMACExpiry(r, oauth2.CIBAAuthRequestID, lifespan, oauth2.GetClock(ctx, s.Config).NowUTC(), oauth2.ErrDeviceExpiredToken, "Authentication Request ID")
}

func (s *HMACCoreStrategy) hasPrefix(tokenString, part string) (has bool) {
	if !s.usePrefix {
		return false
	}

	return strings.HasPrefix(tokenString, s.getPrefix(part))
}

func (s *HMACCoreStrategy) trimPrefix(tokenString, part string) string {
	if !s.usePrefix {
		return tokenString
	}

	return strings.TrimPrefix(tokenString, s.getPrefix(part))
}

func (s *HMACCoreStrategy) prependPrefix(tokenString, part string) string {
	if !s.usePrefix {
		return tokenString
	}

	return s.getPrefix(part) + tokenString
}

func (s *HMACCoreStrategy) getPrefix(part string) string {
	if !s.usePrefix {
		return ""
	}

	return fmt.Sprintf(s.prefix, part)
}

// CoreStrategyConfigurator is the configuration the core token strategy requires.
type CoreStrategyConfigurator interface {
	HMACCoreStrategyConfigurator

	oauth2.IssuerProvider
	oauth2.JWTScopeFieldProvider
	oauth2.JWTProfileAccessTokensProvider
	oauth2.ConfirmationConfigProvider
}

// HMACCoreStrategyConfigurator is the configuration the HMAC-SHA core token strategy requires.
type HMACCoreStrategyConfigurator interface {
	oauth2.AccessTokenLifespanProvider
	oauth2.RefreshTokenLifespanProvider
	oauth2.AuthorizeCodeLifespanProvider
	oauth2.TokenEntropyProvider
	oauth2.GlobalSecretKeyProvider
	oauth2.HMACAlgorithmProvider
	oauth2.HMACHashingProvider
	oauth2.RFC8628DeviceAuthorizeConfigProvider
	oauth2.RFC7591ClientRegistrationTokenSecretKeyProvider
}

type hmacCoreStrategyLifespanConfigurator interface {
	oauth2.AccessTokenLifespanProvider
	oauth2.RefreshTokenLifespanProvider
	oauth2.AuthorizeCodeLifespanProvider
	oauth2.RFC8628DeviceAuthorizeConfigProvider
}

func isCIBAAuthRequestIDRune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
}

type cibaAuthRequestLifespanProvider interface {
	GetCIBAAuthRequestLifespan(ctx context.Context) (lifespan time.Duration)
}

func normalizeRFC8628UserCode(code string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(rfc8628UserCodeCharset, r) {
			return r
		}

		return -1
	}, strings.ToUpper(code))
}

func validateHMACExpiry(r oauth2.Requester, tokenType oauth2.TokenType, lifespan time.Duration, now time.Time, expired *oauth2.RFC6749Error, name string) (err error) {
	exp := r.GetSession().GetExpiresAt(tokenType)

	if exp.IsZero() {
		exp = r.GetRequestedAt().Add(lifespan)
	}

	// ASVS v5.0.0-9.2.1, v5.0.0-6.5.5: a token or code is only valid within its defined lifetime, so an expired one is
	// refused.
	if exp.Before(now) {
		return errorsx.WithStack(expired.WithHintf("%s expired at '%s'.", name, exp))
	}

	return nil
}
