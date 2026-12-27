// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2/x/errorsx"
)

// Strategy represents the strategy for encoding and decoding JWT's. It's important to note that this is an interface
// specifically so it can be mocked and the opts values have very important semantics which are difficult to document.
type Strategy interface {
	// Encode a JWT as either a JWS or JWE nested JWS.
	Encode(ctx context.Context, claims Claims, opts ...StrategyOpt) (tokenString string, signature string, err error)

	// Decrypt a JWT or if the provided JWT is a JWS just return it.
	Decrypt(ctx context.Context, tokenStringEnc string, opts ...StrategyOpt) (tokenString, signature string, jwe *jose.JSONWebEncryption, err error)

	// Decode a JWT. This performs decryption as well as basic signature validation. Optionally the signature validation
	// can be skipped and validated later using Validate.
	Decode(ctx context.Context, tokenString string, opts ...StrategyOpt) (token *Token, err error)

	// Validate allows performing the signature validation step after using the Decode function without a client while
	// also using WithAllowUnverified.
	Validate(ctx context.Context, token *Token, opts ...StrategyOpt) (err error)

	// SigningAlgValues returns the sorted unique signing algorithms the strategy can produce.
	//
	// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
	SigningAlgValues(ctx context.Context) (algs []string)

	// DecryptionAlgValues returns the sorted unique JWE key management algorithms of the keys the strategy decrypts
	// with. Symmetric algorithms, which use the client secret, are not included.
	DecryptionAlgValues(ctx context.Context) (algs []string)
}

// IssuerSigningJWKProvider is optionally implemented by a Strategy to resolve the key of the issuer which signs a token
// for a client that has registered a signing key identifier. It allows such an identifier to be validated when the
// client is registered rather than when the first token is signed.
//
// A Strategy which wraps another by embedding the Strategy interface does not implement this interface unless it
// forwards IssuerSigningJWK. Without it, RFC 7591 client registration rejects every signing key identifier as one
// which cannot be validated.
type IssuerSigningJWKProvider interface {
	// IssuerSigningJWK returns the issuing key with a use value of 'sig' which matches the kid and alg values, and
	// returns an error when there is no such key or more than one. A key which only verifies, such as the
	// verification only keys of an IssuerVerificationJWKProvider, is never returned.
	IssuerSigningJWK(ctx context.Context, kid, alg string) (jwk *jose.JSONWebKey, err error)
}

// StrategyConfig is the configuration required by the JWT strategy.
type StrategyConfig interface {
	// GetJWKSFetcherStrategy returns the JWKS fetcher strategy.
	GetJWKSFetcherStrategy(ctx context.Context) (strategy JWKSFetcherStrategy)

	ClientJWKSFetcherStrategyProvider
}

// JWEPBES2CountProvider is optionally implemented by a StrategyConfig to bound the 'p2c' header value of a JWE using a
// password based key algorithm. A value of zero or less selects DefaultJWEPBES2CountMinimum or
// DefaultJWEPBES2CountMaximum respectively. The JOSE implementation rejects values above 1,000,000 regardless.
type JWEPBES2CountProvider interface {
	// GetJWEPBES2CountMinimum returns the smallest accepted 'p2c' header value.
	GetJWEPBES2CountMinimum(ctx context.Context) (count int)

	// GetJWEPBES2CountMaximum returns the largest accepted 'p2c' header value.
	GetJWEPBES2CountMaximum(ctx context.Context) (count int)
}

// EnableRSA15KeyManagementProvider is optionally implemented by a StrategyConfig to permit the 'RSA1_5' JWE key
// management algorithm. RSAES-PKCS1-v1_5 is open to Bleichenbacher padding oracle attacks, so it is neither used for
// encryption nor accepted for decryption unless enabled. FAPI 1.0 Advanced Section 8.6.1 forbids it.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
// See: https://datatracker.ietf.org/doc/html/rfc7518#section-8.3
type EnableRSA15KeyManagementProvider interface {
	// GetEnableRSA15KeyManagement returns true if the 'RSA1_5' JWE key management algorithm is permitted.
	GetEnableRSA15KeyManagement(ctx context.Context) (enable bool)
}

// IsKeyAlgorithmPermitted returns false for the 'RSA1_5' JWE key management algorithm unless the config implements
// EnableRSA15KeyManagementProvider and enables it, and true for every other value.
func IsKeyAlgorithmPermitted(ctx context.Context, config any, alg string) (permitted bool) {
	// ASVS v5.0.0-11.3.1: Weak encryption padding is not used. RSA1_5 is refused unless EnableRSA15KeyManagement is
	// set, which is not the default.
	if alg != string(jose.RSA1_5) {
		return true
	}

	provider, ok := config.(EnableRSA15KeyManagementProvider)

	return ok && provider.GetEnableRSA15KeyManagement(ctx)
}

// GetEncryptionKeyAlgorithms returns EncryptionKeyAlgorithms, preceded by 'RSA1_5' when the config permits it.
func GetEncryptionKeyAlgorithms(ctx context.Context, config any) (algs []jose.KeyAlgorithm) {
	if IsKeyAlgorithmPermitted(ctx, config, string(jose.RSA1_5)) {
		return append([]jose.KeyAlgorithm{jose.RSA1_5}, EncryptionKeyAlgorithms...)
	}

	return slices.Clone(EncryptionKeyAlgorithms)
}

// FilterKeyAlgorithms returns the values of algs that IsKeyAlgorithmPermitted permits.
func FilterKeyAlgorithms[T ~string](ctx context.Context, config any, algs []T) (out []T) {
	for _, alg := range algs {
		// ASVS v5.0.0-11.3.1: Weak encryption padding is not used. RSA1_5 is removed from the algorithms unless
		// EnableRSA15KeyManagement is set, which is not the default.
		if IsKeyAlgorithmPermitted(ctx, config, string(alg)) {
			out = append(out, alg)
		}
	}

	return out
}

// IssuerVerificationAlgValuesProvider is optionally implemented by a Strategy to report the algorithms of the keys which
// verify the tokens of the server, which OptInSignatureAlgorithms uses.
type IssuerVerificationAlgValuesProvider interface {
	// VerificationAlgValues returns the sorted unique signing algorithms of the keys the strategy verifies the tokens
	// of the server with, which are those of SigningAlgValues and of the verification only keys.
	VerificationAlgValues(ctx context.Context) (algs []string)
}

// OptInSignatureAlgorithms returns the MLDSASignatureAlgorithms which the keys of the strategy opt in to: those of its
// SigningAlgValues, and of its VerificationAlgValues when it is an IssuerVerificationAlgValuesProvider.
func OptInSignatureAlgorithms(ctx context.Context, strategy Strategy) (algs []jose.SignatureAlgorithm) {
	if strategy == nil {
		return nil
	}

	held := strategy.SigningAlgValues(ctx)

	if provider, ok := strategy.(IssuerVerificationAlgValuesProvider); ok {
		held = slices.Concat(held, provider.VerificationAlgValues(ctx))
	}

	for _, alg := range MLDSASignatureAlgorithms {
		if slices.Contains(held, string(alg)) {
			algs = append(algs, alg)
		}
	}

	return algs
}

// OptInKeyAlgorithms returns the HPKEEncryptionKeyAlgorithms, HPKEIntegratedEncryptionAlgorithms and
// HPKEPostQuantumEncryptionKeyAlgorithms which the keys of the strategy opt in to: those of its DecryptionAlgValues.
func OptInKeyAlgorithms(ctx context.Context, strategy Strategy) (algs []jose.KeyAlgorithm) {
	if strategy == nil {
		return nil
	}

	held := strategy.DecryptionAlgValues(ctx)

	for _, alg := range hpkeKeyAlgorithms() {
		if slices.Contains(held, string(alg)) {
			algs = append(algs, alg)
		}
	}

	return algs
}

// JWKSFetcherStrategy fetches JSON Web Key Sets.
//
// An error whose outermost oauth2.RFC6749Error is oauth2.ErrTemporarilyUnavailable or has the 429 status reports a
// transient failure to fetch the location, such as a network error, a timeout, a TLS failure, an unsupported scheme,
// exhausted retries, or a 5xx or 429 response. A caller which authenticates a party by a key from the location answers
// it as a failure of the server. Any other error, which includes oauth2.ErrServerError, reports a location which does
// not provide a usable JSON Web Key Set, and is answered as a rejection of the credential.
type JWKSFetcherStrategy interface {
	// Resolve returns the JSON Web Key Set, or an error if something went wrong. The forceRefresh, if true, forces
	// the strategy to fetch the key from the remote. If forceRefresh is false, the strategy may use a caching strategy
	// to fetch the key.
	Resolve(ctx context.Context, location string, ignoreCache bool) (jwks *jose.JSONWebKeySet, err error)
}

// JWKSRefreshStrategy is a JWKSFetcherStrategy which reports whether a forced refresh fetched the location. A strategy
// which limits how often a location is fetched returns the cached set without fetching it while the limit applies, and
// this tells that set from one which was fetched and still lacks a key.
type JWKSRefreshStrategy interface {
	JWKSFetcherStrategy

	// Refresh returns the JSON Web Key Set of the location as Resolve does with a forced refresh. The fetched is true
	// when the set was fetched for the call or by a fetch in flight when it was made, and false when it is the cached
	// set as the location may not be fetched again yet.
	Refresh(ctx context.Context, location string) (jwks *jose.JSONWebKeySet, fetched bool, err error)
}

// DefaultStrategy is responsible for providing JWK encoding and cryptographic functionality.
type DefaultStrategy struct {
	Config StrategyConfig
	// Issuer provides the JSON Web Keys and algorithms used to issue tokens. When it implements
	// IssuerVerificationJWKProvider its verification only keys also verify and decrypt tokens.
	Issuer Issuer
}

// SigningAlgValues returns the signing algorithms of the Issuer, or nil when there is no Issuer.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (j *DefaultStrategy) SigningAlgValues(ctx context.Context) (algs []string) {
	if j.Issuer == nil {
		return nil
	}

	return j.Issuer.GetIssuerSigningAlgValues(ctx)
}

// VerificationAlgValues returns the signing algorithms of the Issuer, and those of the MLDSASignatureAlgorithms which
// GetIssuerVerificationJWK returns a key for when the Issuer is an IssuerVerificationJWKProvider, or nil when there is no
// Issuer. An algorithm is not returned when only verification only keys have it and there is more than one of them.
func (j *DefaultStrategy) VerificationAlgValues(ctx context.Context) (algs []string) {
	algs = slices.Clone(j.SigningAlgValues(ctx))

	provider, ok := j.Issuer.(IssuerVerificationJWKProvider)
	if !ok {
		return algs
	}

	for _, alg := range MLDSASignatureAlgorithms {
		if slices.Contains(algs, string(alg)) {
			continue
		}

		if jwk, err := provider.GetIssuerVerificationJWK(ctx, "", string(alg), JSONWebTokenUseSignature); err == nil && isJWKUsableWithAlg(*jwk, string(alg), JSONWebTokenUseSignature) {
			algs = append(algs, string(alg))
		}
	}

	slices.Sort(algs)

	return algs
}

// DecryptionAlgValues returns the decryption algorithms of the Issuer, or nil when there is no Issuer.
func (j *DefaultStrategy) DecryptionAlgValues(ctx context.Context) (algs []string) {
	if j.Issuer == nil {
		return nil
	}

	return j.Issuer.GetIssuerDecryptionAlgValues(ctx)
}

// IssuerSigningJWK returns the issuing key of the Issuer with a use value of 'sig' which matches the kid and alg values,
// using Issuer.GetIssuerStrictJWK.
func (j *DefaultStrategy) IssuerSigningJWK(ctx context.Context, kid, alg string) (jwk *jose.JSONWebKey, err error) {
	return j.issuerStrictJWK(ctx, kid, alg, JSONWebTokenUseSignature)
}

// Encode handles encoding JWT's. A client whose signing algorithm is 'none' is refused, unless WithAllowUnsignedEncrypted
// is given and the client has an encryption algorithm, in which case it receives a JWE whose plaintext is the JSON
// claims set, which is not signed. With WithSigAlgorithm an unsigned JWT and a signing key of any other algorithm are
// refused.
//
//nolint:gocyclo
func (j *DefaultStrategy) Encode(ctx context.Context, claims Claims, opts ...StrategyOpt) (tokenString string, signature string, err error) {
	o := &StrategyOpts{
		headers: NewHeaders(),
	}

	for _, opt := range opts {
		if err = opt(o); err != nil {
			return "", "", err
		}
	}

	var (
		keySig        *jose.JSONWebKey
		kid, alg, enc string
	)

	if o.client == nil {
		alg = o.issuerSigningAlg

		if alg == "" {
			// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is
			// not one. RS256 signs a token when neither a client nor an option names an algorithm.
			alg = string(jose.RS256)
		}

		if o.issuerSigningKeyID != "" {
			keySig, err = j.issuerStrictJWK(ctx, o.issuerSigningKeyID, alg, JSONWebTokenUseSignature)
		} else {
			keySig, err = j.issuerJWK(ctx, "", alg, JSONWebTokenUseSignature)
		}

		if err != nil {
			return "", "", errorsx.WithStack(fmt.Errorf("error occurred retrieving issuer jwk: %w", err))
		}
	} else {
		kid, alg = o.client.GetSigningKeyID(), o.client.GetSigningAlg()

		switch {
		case alg == JSONWebTokenAlgNone:
			// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
			// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted. A JWT is only left unsigned when the caller
			// permits it and the JWT is encrypted.
			if !o.allowUnsignedEncrypted {
				return "", "", errorsx.WithStack(fmt.Errorf("failed to sign the JWT using the client configuration: the signing algorithm '%s' is not permitted", JSONWebTokenAlgNone))
			}

			if IsNoneAlg(o.client.GetEncryptionAlg()) {
				return "", "", errorsx.WithStack(fmt.Errorf("failed to sign the JWT using the client configuration: the signing algorithm '%s' is only permitted when the JWT is encrypted", JSONWebTokenAlgNone))
			}
		// ASVS v5.0.0-9.1.2: Symmetric and asymmetric keys are not confused. An HMAC algorithm only uses the secret of
		// the client, never a key of the issuer.
		case len(kid) == 0 && IsSignedJWTClientSecretAlgStr(alg):
			if keySig, err = NewClientSecretJWKFromClient(ctx, o.client, kid, alg, "", JSONWebTokenUseSignature); err != nil {
				return "", "", errorsx.WithStack(fmt.Errorf("failed to sign the JWT using the client secret: %w", err))
			}
		default:
			if keySig, err = j.issuerJWK(ctx, o.client.GetSigningKeyID(), o.client.GetSigningAlg(), JSONWebTokenUseSignature); err != nil {
				return "", "", errorsx.WithStack(fmt.Errorf("error occurred retrieving issuer jwk: %w", err))
			}
		}
	}

	// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted. A JWT without a signing key is refused when the caller
	// requires a signature.
	if keySig == nil && (o.refuseUnsigned || len(o.sigAlgorithm) != 0) {
		return "", "", errorsx.WithStack(errors.New("failed to sign the JWT: an unsigned JWT is not permitted"))
	}

	if len(o.sigAlgorithm) != 0 {
		// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist create a token, when the caller has set one.
		if !slices.Contains(o.sigAlgorithm, jose.SignatureAlgorithm(keySig.Algorithm)) {
			return "", "", errorsx.WithStack(fmt.Errorf("failed to sign the JWT: the signing algorithm '%s' is not permitted", keySig.Algorithm))
		}
	}

	if o.client == nil {
		return EncodeCompactSigned(ctx, claims, o.headers, keySig)
	}

	kid, alg, enc = o.client.GetEncryptionKeyID(), o.client.GetEncryptionAlg(), o.client.GetEncryptionEnc()

	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	if IsNoneAlg(alg) {
		return EncodeCompactSigned(ctx, claims, o.headers, keySig)
	}

	// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
	// ASVS v5.0.0-9.1.2: Symmetric keys are only for a client which can keep them. A public client has no usable
	// secret.
	if o.client.IsPublic() && IsEncryptedJWTClientSecretAlgStr(alg) {
		return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT using the client configuration: %w", &JWKLookupError{Description: descriptionPublicClientSymmetric}))
	}

	switch {
	case len(enc) == 0:
		// ASVS v5.0.0-11.3.3: Encrypted data is authenticated, also when the client registered no content encryption.
		enc = string(DefaultContentEncryption(alg))
	case IsIntegratedEncryptionAlgStr(alg):
		// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
		return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT using the client configuration: the JWE key management algorithm '%s' can not be used with the content encryption '%s' as it has none", alg, enc))
	}

	var keyEnc *jose.JSONWebKey

	if len(kid) == 0 && IsEncryptedJWTClientSecretAlgStr(alg) {
		if keyEnc, err = NewClientSecretJWKFromClient(ctx, o.client, kid, alg, enc, JSONWebTokenUseEncryption); err != nil {
			return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT using the client secret: %w", err))
		}
	} else if keyEnc, err = FindClientPublicJWK(ctx, o.client, ClientJWKSFetcherStrategy(ctx, j.Config, o.client), kid, alg, JSONWebTokenUseEncryption, false); err != nil {
		return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT using the client configuration: %w", err))
	}

	// ASVS v5.0.0-11.3.1, v5.0.0-11.3.2: Only approved encryption is used. RSA1_5 is refused unless it is enabled, and
	// so is an algorithm which is not permitted.
	if !IsKeyAlgorithmPermitted(ctx, j.Config, alg) || !IsKeyAlgorithmPermitted(ctx, j.Config, keyEnc.Algorithm) || (o.keyAlgorithm != nil && !slices.Contains(o.keyAlgorithm, jose.KeyAlgorithm(alg))) {
		return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT: the JWE key management algorithm '%s' is not permitted", alg))
	}

	// ASVS v5.0.0-11.3.2: Only approved ciphers are used. A content encryption which is not permitted is refused.
	if o.contentEncryption != nil && !IsIntegratedEncryptionAlgStr(alg) && !slices.Contains(o.contentEncryption, jose.ContentEncryption(enc)) {
		return "", "", errorsx.WithStack(fmt.Errorf("failed to encrypt the JWT: the JWE content encryption algorithm '%s' is not permitted", enc))
	}

	if keySig == nil {
		return EncodeCompactEncrypted(ctx, claims, o.headersJWE, keyEnc, jose.ContentEncryption(enc))
	}

	// ASVS v5.0.0-11.3.3: Encrypted data is protected against modification. The JWT is signed and then encrypted with
	// authenticated encryption.
	return EncodeNestedCompactEncrypted(ctx, claims, o.headers, o.headersJWE, keySig, keyEnc, jose.ContentEncryption(enc))
}

// Decrypt handles decrypting JWT's.
func (j *DefaultStrategy) Decrypt(ctx context.Context, tokenStringEnc string, opts ...StrategyOpt) (tokenString, signature string, jwe *jose.JSONWebEncryption, err error) {
	if !IsEncryptedJWT(tokenStringEnc) {
		if IsSignedJWT(tokenStringEnc) {
			return tokenStringEnc, "", nil, nil
		} else {
			return tokenStringEnc, "", nil, errorsx.WithStack(&ValidationError{text: "Provided value does not appear to be a JWE or JWS compact serialized JWT", Errors: ValidationErrorMalformedNotCompactSerialized})
		}
	}

	o := &StrategyOpts{
		sigAlgorithm:      slices.Concat(SignatureAlgorithms, MLDSASignatureAlgorithms),
		keyAlgorithm:      slices.Concat(GetEncryptionKeyAlgorithms(ctx, j.Config), hpkeKeyAlgorithms()),
		contentEncryption: ContentEncryptionAlgorithms,
	}

	for _, opt := range opts {
		if err = opt(o); err != nil {
			return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
		}
	}

	var (
		key *jose.JSONWebKey
	)

	// ASVS v5.0.0-11.3.1, v5.0.0-11.3.2: Only approved encryption is accepted. A JWE whose 'alg' or 'enc' is not on the
	// allowlist is refused, and RSA1_5 is not on it by default.
	if jwe, err = jose.ParseEncryptedCompact(tokenStringEnc, FilterKeyAlgorithms(ctx, j.Config, o.keyAlgorithm), o.contentEncryption); err != nil {
		return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	var (
		kid, alg, enc string
	)

	minimum, maximum := pbes2CountBounds(ctx, j.Config)

	// ASVS v5.0.0-15.2.2: Expensive work is bounded. The sender chooses the PBKDF2 iterations, which are checked
	// against the configured range before the key is derived.
	if kid, alg, enc, _, err = headerValidateJWE(jwe.Header, minimum, maximum); err != nil {
		return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	if o.jweKeyFunc != nil {
		if key, err = o.jweKeyFunc(ctx, jwe, kid, alg); err != nil {
			return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
		}
	} else if IsEncryptedJWTClientSecretAlgStr(alg) {
		if key, err = decryptClientSecretJWK(ctx, o.client, kid, alg, enc); err != nil {
			return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
		}
	} else if key, err = j.issuerVerificationJWK(ctx, kid, alg, JSONWebTokenUseEncryption); err != nil {
		return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
	}

	var tokenRaw []byte

	// ASVS v5.0.0-11.2.5: Cryptographic failures reveal nothing. A JWE which fails in the primitive has the same error
	// for any reason, so it is not a padding oracle.
	if tokenRaw, err = jwe.Decrypt(key); err != nil {
		return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	tokenString = string(tokenRaw)

	if signature, err = getJWTSignature(tokenString); err != nil {
		return "", "", nil, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	return tokenString, signature, jwe, nil
}

// Decode decrypts the token when it is a JWE, parses it as a JWS signed with one of the permitted algorithms, verifies
// its signature, and returns it with its claims. It does not validate the claims, such as 'exp', 'nbf' and 'iat', which
// the caller must validate with the Valid method of the claims.
//
// A token whose signature is not verified is returned without an error, so the caller must check Token.Valid or
// Token.IsSignatureValid before trusting it. This happens when WithAllowUnverified is given without a client, and for
// an unsecured JWT, whose 'none' algorithm is only parsed when the caller permits it with WithSigAlgorithm and which is
// only marked valid when the client registered 'none' as its signing algorithm.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.1
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
func (j *DefaultStrategy) Decode(ctx context.Context, tokenString string, opts ...StrategyOpt) (token *Token, err error) {
	o := &StrategyOpts{
		sigAlgorithm:      slices.Concat(SignatureAlgorithms, MLDSASignatureAlgorithms),
		keyAlgorithm:      slices.Concat(GetEncryptionKeyAlgorithms(ctx, j.Config), hpkeKeyAlgorithms()),
		contentEncryption: ContentEncryptionAlgorithms,
		jwsKeyFunc:        nil,
		jweKeyFunc:        nil,
	}

	for _, opt := range opts {
		if err = opt(o); err != nil {
			return token, errorsx.WithStack(err)
		}
	}

	var (
		t   *jwt.JSONWebToken
		jwe *jose.JSONWebEncryption
	)

	tokenString, _, jwe, err = j.Decrypt(ctx, tokenString, opts...)
	if err != nil {
		return token, err
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The default of this strategy does not have
	// 'none'.
	if t, err = jwt.ParseSigned(tokenString, o.sigAlgorithm); err != nil {
		return token, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	if token, err = newToken(t, nil); err != nil {
		return token, errorsx.WithStack(err)
	}

	token.AssignJWE(jwe)

	claims := MapClaims{}

	if err = t.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return token, errorsx.WithStack(&ValidationError{Errors: ValidationErrorClaimsInvalid, Inner: err})
	}

	token.Claims = claims

	var alg string

	if _, alg, err = headerValidateJWS(t.Headers); err != nil {
		return token, errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	validate := o.client != nil || !o.allowUnverified

	if validate {
		// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted by default. An unsigned token is only accepted when
		// the caller lists 'none' and the client registered it as its algorithm.
		if alg == JSONWebTokenAlgNone {
			validate = o.client != nil && o.client.GetSigningAlg() == JSONWebTokenAlgNone
		} else if err = j.validate(ctx, t, &claims, o); err != nil {
			// ASVS v5.0.0-9.1.1, v5.0.0-16.5.3: Fail closed. A token whose signature is not verified by the check above
			// is refused.
			return token, errorsx.WithStack(err)
		}
	}

	token.valid = validate

	return token, nil
}

func pbes2CountBounds(ctx context.Context, config StrategyConfig) (minimum, maximum int) {
	minimum, maximum = DefaultJWEPBES2CountMinimum, DefaultJWEPBES2CountMaximum

	if provider, ok := config.(JWEPBES2CountProvider); ok {
		if value := provider.GetJWEPBES2CountMinimum(ctx); value > 0 {
			minimum = value
		}

		if value := provider.GetJWEPBES2CountMaximum(ctx); value > 0 {
			maximum = value
		}
	}

	return minimum, maximum
}

func decryptClientSecretJWK(ctx context.Context, client Client, kid, alg, enc string) (key *jose.JSONWebKey, err error) {
	if client == nil {
		return nil, &JWKLookupError{Description: "failed to link client to the request"}
	}

	// ASVS v5.0.0-15.2.2: Expensive work is limited. Password-based encryption is costly to decrypt, and is refused for
	// a client which did not register it.
	if IsEncryptedJWTPasswordBasedAlg(jose.KeyAlgorithm(alg)) && client.GetEncryptionAlg() != alg {
		return nil, &JWKLookupError{Description: fmt.Sprintf("jwe header 'alg' value '%s' is a password based algorithm the client has not registered", alg)}
	}

	return NewClientSecretJWKFromClient(ctx, client, kid, alg, enc, JSONWebTokenUseEncryption)
}

// Validate handles validation of JWT's.
func (j *DefaultStrategy) Validate(ctx context.Context, token *Token, opts ...StrategyOpt) (err error) {
	if token == nil {
		return errorsx.WithStack(fmt.Errorf("token is nil"))
	}

	if token.valid {
		return nil
	}

	if token.parsedToken == nil {
		return errorsx.WithStack(fmt.Errorf("token is in an inconsistent state"))
	}

	o := &StrategyOpts{
		sigAlgorithm:      slices.Concat(SignatureAlgorithms, MLDSASignatureAlgorithms),
		keyAlgorithm:      slices.Concat(GetEncryptionKeyAlgorithms(ctx, j.Config), hpkeKeyAlgorithms()),
		contentEncryption: ContentEncryptionAlgorithms,
		jwsKeyFunc:        nil,
		jweKeyFunc:        nil,
	}

	for _, opt := range opts {
		if err = opt(o); err != nil {
			return errorsx.WithStack(err)
		}
	}

	// ASVS v5.0.0-9.1.1: The signature is verified before the token is marked as valid.
	if err = j.validate(ctx, token.parsedToken, &MapClaims{}, o); err != nil {
		return err
	}

	token.valid = true

	return nil
}

func (j *DefaultStrategy) issuerJWK(ctx context.Context, kid, alg, use string) (jwk *jose.JSONWebKey, err error) {
	if j.Issuer == nil {
		return nil, errNoIssuer
	}

	return j.Issuer.GetIssuerJWK(ctx, kid, alg, use)
}

func (j *DefaultStrategy) issuerStrictJWK(ctx context.Context, kid, alg, use string) (jwk *jose.JSONWebKey, err error) {
	if j.Issuer == nil {
		return nil, errNoIssuer
	}

	return j.Issuer.GetIssuerStrictJWK(ctx, kid, alg, use)
}

func (j *DefaultStrategy) issuerVerificationJWK(ctx context.Context, kid, alg, use string) (jwk *jose.JSONWebKey, err error) {
	if j.Issuer == nil {
		return nil, errNoIssuer
	}

	if provider, ok := j.Issuer.(IssuerVerificationJWKProvider); ok {
		jwk, err = provider.GetIssuerVerificationJWK(ctx, kid, alg, use)
	} else {
		jwk, err = j.Issuer.GetIssuerStrictJWK(ctx, kid, alg, use)
	}

	if err != nil && !isJWKLookupRejection(err) {
		return nil, &IssuerKeyError{Err: err}
	}

	return jwk, err
}

func isJWKLookupRejection(err error) bool {
	if _, ok := errors.AsType[*JWKLookupError](err); !ok {
		return false
	}

	if status, ok := errors.AsType[interface {
		error
		StatusCode() int
	}](err); ok {
		if code := status.StatusCode(); code >= http.StatusInternalServerError || code == http.StatusTooManyRequests {
			return false
		}
	}

	return true
}

//nolint:gocyclo
func (j *DefaultStrategy) validate(ctx context.Context, t *jwt.JSONWebToken, dest any, o *StrategyOpts) (err error) {
	var (
		key      *jose.JSONWebKey
		kid, alg string
	)

	if kid, alg, err = headerValidateJWS(t.Headers); err != nil {
		return errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
	}

	claims := MapClaims{}

	if o.jwsKeyFunc != nil {
		if err = t.UnsafeClaimsWithoutVerification(&claims); err != nil {
			return errorsx.WithStack(&ValidationError{Errors: ValidationErrorMalformed, Inner: err})
		}

		if key, err = o.jwsKeyFunc(ctx, t, claims); err != nil {
			return errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
		}
	} else if o.client != nil && o.client.IsClientSigned() {
		// ASVS v5.0.0-9.1.2: Symmetric and asymmetric keys are not confused. An HMAC algorithm only uses the secret of
		// the client, and every other algorithm only its public keys.
		if IsSignedJWTClientSecretAlgStr(alg) {
			if kid != "" {
				return errorsx.WithStack(&ValidationError{Errors: ValidationErrorHeaderKeyIDInvalid, Inner: fmt.Errorf("error validating the jws header: alg '%s' does not support tokens with a kid but the token has kid '%s'", alg, kid)})
			}

			if key, err = NewClientSecretJWKFromClient(ctx, o.client, "", alg, "", JSONWebTokenUseSignature); err != nil {
				return errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
			}
		} else {
			if key, err = FindClientPublicJWK(ctx, o.client, ClientJWKSFetcherStrategy(ctx, j.Config, o.client), kid, alg, JSONWebTokenUseSignature, true); err != nil {
				return errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
			}
		}
	} else if o.idTokenHint && o.client != nil && kid == "" && o.client.GetSigningKeyID() == "" && IsSignedJWTClientSecretAlgStr(alg) && alg == o.client.GetSigningAlg() {
		// ASVS v5.0.0-9.1.2: Symmetric and asymmetric keys are not confused. An ID Token hint is only verified with the
		// client secret when the client registered that HMAC algorithm.
		if key, err = NewClientSecretJWKFromClient(ctx, o.client, "", alg, "", JSONWebTokenUseSignature); err != nil {
			return errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
		}
	} else if key, err = j.issuerVerificationJWK(ctx, kid, alg, JSONWebTokenUseSignature); err != nil {
		// ASVS v5.0.0-9.1.3, v5.0.0-16.5.3: Keys come from a configured source. A token of the server is only verified
		// with a key of the server, and is refused without one.
		return errorsx.WithStack(&ValidationError{Errors: ValidationErrorUnverifiable, Inner: err})
	}

	// ASVS v5.0.0-9.1.1: The signature or MAC is verified before the claims are accepted.
	if err = t.Claims(getPublicJWK(key), &dest); err != nil {
		return errorsx.WithStack(&ValidationError{Errors: ValidationErrorSignatureInvalid, Inner: err})
	}

	return nil
}
