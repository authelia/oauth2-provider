// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
)

func TestToken_Valid(t *testing.T) {
	testCases := []struct {
		name   string
		have   *Token
		opts   []HeaderValidationOption
		errors uint32
		err    string
	}{
		{
			name:   "ShouldErrorNoTyp",
			have:   &Token{valid: true},
			errors: ValidationErrorHeaderTypeInvalid,
			err:    "token was signed with an invalid typ",
		},
		{
			name: "ShouldNotErrorNoTyp",
			have: &Token{valid: true},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true)},
		},
		{
			name: "ShouldNotErrorTypNormal",
			have: &Token{valid: true, Header: map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT}},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWT)},
		},
		{
			name: "ShouldNotErrorTypLowerCase",
			have: &Token{valid: true, Header: map[string]any{consts.JSONWebTokenHeaderType: "jwt"}},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWT)},
		},
		{
			name:   "ShouldErrorInvalidSignature",
			have:   &Token{valid: false},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true)},
			errors: ValidationErrorSignatureInvalid,
			err:    "token has an invalid or unverified signature",
		},
		{
			name:   "ShouldErrorInvalidAlg",
			have:   &Token{valid: true},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateAlgorithm("RS256")},
			errors: ValidationErrorHeaderAlgorithmInvalid,
			err:    "token was signed with an invalid alg",
		},
		{
			name: "ShouldNotErrorValidAlg",
			have: &Token{valid: true, SignatureAlgorithm: "RS256"},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateAlgorithm("RS256")},
		},
		{
			name:   "ShouldErrorInvalidKID",
			have:   &Token{valid: true},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateKeyID("abc")},
			errors: ValidationErrorHeaderKeyIDInvalid,
			err:    "token was signed with an invalid kid",
		},
		{
			name: "ShouldNotErrorValidKID",
			have: &Token{valid: true, KeyID: "abc"},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateKeyID("abc")},
		},
		{
			name:   "ShouldErrorInvalidKeyAlgorithm",
			have:   &Token{valid: true, KeyAlgorithm: jose.RSA_OAEP},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateKeyAlgorithm("RSA-OAEP-256")},
			errors: ValidationErrorHeaderKeyAlgorithmInvalid,
			err:    "token was encrypted with an invalid alg",
		},
		{
			name: "ShouldNotErrorValidKeyAlgorithm",
			have: &Token{valid: true, KeyAlgorithm: jose.RSA_OAEP_256},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateKeyAlgorithm("RSA-OAEP-256")},
		},
		{
			name: "ShouldNotErrorAbsentKeyAlgorithm",
			have: &Token{valid: true},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateKeyAlgorithm("RSA-OAEP-256")},
		},
		{
			name:   "ShouldErrorInvalidCEK",
			have:   &Token{valid: true, ContentEncryption: jose.A192CBC_HS384},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateContentEncryption("A128CBC-HS256")},
			errors: ValidationErrorHeaderContentEncryptionInvalid,
			err:    "token was encrypted with an invalid enc",
		},
		{
			name: "ShouldNotErrorValidCEK",
			have: &Token{valid: true, ContentEncryption: jose.A128CBC_HS256},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateContentEncryption("A128CBC-HS256")},
		},
		{
			name: "ShouldNotErrorAbsentCEK",
			have: &Token{valid: true},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateContentEncryption("A128CBC-HS256")},
		},
		{
			name:   "ShouldErrorInvalidEncKID",
			have:   &Token{valid: true, EncryptionKeyID: "abc"},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateEncryptionKeyID("123")},
			errors: ValidationErrorHeaderEncryptionKeyIDInvalid,
			err:    "token was encrypted with an invalid kid",
		},
		{
			name: "ShouldNotErrorValidEncKID",
			have: &Token{valid: true, EncryptionKeyID: "abc"},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateEncryptionKeyID("abc")},
		},
		{
			name: "ShouldNotErrorAbsentEncKID",
			have: &Token{valid: true},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateEncryptionKeyID("abc")},
		},
		{
			name: "ShouldNotErrorValidCtyTyp",
			have: &Token{
				valid:     true,
				Header:    map[string]any{consts.JSONWebTokenHeaderType: "JWT"},
				HeaderJWE: map[string]any{consts.JSONWebTokenHeaderType: "JWT", consts.JSONWebTokenHeaderContentType: "JWT"},
			},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true)},
		},
		{
			name: "ShouldNotErrorInvalidJWETyp",
			have: &Token{
				valid:     true,
				Header:    map[string]any{consts.JSONWebTokenHeaderType: "JWT"},
				HeaderJWE: map[string]any{consts.JSONWebTokenHeaderType: "JWT", consts.JSONWebTokenHeaderContentType: "JWT"},
			},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true)},
		},
		{
			name: "ShouldErrorInvalidJWETypCty",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: "a"},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: "a", consts.JSONWebTokenHeaderContentType: "a"},
			},
			opts:   []HeaderValidationOption{ValidateAllowEmptyType(true), ValidateTypes("x")},
			errors: ValidationErrorHeaderTypeInvalid + ValidationErrorHeaderContentTypeInvalid + ValidationErrorHeaderEncryptionTypeInvalid,
			err:    "token was signed with an invalid typ",
		},
		{
			name: "ShouldNotErrorNestedCtyJWT",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest, consts.JSONWebTokenTypeJWT)},
		},
		{
			name: "ShouldNotErrorNestedCtyJWTWhenTypesExcludeJWT",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT, consts.JSONWebTokenHeaderContentType: "jwt"},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
		},
		{
			name: "ShouldErrorJWECtyMatchingTyp",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest},
			},
			opts:   []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest)},
			errors: ValidationErrorHeaderContentTypeInvalid,
			err:    "token was encrypted with an invalid cty",
		},
		{
			name: "ShouldErrorJWECtyMissing",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWT},
			},
			errors: ValidationErrorHeaderContentTypeInvalid,
			err:    "token was encrypted with an invalid cty",
		},
		{
			name: "ShouldNotErrorNestedJWETypAbsent",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest)},
		},
		{
			name: "ShouldNotErrorNestedJWETypAbsentWhenEmptyTypeNotAllowed",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken), ValidateAllowEmptyType(false)},
		},
		{
			name: "ShouldNotErrorNestedJWETypPermittedType",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
		},
		{
			name: "ShouldNotErrorNestedJWETypPermittedMediaType",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: "application/at+jwt", consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
		},
		{
			name: "ShouldNotErrorNestedJWETypPermittedMediaTypeWithoutPrefix",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: "application/at+jwt"},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes("application/at+jwt")},
		},
		{
			name: "ShouldNotErrorNestedJWETypPermittedTypeWhenEmptyTypeAllowed",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest), ValidateAllowEmptyType(true)},
		},
		{
			name: "ShouldErrorNestedJWETypNotPermitted",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts:   []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
			errors: ValidationErrorHeaderEncryptionTypeInvalid,
			err:    "token was encrypted with invalid typ",
		},
		{
			name: "ShouldErrorNestedJWETypNotString",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderType: 1, consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts:   []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
			errors: ValidationErrorHeaderEncryptionTypeInvalid,
			err:    "token was encrypted with invalid typ",
		},
		{
			name: "ShouldErrorNestedJWSTypAbsentWhenJWETypAbsent",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts:   []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
			errors: ValidationErrorHeaderTypeInvalid,
			err:    "token was signed with an invalid typ",
		},
		{
			name: "ShouldNotErrorNestedJWSTypAbsentWhenEmptyTypeAllowed",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{},
				HeaderJWE:         map[string]any{consts.JSONWebTokenHeaderContentType: consts.JSONWebTokenTypeJWT},
			},
			opts: []HeaderValidationOption{ValidateAllowEmptyType(true)},
		},
		{
			name: "ShouldErrorNestedJWETypAbsentCtyMissing",
			have: &Token{
				valid:             true,
				ContentEncryption: jose.A128CBC_HS256,
				KeyAlgorithm:      jose.RSA_OAEP_256,
				Header:            map[string]any{consts.JSONWebTokenHeaderType: consts.JSONWebTokenTypeAccessToken},
				HeaderJWE:         map[string]any{},
			},
			opts:   []HeaderValidationOption{ValidateTypes(consts.JSONWebTokenTypeAccessToken)},
			errors: ValidationErrorHeaderContentTypeInvalid,
			err:    "token was encrypted with an invalid cty",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.have.Valid(tc.opts...)

			if tc.errors == 0 {
				assert.NoError(t, err)

				return
			}

			assert.EqualError(t, err, tc.err)

			e, ok := err.(*ValidationError)
			require.True(t, ok)
			assert.Equal(t, tc.errors, e.Errors)
		})
	}
}

func TestUnsignedToken(t *testing.T) {
	testCases := []struct {
		name         string
		jwtHeaders   map[string]any
		expectedType string
	}{
		{
			name:         "ShouldDefaultTypToJWTWhenNotInHeaders",
			jwtHeaders:   map[string]any{},
			expectedType: "JWT",
		},
		{
			name:         "ShouldUseExplicitTyp",
			jwtHeaders:   map[string]any{"typ": "at+jwt"},
			expectedType: "at+jwt",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := UnsafeAllowNoneSignatureType
			token := NewWithClaims(SigningMethodNone, MapClaims{
				"aud": "foo",
				"exp": time.Now().UTC().Add(time.Hour).Unix(),
				"iat": time.Now().UTC().Unix(),
				"sub": "nestor",
			})
			token.Header = tc.jwtHeaders
			rawToken, err := token.CompactSignedString(key)
			require.NoError(t, err)
			require.NotEmpty(t, rawToken)
			parts := strings.Split(rawToken, ".")
			require.Len(t, parts, 3)
			require.Empty(t, parts[2])

			tk, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{JSONWebTokenAlgNone, jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512})
			require.NoError(t, err)
			require.Len(t, tk.Headers, 1)
			require.Equal(t, tc.expectedType, tk.Headers[0].ExtraHeaders[(JSONWebTokenHeaderType)])
		})
	}
}

func TestTokenUnsafeClaimsWithoutVerification(t *testing.T) {
	t.Run("ShouldKeepRawMembers", func(t *testing.T) {
		token := NewWithClaims(SigningMethodNone, MapClaims{"amount": json.RawMessage(`12345678901234567890.10`)})

		raw, err := token.CompactSignedString(UnsafeAllowNoneSignatureType)
		require.NoError(t, err)

		parsed, err := ParseCustom(raw, func(*Token) (any, error) { return UnsafeAllowNoneSignatureType, nil }, SigningMethodNone)
		require.NoError(t, err)

		var members map[string]json.RawMessage

		require.NoError(t, parsed.UnsafeClaimsWithoutVerification(&members))
		assert.Equal(t, `12345678901234567890.10`, string(members["amount"]))
	})

	t.Run("ShouldErrorWhenNotParsed", func(t *testing.T) {
		var members map[string]json.RawMessage

		assert.EqualError(t, (&Token{}).UnsafeClaimsWithoutVerification(&members), "the token was not parsed")
		assert.EqualError(t, (*Token)(nil).UnsafeClaimsWithoutVerification(&members), "the token was not parsed")
	})
}

func TestJWTHeaders(t *testing.T) {
	testCases := []struct {
		name         string
		jwtHeaders   map[string]any
		expectedType string
	}{
		{
			name:         "ShouldSetJWTAsHeaderTypWhenNotSpecified",
			jwtHeaders:   map[string]any{},
			expectedType: JSONWebTokenTypeJWT,
		},
		{
			name:         "ShouldUseExplicitHeaderTyp",
			jwtHeaders:   map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
			expectedType: JSONWebTokenTypeAccessToken,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rawToken := makeSampleTokenWithCustomHeaders(nil, jose.RS256, tc.jwtHeaders, gen.MustRSAKey())
			tk, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512})
			require.NoError(t, err)
			require.Len(t, tk.Headers, 1)
			require.Equal(t, "RS256", tk.Headers[0].Algorithm)
			require.Equal(t, tc.expectedType, tk.Headers[0].ExtraHeaders[(JSONWebTokenHeaderType)])
		})
	}
}

//nolint:gocyclo
func TestParser_Parse(t *testing.T) {
	var (
		defaultES256PrivateKey = gen.MustES256Key()
		defaultSigningKey      = parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
		publicECDSAKey         = func(*Token) (any, error) { return &defaultES256PrivateKey.PublicKey, nil }
		noneKey                = func(*Token) (any, error) { return UnsafeAllowNoneSignatureType, nil }
		randomKey              = func(*Token) (any, error) {
			k := mustRSAKey(t, 2048)

			return &k.PublicKey, nil
		}
	)

	type expected struct {
		errors  uint32
		keyFunc Keyfunc
		valid   bool
		claims  MapClaims
	}

	type generate struct {
		claims     MapClaims
		signingKey any
		method     jose.SignatureAlgorithm
	}

	type given struct {
		name        string
		tokenString string
		generate    *generate
	}

	var jwtTestData = []struct {
		expected
		given
	}{
		{
			given: given{
				name:        "ShouldPassBasic",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   true,
				errors:  0,
			},
		},
		{
			given: given{
				name: "ShouldFailExpired",
				generate: &generate{
					claims: MapClaims{"foo": "bar", "exp": time.Now().Unix() - 100},
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar", "exp": time.Now().Unix() - 100},
				valid:   false,
				errors:  ValidationErrorExpired,
			},
		},
		{
			given: given{
				name: "ShouldFailNotYetValid",
				generate: &generate{
					claims: MapClaims{"foo": "bar", "nbf": time.Now().Unix() + 100},
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar", "nbf": time.Now().Unix() + 100},
				valid:   false,
				errors:  ValidationErrorNotValidYet,
			},
		},
		{
			given: given{
				name: "ShouldFailExpiredAndNotYetValid",
				generate: &generate{
					claims: MapClaims{"foo": "bar", "nbf": time.Now().Unix() + 100, "exp": time.Now().Unix() - 100},
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar", "nbf": time.Now().Unix() + 100, "exp": time.Now().Unix() - 100},
				valid:   false,
				errors:  ValidationErrorNotValidYet | ValidationErrorExpired,
			},
		},
		{
			given: given{
				name:        "ShouldFailInvalidSignature",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.EhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name:        "ShouldFailNilKeyFunc",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: nilKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorUnverifiable,
			},
		},
		{
			given: given{
				name:        "ShouldFailEmptyKey",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: emptyKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name:        "ShouldFailErroringKeyFunc",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
				generate: &generate{
					claims: MapClaims{"foo": "bar"},
				},
			},
			expected: expected{
				keyFunc: errorKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorUnverifiable,
			},
		},
		{
			given: given{
				name: "ShouldPassValidSigningMethod",
				generate: &generate{
					claims: MapClaims{"foo": "bar"},
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   true,
				errors:  0,
			},
		},
		{
			given: given{
				name:        "ShouldFailMalformedToken",
				tokenString: "foo_invalid_token",
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims(nil),
				valid:   false,
				errors:  ValidationErrorMalformed,
			},
		},
		{
			given: given{
				name:        "ShouldFailValidFormatInvalidContent",
				tokenString: "foo.bar.baz",
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims(nil),
				valid:   false,
				errors:  ValidationErrorMalformed,
			},
		},
		{
			given: given{
				name:        "ShouldFailWrongKeyExpectedECDSAGotRSA",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: publicECDSAKey,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name:        "ShouldFailRSAWithNoKey",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: emptyKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name:        "ShouldFailKeyDoesNotMatch",
				tokenString: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJmb28iOiJiYXIifQ.FhkiHkoESI_cG3NPigFrxEk9Z60_oXrOT2vGm9Pn6RDgYNovYORQmmA0zs1AoAOf09ly2Nx2YAg6ABqAYga1AcMFkJljwxTT5fYphTuqpWdy4BELeSYJx5Ty2gmr8e7RonuUztrdD5WfPqLKMm1Ozp_T6zALpRmwTIW0QPnaBXaQD90FplAg46Iy1UlDKr-Eupy0i5SLch5Q-p2ZpaL_5fnTIUDlxC3pWhJTyx_71qDI-mAA_5lE_VdroOeflG56sSmDxopPEG3bFlSu1eowyBfxtu0_CuVd-M42RU75Zc4Gsj6uV77MBtbMrf4_7M_NUTSgoIF3fRqxrj0NzihIBg",
			},
			expected: expected{
				keyFunc: randomKey,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name: "ShouldFailUsedBeforeIssued",
				generate: &generate{
					claims: MapClaims{"foo": "bar", ClaimIssuedAt: time.Now().Unix() + 500},
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar", ClaimIssuedAt: time.Now().Unix() + 500},
				valid:   false,
				errors:  ValidationErrorIssuedAt,
			},
		},
		{
			given: given{
				name: "ShouldPassValidECDSASigningMethod",
				generate: &generate{
					claims:     MapClaims{"foo": "bar"},
					signingKey: defaultES256PrivateKey,
					method:     jose.ES256,
				},
			},
			expected: expected{
				keyFunc: publicECDSAKey,
				claims:  MapClaims{"foo": "bar"},
				valid:   true,
				errors:  0,
			},
		},
		{
			given: given{
				name: "ShouldPassValidNONESigningMethod",
				generate: &generate{
					claims:     MapClaims{"foo": "bar"},
					signingKey: UnsafeAllowNoneSignatureType,
					method:     SigningMethodNone,
				},
			},
			expected: expected{
				keyFunc: noneKey,
				claims:  MapClaims{"foo": "bar"},
				valid:   true,
				errors:  0,
			},
		},
		{
			given: given{
				name: "ShouldFailExpectedRS256GotNONE",
				generate: &generate{
					claims:     MapClaims{"foo": "bar"},
					signingKey: UnsafeAllowNoneSignatureType,
					method:     SigningMethodNone,
				},
			},
			expected: expected{
				keyFunc: defaultKeyFunc,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
		{
			given: given{
				name: "ShouldFailExpectedECDSAGotNONE",
				generate: &generate{
					claims:     MapClaims{"foo": "bar"},
					signingKey: UnsafeAllowNoneSignatureType,
					method:     SigningMethodNone,
				},
			},
			expected: expected{
				keyFunc: publicECDSAKey,
				claims:  MapClaims{"foo": "bar"},
				valid:   false,
				errors:  ValidationErrorSignatureInvalid,
			},
		},
	}

	for _, data := range jwtTestData {
		t.Run(data.name, func(t *testing.T) {
			if data.generate != nil {
				signingKey := data.generate.signingKey
				method := data.generate.method

				if signingKey == nil {
					signingKey = defaultSigningKey
					method = jose.RS256
				}

				data.tokenString = makeSampleToken(data.generate.claims, method, signingKey)
			}

			var (
				token *Token
				err   error
			)

			token, err = ParseWithClaims(data.tokenString, MapClaims{}, data.keyFunc)
			assert.EqualValues(t, data.claims, token.Claims.ToMapClaims())

			if data.valid && err != nil {
				t.Errorf("[%v] Error while verifying token: %T:%v", data.name, err, err)
			}

			if !data.valid && err == nil {
				t.Errorf("[%v] Invalid token passed validation", data.name)
			}

			if (err == nil && !token.IsSignatureValid()) || (err != nil && token.IsSignatureValid()) {
				t.Errorf("[%v] Inconsistent behavior between returned error and token.Valid", data.name)
			}

			if data.errors != 0 {
				if err == nil {
					t.Errorf("[%v] Expecting error.  Didn't get one.", data.name)
				} else {
					ve := err.(*ValidationError)
					if e := ve.Errors; e != data.errors {
						t.Errorf("[%v] Errors don't match expectation.  %v != %v", data.name, e, data.errors)
					}

					if err.Error() == errKeyLoading.Error() && ve.Inner != errKeyLoading {
						t.Errorf("[%v] Inner error does not match expectation.  %v != %v", data.name, ve.Inner, errKeyLoading)
					}
				}
			}
		})
	}
}

func TestParse(t *testing.T) {
	signingKey := parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
	pubKey := parseRSAPublicKeyFromPEM(defaultPubKeyPEM)
	keyFunc := func(*Token) (any, error) { return pubKey, nil }

	t.Run("ShouldParseValidToken", func(t *testing.T) {
		raw := makeSampleToken(MapClaims{"foo": "bar"}, jose.RS256, signingKey)

		token, err := Parse(raw, keyFunc)
		require.NoError(t, err)
		require.NotNil(t, token)
		assert.True(t, token.IsSignatureValid())
	})

	t.Run("ShouldErrorOnInvalidToken", func(t *testing.T) {
		_, err := Parse("not-a-jwt", keyFunc)
		require.Error(t, err)
	})
}

func TestParseCustom(t *testing.T) {
	signingKey := parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
	pubKey := parseRSAPublicKeyFromPEM(defaultPubKeyPEM)
	keyFunc := func(*Token) (any, error) { return pubKey, nil }

	t.Run("ShouldParseWithRS256Restricted", func(t *testing.T) {
		raw := makeSampleToken(MapClaims{"foo": "bar"}, jose.RS256, signingKey)

		token, err := ParseCustom(raw, keyFunc, jose.RS256)
		require.NoError(t, err)
		assert.True(t, token.IsSignatureValid())
	})

	t.Run("ShouldErrorWhenAlgNotAllowed", func(t *testing.T) {
		raw := makeSampleToken(MapClaims{"foo": "bar"}, jose.RS256, signingKey)

		_, err := ParseCustom(raw, keyFunc, jose.ES256)
		require.Error(t, err)
	})
}

func TestParseCustomWithClaims_KeyFuncValidationErrorWrapping(t *testing.T) {
	signingKey := parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
	raw := makeSampleToken(MapClaims{"foo": "bar"}, jose.RS256, signingKey)

	wantedVE := &ValidationError{Errors: ValidationErrorUnverifiable, text: "wrapped"}
	keyFunc := func(*Token) (any, error) { return nil, wantedVE }

	_, err := ParseWithClaims(raw, MapClaims{}, keyFunc)
	require.Error(t, err)

	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	assert.Equal(t, "wrapped", ve.text)
}

func TestParseCustomWithClaims_NilKeyFromKeyFunc(t *testing.T) {
	signingKey := parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
	raw := makeSampleToken(MapClaims{"foo": "bar"}, jose.RS256, signingKey)

	keyFunc := func(*Token) (any, error) { return nil, nil }

	_, err := ParseWithClaims(raw, MapClaims{}, keyFunc)
	require.Error(t, err)

	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	assert.Equal(t, ValidationErrorSignatureInvalid, ve.Errors)
}

func TestParseCustomWithClaims_NilClaims(t *testing.T) {
	key := gen.MustES256Key()

	testCases := []struct {
		name     string
		have     MapClaims
		expected MapClaims
		err      string
	}{
		{
			name: "ShouldFailExpired",
			have: MapClaims{ClaimIssuer: "https://as.example.com", ClaimExpirationTime: int64(1)},
			err:  "Token is expired",
		},
		{
			name:     "ShouldReturnClaims",
			have:     MapClaims{ClaimIssuer: "https://as.example.com"},
			expected: MapClaims{ClaimIssuer: "https://as.example.com"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := NewWithClaims(jose.ES256, tc.have).CompactSignedString(key)
			require.NoError(t, err)

			token, err := ParseCustomWithClaims(compact, nil, func(*Token) (any, error) { return key.Public(), nil }, jose.ES256)

			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, token.Claims)
		})
	}

	t.Run("ShouldUnmarshalIntoNilClaims", func(t *testing.T) {
		var actual MapClaims

		require.NoError(t, json.Unmarshal([]byte(`{"iss":"https://as.example.com"}`), &actual))
		assert.Equal(t, MapClaims{ClaimIssuer: "https://as.example.com"}, actual)
	})
}

func TestToken_IsJWTProfileAccessToken(t *testing.T) {
	testCases := []struct {
		name     string
		token    *Token
		expected bool
	}{
		{
			name:     "ShouldReturnFalseWhenTypIsMissing",
			token:    &Token{Header: map[string]any{}},
			expected: false,
		},
		{
			name: "ShouldReturnTrueWhenTypIsAccessToken",
			token: &Token{
				Header: map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
			},
			expected: true,
		},
		{
			name: "ShouldReturnFalseWhenTypIsJWT",
			token: &Token{
				Header: map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeJWT},
			},
			expected: false,
		},
		{
			name: "ShouldReturnFalseWithJWEContentTypeAccessToken",
			token: &Token{
				Header:    map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
				HeaderJWE: map[string]any{JSONWebTokenHeaderContentType: JSONWebTokenTypeAccessToken},
			},
			expected: false,
		},
		{
			name: "ShouldReturnFalseWithJWEContentTypeMissing",
			token: &Token{
				Header:    map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
				HeaderJWE: map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeJWT},
			},
			expected: false,
		},
		{
			name: "ShouldReturnTrueWithJWEContentTypeJWT",
			token: &Token{
				Header:    map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
				HeaderJWE: map[string]any{JSONWebTokenHeaderContentType: JSONWebTokenTypeJWT},
			},
			expected: true,
		},
		{
			name: "ShouldReturnFalseWhenJWEContentTypeIsNotAccessToken",
			token: &Token{
				Header:    map[string]any{JSONWebTokenHeaderType: JSONWebTokenTypeAccessToken},
				HeaderJWE: map[string]any{JSONWebTokenHeaderContentType: JSONWebTokenTypeJWTSecuredAuthorizationRequest},
			},
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.token.IsJWTProfileAccessToken())
		})
	}
}

func TestIsUnsafeNoneMagicConstant(t *testing.T) {
	t.Run("ShouldReturnTrueForRawConstant", func(t *testing.T) {
		assert.True(t, isUnsafeNoneMagicConstant(UnsafeAllowNoneSignatureType))
	})

	t.Run("ShouldReturnTrueForJWKWithConstant", func(t *testing.T) {
		jwk := jose.JSONWebKey{Key: UnsafeAllowNoneSignatureType}
		assert.True(t, isUnsafeNoneMagicConstant(jwk))
	})

	t.Run("ShouldReturnTrueForJWKPointerWithConstant", func(t *testing.T) {
		jwk := &jose.JSONWebKey{Key: UnsafeAllowNoneSignatureType}
		assert.True(t, isUnsafeNoneMagicConstant(jwk))
	})

	t.Run("ShouldReturnFalseForJWKWithOtherKey", func(t *testing.T) {
		jwk := jose.JSONWebKey{Key: []byte("not-none")}
		assert.False(t, isUnsafeNoneMagicConstant(jwk))
	})

	t.Run("ShouldReturnFalseForNonJWKValue", func(t *testing.T) {
		assert.False(t, isUnsafeNoneMagicConstant("string"))
	})
}

func TestValidateTokenTypeValue(t *testing.T) {
	testCases := []struct {
		name     string
		raw      any
		values   []string
		expected bool
	}{
		{
			name:     "ShouldReturnFalseForNonString",
			raw:      123,
			values:   []string{JSONWebTokenTypeJWT},
			expected: false,
		},
		{
			name:     "ShouldMatchSameCase",
			raw:      "JWT",
			values:   []string{"JWT"},
			expected: true,
		},
		{
			name:     "ShouldMatchCaseInsensitive",
			raw:      "jwt",
			values:   []string{"JWT"},
			expected: true,
		},
		{
			name:     "ShouldMatchApplicationPrefix",
			raw:      "application/jwt",
			values:   []string{"JWT"},
			expected: true,
		},
		{
			name:     "ShouldMatchApplicationPrefixInTheValues",
			raw:      "at+jwt",
			values:   []string{"application/at+jwt"},
			expected: true,
		},
		{
			name:     "ShouldMatchApplicationPrefixInBoth",
			raw:      "application/at+jwt",
			values:   []string{"Application/AT+JWT"},
			expected: true,
		},
		{
			name:     "ShouldReturnFalseForAnotherTopLevelType",
			raw:      "text/at+jwt",
			values:   []string{"at+jwt"},
			expected: false,
		},
		{
			name:     "ShouldReturnFalseOnNoMatch",
			raw:      "other",
			values:   []string{"JWT"},
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, validateTokenTypeValue(tc.raw, tc.values...))
		})
	}
}

func TestToken_AssignJWE(t *testing.T) {
	t.Run("ShouldNotAlterTokenWhenJWENil", func(t *testing.T) {
		token := &Token{HeaderJWE: map[string]any{"existing": "value"}}
		token.AssignJWE(nil)
		assert.Equal(t, map[string]any{"existing": "value"}, token.HeaderJWE)
	})

	t.Run("ShouldPopulateFieldsFromJWEHeader", func(t *testing.T) {
		jwe := &jose.JSONWebEncryption{
			Header: jose.Header{
				Algorithm: string(jose.RSA_OAEP_256),
				KeyID:     "enc-kid",
				ExtraHeaders: map[jose.HeaderKey]any{
					JSONWebTokenHeaderEncryptionAlgorithm:  string(jose.A128CBC_HS256),
					JSONWebTokenHeaderCompressionAlgorithm: string(jose.DEFLATE),
					"custom":                               "value",
				},
			},
		}

		token := &Token{}
		token.AssignJWE(jwe)

		assert.Equal(t, "enc-kid", token.EncryptionKeyID)
		assert.Equal(t, jose.RSA_OAEP_256, token.KeyAlgorithm)
		assert.Equal(t, jose.A128CBC_HS256, token.ContentEncryption)
		assert.Equal(t, jose.DEFLATE, token.CompressionAlgorithm)
		assert.Equal(t, "value", token.HeaderJWE["custom"])
		assert.Equal(t, "enc-kid", token.HeaderJWE[JSONWebTokenHeaderKeyIdentifier])
	})
}

func TestToken_CompactSignedString_ErrorPaths(t *testing.T) {
	t.Run("ShouldErrorOnInvalidKeyForSigner", func(t *testing.T) {
		token := NewWithClaims(jose.RS256, MapClaims{"foo": "bar"})
		_, err := token.CompactSignedString("not-a-real-key")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error signing jwt")
	})

	t.Run("ShouldProduceUnsignedTokenForNoneMagicConstant", func(t *testing.T) {
		token := NewWithClaims(SigningMethodNone, MapClaims{"foo": "bar"})
		out, err := token.CompactSignedString(UnsafeAllowNoneSignatureType)
		require.NoError(t, err)
		assert.True(t, strings.HasSuffix(out, "."))
	})
}

func TestToken_CompactSigned_ReturnsSignature(t *testing.T) {
	signingKey := parseRSAPrivateKeyFromPEM(defaultPrivateKeyPEM)
	token := NewWithClaims(jose.RS256, MapClaims{"foo": "bar"})

	raw, sig, err := token.CompactSigned(signingKey)
	require.NoError(t, err)
	assert.NotEmpty(t, raw)
	assert.NotEmpty(t, sig)

	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	assert.Equal(t, parts[2], sig)
}

func TestToken_CompactSigned_PropagatesError(t *testing.T) {
	token := NewWithClaims(jose.RS256, MapClaims{"foo": "bar"})
	_, _, err := token.CompactSigned("not-a-real-key")
	require.Error(t, err)
}

func TestToken_CompactEncrypted_PropagatesSigningError(t *testing.T) {
	token := NewWithClaims(jose.RS256, MapClaims{"foo": "bar"})
	_, _, err := token.CompactEncrypted("not-a-real-key", nil)
	require.Error(t, err)
}

func makeSampleToken(c MapClaims, m jose.SignatureAlgorithm, key any) string {
	token := NewWithClaims(m, c)

	s, e := token.CompactSignedString(key)
	if e != nil {
		panic(e.Error())
	}

	return s
}

func makeSampleTokenWithCustomHeaders(c MapClaims, m jose.SignatureAlgorithm, headers map[string]any, key any) string {
	token := NewWithClaims(m, c)
	token.Header = headers

	s, e := token.CompactSignedString(key)
	if e != nil {
		panic(e.Error())
	}

	return s
}

func parseRSAPublicKeyFromPEM(key []byte) *rsa.PublicKey {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		panic("not possible to decode")
	}

	var parsedKey any
	if parsedKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			parsedKey = cert.PublicKey
		} else {
			panic(err)
		}
	}

	var (
		pkey *rsa.PublicKey
		ok   bool
	)
	if pkey, ok = parsedKey.(*rsa.PublicKey); !ok {
		panic("not an *rsa.PublicKey")
	}

	return pkey
}

func parseRSAPrivateKeyFromPEM(key []byte) *rsa.PrivateKey {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		panic("unable to decode")
	}

	var parsedKey any
	if parsedKey, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		if parsedKey, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			panic(err)
		}
	}

	var (
		pkey *rsa.PrivateKey
		ok   bool
	)
	if pkey, ok = parsedKey.(*rsa.PrivateKey); !ok {
		panic("not an rsa private key")
	}

	return pkey
}
