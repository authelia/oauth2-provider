// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDefaultStrategyWrapsIssuerKeyFailures(t *testing.T) {
	lookup := &JWKLookupError{Description: "no such key"}

	testCases := []struct {
		name    string
		have    error
		wrapped bool
	}{
		{"ShouldWrapAnErrorWhichIsNotALookup", errors.New("key store unreachable"), true},
		{"ShouldNotWrapALookup", lookup, false},
		{"ShouldWrapAServiceUnavailableStatusWrappingALookup", &testIssuerStatusError{status: http.StatusServiceUnavailable, err: lookup}, true},
		{"ShouldWrapATooManyRequestsStatusWrappingALookup", &testIssuerStatusError{status: http.StatusTooManyRequests, err: lookup}, true},
		{"ShouldNotWrapABadRequestStatusWrappingALookup", &testIssuerStatusError{status: http.StatusBadRequest, err: lookup}, false},
		{"ShouldWrapAStatusWhichDoesNotWrapALookup", &testIssuerStatusError{status: http.StatusBadRequest, err: errors.New("rejected")}, true},
	}

	issuers := []struct {
		name string
		new  func(err error) Issuer
	}{
		{"Issuer", func(err error) Issuer { return &testFailingIssuer{err: err} }},
		{"IssuerVerificationJWKProvider", func(err error) Issuer {
			return &testFailingVerificationIssuer{testFailingIssuer: testFailingIssuer{err: errors.New("not the provider")}, err: err}
		}},
	}

	for _, issuer := range issuers {
		for _, tc := range testCases {
			t.Run(issuer.name+"/"+tc.name, func(t *testing.T) {
				strategy := &DefaultStrategy{Issuer: issuer.new(tc.have)}

				_, err := strategy.issuerVerificationJWK(t.Context(), "kid", "RS256", JSONWebTokenUseSignature)

				require.Error(t, err)

				source, ok := errors.AsType[*IssuerKeyError](err)

				assert.Equal(t, tc.wrapped, ok)

				if tc.wrapped {
					assert.Same(t, tc.have, source.Err)
					assert.Equal(t, tc.have.Error(), err.Error())
				} else {
					assert.Same(t, tc.have, err)
				}
			})
		}
	}

	t.Run("ShouldNotWrapWithoutAnIssuer", func(t *testing.T) {
		_, err := (&DefaultStrategy{}).issuerVerificationJWK(t.Context(), "kid", "RS256", JSONWebTokenUseSignature)

		require.Error(t, err)

		_, ok := errors.AsType[*IssuerKeyError](err)

		assert.False(t, ok)
	})
}

func TestDefaultStrategyWithoutAnIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: &jose.JSONWebKey{Key: key, KeyID: "x"}},
		(&jose.SignerOptions{}).WithType(JSONWebTokenTypeJWT),
	)
	require.NoError(t, err)

	signed, err := signer.Sign([]byte(`{"sub":"peter"}`))
	require.NoError(t, err)

	jws, err := signed.CompactSerialize()
	require.NoError(t, err)

	encrypter, err := jose.NewEncrypter(
		jose.A128GCM,
		jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &key.PublicKey, KeyID: "x"},
		(&jose.EncrypterOptions{}).WithContentType(JSONWebTokenTypeJWT).WithType(JSONWebTokenTypeJWT),
	)
	require.NoError(t, err)

	encrypted, err := encrypter.Encrypt([]byte(jws))
	require.NoError(t, err)

	jwe, err := encrypted.CompactSerialize()
	require.NoError(t, err)

	strategy := &DefaultStrategy{}

	t.Run("ShouldFailToDecryptAJWE", func(t *testing.T) {
		_, _, _, err := strategy.Decrypt(t.Context(), jwe)

		var validation *ValidationError

		require.ErrorAs(t, err, &validation)
		assert.Equal(t, ValidationErrorUnverifiable, validation.Errors)
	})

	t.Run("ShouldFailToDecodeAJWE", func(t *testing.T) {
		_, err := strategy.Decode(t.Context(), jwe)

		var validation *ValidationError

		require.ErrorAs(t, err, &validation)
		assert.Equal(t, ValidationErrorUnverifiable, validation.Errors)
	})

	t.Run("ShouldFailToDecodeAJWS", func(t *testing.T) {
		_, err := strategy.Decode(t.Context(), jws)

		var validation *ValidationError

		require.ErrorAs(t, err, &validation)
		assert.Equal(t, ValidationErrorUnverifiable, validation.Errors)
	})

	t.Run("ShouldFailToEncode", func(t *testing.T) {
		_, _, err := strategy.Encode(t.Context(), MapClaims{"sub": "peter"})

		assert.ErrorContains(t, err, "no issuer is configured")
	})
}

type testIssuerStatusError struct {
	status int
	err    error
}

func (e *testIssuerStatusError) Error() string {
	return e.err.Error()
}

func (e *testIssuerStatusError) Unwrap() error {
	return e.err
}

func (e *testIssuerStatusError) StatusCode() int {
	return e.status
}

type testFailingIssuer struct {
	Issuer

	err error
}

func (i *testFailingIssuer) GetIssuerStrictJWK(_ context.Context, _, _, _ string) (*jose.JSONWebKey, error) {
	return nil, i.err
}

type testFailingVerificationIssuer struct {
	testFailingIssuer

	err error
}

func (i *testFailingVerificationIssuer) GetIssuerVerificationJWK(_ context.Context, _, _, _ string) (*jose.JSONWebKey, error) {
	return nil, i.err
}
