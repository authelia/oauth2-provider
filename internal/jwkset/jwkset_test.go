// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwkset

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestUses(t *testing.T) {
	const (
		both  = "has a key without a 'use' which is a signing key and an encryption key"
		mixed = "has an encryption key and a key without a 'use'"
	)

	testCases := []struct {
		name string
		keys []testKey
		err  string
	}{
		{"ShouldAcceptNoKey", nil, ""},
		{"ShouldAcceptKeysWithoutALabel", []testKey{{}, {}}, ""},
		{"ShouldAcceptKeysWithAUse", []testKey{{use: "sig"}, {use: "enc"}, {use: "enc"}, {use: "other"}}, ""},
		{"ShouldAcceptASigningKeyBesideAKeyWithoutALabel", []testKey{{use: "sig"}, {}}, ""},
		{"ShouldAcceptOneEncryptionKeyByAlgorithm", []testKey{{alg: "ECDH-ES"}}, ""},
		{"ShouldAcceptOneEncryptionKeyByOperations", []testKey{{operations: []string{"unwrapKey"}}}, ""},
		{"ShouldAcceptOperationsBeforeTheAlgorithm", []testKey{{operations: []string{"verify"}, alg: "ECDH-ES"}, {}}, ""},
		{"ShouldAcceptAnEncryptionKeyWithoutAUseBesideAUseWhichIsNotKnown", []testKey{{alg: "dir"}, {use: "other"}}, ""},
		{"ShouldAcceptTwoEncryptionKeysOfWhichOneHasNoUse", []testKey{{use: "enc"}, {alg: "ECDH-ES"}}, ""},
		{"ShouldAcceptTwoEncryptionKeysWithoutAUse", []testKey{{alg: "ECDH-ES"}, {alg: "ECDH-ES"}}, ""},
		{"ShouldAcceptTwoEncryptionKeysByOperationsWithoutAUse", []testKey{{operations: []string{"deriveKey"}}, {operations: []string{"deriveBits"}}}, ""},
		{"ShouldRefuseAnEncryptionKeyWithoutAUseBesideAKeyWithoutALabel", []testKey{{alg: "ECDH-ES"}, {}}, mixed},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutALabel", []testKey{{use: "enc"}, {}}, mixed},
		{"ShouldRefuseAnEncryptionKeyByAlgorithmBesideAKeyWithoutALabel", []testKey{{alg: "RSA-OAEP-256"}, {}}, mixed},
		{"ShouldRefuseAnEncryptionKeyWithoutAUseBesideASigningKey", []testKey{{alg: "ECDH-ES"}, {use: "sig"}}, mixed},
		{"ShouldRefuseAKeyOfBothPurposes", []testKey{{operations: []string{"sign", "deriveBits"}}}, both},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				uses Uses
				err  error
			)

			for _, key := range tc.keys {
				if err = uses.Add(key.use, key.operations, key.alg); err != nil {
					break
				}
			}

			if err == nil {
				err = uses.Check()
			}

			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.err)
			}
		})
	}
}

func TestIsUsable(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name   string
		key    any
		usable bool
	}{
		{"ShouldAcceptAnECKey", private.Public(), true},
		{"ShouldAcceptTheSmallestRSAKey", testRSAKey(2048), true},
		{"ShouldAcceptTheLargestRSAKey", testRSAKey(16384), true},
		{"ShouldRefuseASmallerRSAKey", testRSAKey(2047), false},
		{"ShouldRefuseALargerRSAKey", testRSAKey(16385), false},
		{"ShouldRefuseAPrivateKey", private, false},
		{"ShouldRefuseAKeyWhichIsNotValid", &ecdsa.PublicKey{}, false},
		{"ShouldRefuseASymmetricKey", []byte("a-secret-of-thirty-two-characters"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.usable, IsUsable(&jose.JSONWebKey{Key: tc.key}))
		})
	}
}

type testKey struct {
	use        string
	operations []string
	alg        string
}

func testRSAKey(bits uint) (key *rsa.PublicKey) {
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)

	return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
}
