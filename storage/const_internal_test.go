// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"time"

	"authelia.com/provider/jose"
)

var testFederationTime = time.Date(2026, time.December, 13, 12, 0, 0, 0, time.UTC)

var testFederationKey = func() (key jose.JSONWebKey) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: testFederationTime, NotAfter: testFederationTime.Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		panic(err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	thumbprint, sum := sha1.Sum(der), sha256.Sum256(der)

	return jose.JSONWebKey{Key: private.Public(), KeyID: "rp", Algorithm: "ES256", Use: "sig", Certificates: []*x509.Certificate{certificate}, CertificateThumbprintSHA1: thumbprint[:], CertificateThumbprintSHA256: sum[:]}
}()
