// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"authelia.com/provider/jose"
)

// ClientIDPrefix is a Client Identifier Prefix. OpenID4VP 1.0 Section 5.9.
type ClientIDPrefix string

// ClientIdentityProvider supplies the identity the Verifier presents to the Wallet. It is called for every request
// built, so the application can rotate the key and certificates without restarting.
type ClientIdentityProvider interface {
	GetVerifierIdentity(ctx context.Context) (identity *ClientIdentity, err error)
}

// ClientIdentity is the Verifier's Client Identifier Prefix with the key and certificates which back it.
type ClientIdentity struct {
	// Prefix is the Client Identifier Prefix: PrefixX509Hash, PrefixX509SANDNS or PrefixRedirectURI.
	Prefix ClientIDPrefix

	// Key is the private key which signs the Request Object, matching the public key of the leaf certificate. Its
	// Algorithm is the signing algorithm and must be one of Config.RequestObjectSigningAlgs; its KeyID, when set, is
	// sent as kid. It is unused, and may be nil, only for PrefixRedirectURI.
	Key *jose.JSONWebKey

	// Chain is the certificate chain sent in the x5c header, leaf first, without the trust anchor (HAIP 1.0 Section 5).
	Chain []*x509.Certificate

	// DNSName is the Client Identifier with PrefixX509SANDNS. It must equal a dNSName Subject Alternative Name of the
	// leaf certificate and the host of the Response URI exactly, so give all three in lower case.
	DNSName string
}

// ClientID returns the full Client Identifier, prefix included, for a request whose response is posted to
// responseURI. The full value is used everywhere the Client Identifier appears, including the audience of a Key
// Binding JWT (OpenID4VP 1.0 Section 5.9.1).
func (i *ClientIdentity) ClientID(responseURI string) (clientID string, err error) {
	if i == nil {
		return "", fmt.Errorf("%w: the client identity is missing", ErrClientIdentity)
	}

	switch i.Prefix {
	case PrefixX509Hash:
		var leaf *x509.Certificate

		if leaf, err = i.leaf(); err != nil {
			return "", err
		}

		// OpenID4VP 1.0 Section 5.9.3.
		digest := sha256.Sum256(leaf.Raw)

		return string(i.Prefix) + clientIDSeparator + base64.RawURLEncoding.EncodeToString(digest[:]), nil
	case PrefixX509SANDNS:
		return i.clientIDX509SANDNS(responseURI)
	case PrefixRedirectURI:
		if _, err = parseResponseURI(responseURI); err != nil {
			return "", err
		}

		// OpenID4VP 1.0 Section 5.9.3.
		return string(i.Prefix) + clientIDSeparator + responseURI, nil
	default:
		return "", fmt.Errorf("%w: the client identifier prefix is not supported", ErrClientIdentity)
	}
}

// Signed reports whether requests made with this identity are signed. Only PrefixRedirectURI is unsigned (OpenID4VP
// 1.0 Section 5.9.3).
func (i *ClientIdentity) Signed() bool {
	return i.Prefix != PrefixRedirectURI
}

func (i *ClientIdentity) clientIDX509SANDNS(responseURI string) (clientID string, err error) {
	var (
		leaf   *x509.Certificate
		parsed *url.URL
	)

	if leaf, err = i.leaf(); err != nil {
		return "", err
	}

	// OpenID4VP 1.0 Section 5.9.3.
	if i.DNSName == "" || !slices.Contains(leaf.DNSNames, i.DNSName) {
		return "", fmt.Errorf("%w: the dns name is not a subject alternative name of the leaf certificate", ErrClientIdentity)
	}

	if parsed, err = parseResponseURI(responseURI); err != nil {
		return "", err
	}

	// OpenID4VP 1.0 Section 5.9.3.
	if parsed.Hostname() != i.DNSName {
		return "", fmt.Errorf("%w: the response uri host does not match the dns name", ErrClientIdentity)
	}

	return string(i.Prefix) + clientIDSeparator + i.DNSName, nil
}

func (i *ClientIdentity) leaf() (leaf *x509.Certificate, err error) {
	if len(i.Chain) == 0 || i.Chain[0] == nil {
		return nil, fmt.Errorf("%w: the leaf certificate is missing", ErrClientIdentity)
	}

	return i.Chain[0], nil
}

// validate checks the identity for what a Wallet must refuse. The Verifier does not know the Wallet's trust anchors,
// so the chain is not validated beyond these checks.
func (i *ClientIdentity) validate(now time.Time) (err error) {
	if i == nil {
		return fmt.Errorf("%w: the client identity is missing", ErrClientIdentity)
	}

	switch i.Prefix {
	case PrefixRedirectURI:
		return nil
	case PrefixX509Hash, PrefixX509SANDNS:
		break
	default:
		return fmt.Errorf("%w: the client identifier prefix is not supported", ErrClientIdentity)
	}

	if err = i.validateKey(); err != nil {
		return err
	}

	return i.validateChain(now)
}

func (i *ClientIdentity) validateKey() (err error) {
	if i.Key == nil || !i.Key.Valid() || i.Key.IsPublic() {
		return fmt.Errorf("%w: the signing key is missing or not a private key", ErrClientIdentity)
	}

	public := i.Key.Public()

	if !public.Valid() {
		return fmt.Errorf("%w: the signing key is not an asymmetric private key", ErrClientIdentity)
	}

	leaf, err := i.leaf()
	if err != nil {
		return err
	}

	key, ok := public.Key.(interface{ Equal(x crypto.PublicKey) bool })

	// OpenID4VP 1.0 Section 5.9.3.
	if !ok || !key.Equal(leaf.PublicKey) {
		return fmt.Errorf("%w: the signing key does not match the leaf certificate", ErrClientIdentity)
	}

	return nil
}

func (i *ClientIdentity) validateChain(now time.Time) (err error) {
	for index, certificate := range i.Chain {
		if certificate == nil {
			return fmt.Errorf("%w: the certificate chain has a missing certificate", ErrClientIdentity)
		}

		// OpenID4VP 1.0 Section 5.9.3.
		if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return fmt.Errorf("%w: the certificate chain has a certificate outside its validity period", ErrClientIdentity)
		}

		// HAIP 1.0 Section 5.
		if isSelfSigned(certificate) {
			return fmt.Errorf("%w: the certificate chain has a self-signed certificate", ErrClientIdentity)
		}

		if index == 0 {
			continue
		}

		child := i.Chain[index-1]

		// HAIP 1.0 Section 5.
		if !bytes.Equal(child.RawIssuer, certificate.RawSubject) || child.CheckSignatureFrom(certificate) != nil {
			return fmt.Errorf("%w: the certificate chain is not in order", ErrClientIdentity)
		}
	}

	leaf := i.Chain[0]

	// RFC 5280 Section 4.2.1.3.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: the leaf certificate key usage does not permit digital signatures", ErrClientIdentity)
	}

	return nil
}

// isSelfSigned reports whether a self-issued certificate verifies under its own key. One whose signature algorithm
// cannot be checked counts as self-signed, the rule of x5c.Verify. HAIP 1.0 Section 5.
func isSelfSigned(certificate *x509.Certificate) bool {
	if !bytes.Equal(certificate.RawSubject, certificate.RawIssuer) {
		return false
	}

	err := certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature)

	var insecure x509.InsecureAlgorithmError

	return err == nil || errors.Is(err, x509.ErrUnsupportedAlgorithm) || errors.As(err, &insecure)
}

func parseResponseURI(responseURI string) (parsed *url.URL, err error) {
	if parsed, err = url.Parse(responseURI); err != nil || !parsed.IsAbs() || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: the response uri is not an absolute url", ErrClientIdentity)
	}

	return parsed, nil
}
