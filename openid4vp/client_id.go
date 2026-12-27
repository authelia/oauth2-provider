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

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

// ClientIDPrefix is a Client Identifier Prefix. OpenID4VP 1.0 Section 5.9.
type ClientIDPrefix string

const (
	// PrefixX509Hash identifies the Verifier by the SHA-256 hash of its leaf certificate. It is the default, and the
	// prefix HAIP 1.0 Section 5 requires for signed requests. OpenID4VP 1.0 Section 5.9.3.
	PrefixX509Hash ClientIDPrefix = "x509_hash"

	// PrefixX509SANDNS identifies the Verifier by a dNSName Subject Alternative Name of its leaf certificate. OpenID4VP
	// 1.0 Section 5.9.3.
	PrefixX509SANDNS ClientIDPrefix = "x509_san_dns"

	// PrefixRedirectURI identifies the Verifier by its Response URI. Requests with this prefix are never signed.
	// OpenID4VP 1.0 Section 5.9.3.
	PrefixRedirectURI ClientIDPrefix = "redirect_uri"

	// PrefixOpenIDFederation identifies the Verifier by its OpenID Federation 1.0 Entity Identifier. The Wallet takes
	// the Verifier metadata from the Trust Chain and ignores client_metadata. OpenID4VP 1.0 Section 5.9.3.
	PrefixOpenIDFederation ClientIDPrefix = "openid_federation"
)

// ClientIdentityProvider supplies the identity the Verifier presents to the Wallet. It is called for every request
// built, so the application can rotate the key and certificates without restarting.
type ClientIdentityProvider interface {
	GetVerifierIdentity(ctx context.Context) (identity *ClientIdentity, err error)
}

// ResponseDecryptionKeyProvider supplies the private keys which decrypt the responses to requests made with
// PrefixOpenIDFederation. The Wallet ignores client_metadata under that prefix and encrypts to a key of the jwks of the
// Verifier metadata of the Trust Chain, so no key is generated per transaction. Implement it on the
// ClientIdentityProvider of Config.Identity; it is required for an encrypted response mode with that prefix. Each key
// is a private key whose KeyID is the kid given, whose Use is empty or enc and whose Algorithm is empty or ECDH-ES, and
// must stay available for at least Config.TransactionLifespan after it leaves the published metadata. An unknown kid
// returns (nil, nil), which refuses the response. An error is an infrastructure failure: the response is answered with
// 500 and the transaction is not consumed. OpenID4VP 1.0 Section 5.9.3 and Section 8.3.
type ResponseDecryptionKeyProvider interface {
	GetResponseDecryptionKey(ctx context.Context, kid string) (key *jose.JSONWebKey, err error)
}

// ClientIdentity is the Verifier's Client Identifier Prefix with the key and certificates which back it.
type ClientIdentity struct {
	// Prefix is the Client Identifier Prefix: PrefixX509Hash, PrefixX509SANDNS, PrefixRedirectURI or
	// PrefixOpenIDFederation.
	Prefix ClientIDPrefix

	// Key is the private key which signs the Request Object, matching the public key of the leaf certificate. Its
	// Algorithm is the signing algorithm and must be one of Config.RequestObjectSigningAlgs; its KeyID, when set, is
	// sent as kid. It is unused, and may be nil, only for PrefixRedirectURI. With PrefixOpenIDFederation it has no
	// certificate, and its KeyID is required and names the key in the jwks of the Verifier metadata of the Trust Chain.
	Key *jose.JSONWebKey

	// Chain is the certificate chain sent in the x5c header, leaf first, without the trust anchor (HAIP 1.0 Section 5).
	Chain []*x509.Certificate

	// DNSName is the Client Identifier with PrefixX509SANDNS. It must equal a dNSName Subject Alternative Name of the
	// leaf certificate and the host of the Response URI exactly, so give all three in lower case.
	DNSName string

	// EntityID is the OpenID Federation 1.0 Entity Identifier of the Verifier, the Client Identifier with
	// PrefixOpenIDFederation. OpenID4VP 1.0 Section 5.9.3.
	EntityID string

	// TrustChain is the optional Trust Chain sent in the trust_chain header of the Request Object with
	// PrefixOpenIDFederation: the Entity Statements from the Entity Configuration of EntityID to a Trust Anchor the
	// Wallet is expected to trust, with at most 10 Intermediate Entities. OpenID4VP 1.0 Section 5.9.3, OpenID Federation
	// 1.0 Section 4.3.
	TrustChain []string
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
		// ASVS v5.0.0-11.4.3: a hash used for data authentication must be collision resistant with at least 256 bits of
		// output, which SHA-256 is.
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
	case PrefixOpenIDFederation:
		if err = federation.ValidateEntityIdentifier(i.EntityID); err != nil {
			return "", fmt.Errorf("%w: the entity identifier is invalid", ErrClientIdentity)
		}

		// OpenID4VP 1.0 Section 5.9.3.
		return string(i.Prefix) + clientIDSeparator + i.EntityID, nil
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
	case PrefixOpenIDFederation:
		return i.validateFederation(now)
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
	if err = i.validatePrivateKey(); err != nil {
		return err
	}

	public := i.Key.Public()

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

func (i *ClientIdentity) validatePrivateKey() (err error) {
	if i.Key == nil || !i.Key.Valid() || i.Key.IsPublic() {
		return fmt.Errorf("%w: the signing key is missing or not a private key", ErrClientIdentity)
	}

	if public := i.Key.Public(); !public.Valid() {
		return fmt.Errorf("%w: the signing key is not an asymmetric private key", ErrClientIdentity)
	}

	return nil
}

func (i *ClientIdentity) validateFederation(now time.Time) (err error) {
	if err = federation.ValidateEntityIdentifier(i.EntityID); err != nil {
		return fmt.Errorf("%w: the entity identifier is invalid", ErrClientIdentity)
	}

	if err = i.validatePrivateKey(); err != nil {
		return err
	}

	// OpenID Federation 1.0 Section 12.1.1.1.
	if i.Key.KeyID == "" {
		return fmt.Errorf("%w: the signing key has no key id", ErrClientIdentity)
	}

	return i.validateTrustChain(now)
}

// validateTrustChain checks the shape of the Trust Chain. The Wallet's Trust Anchors are unknown, so no signature is
// verified. OpenID Federation 1.0 Section 4.1 and Section 4.3.
func (i *ClientIdentity) validateTrustChain(now time.Time) (err error) {
	opts := &federation.Options{Clock: instant(now)}

	if len(i.TrustChain) > maxTrustChainStatements {
		return fmt.Errorf("%w: the trust chain has more entity statements than are permitted", ErrClientIdentity)
	}

	last := len(i.TrustChain) - 1

	var previous *federation.EntityStatement

	for index, compact := range i.TrustChain {
		statement, perr := federation.ParseEntityStatement(compact, federation.KindEntityStatement, opts)
		if perr != nil {
			return fmt.Errorf("%w: the trust chain has an invalid entity statement: %w", ErrClientIdentity, perr)
		}

		// OpenID Federation 1.0 Section 4: only the last statement of a chain of three or more may be the Entity
		// Configuration of the Trust Anchor.
		switch {
		case index == 0 && (!statement.IsEntityConfiguration() || statement.Subject != i.EntityID):
			return fmt.Errorf("%w: the trust chain does not begin with the entity configuration of the entity identifier", ErrClientIdentity)
		case index != 0 && statement.IsEntityConfiguration() && (index != last || last < 2):
			return fmt.Errorf("%w: the trust chain has an entity configuration which is not first or last", ErrClientIdentity)
		case index != 0 && previous.Issuer != statement.Subject:
			return fmt.Errorf("%w: the trust chain is not in order", ErrClientIdentity)
		}

		previous = statement
	}

	if trustChainIntermediates(last, previous.IsEntityConfiguration()) > maxTrustChainIntermediates {
		return fmt.Errorf("%w: the trust chain has more intermediate entities than are permitted", ErrClientIdentity)
	}

	return nil
}

// trustChainIntermediates returns the Intermediate Entities of a Trust Chain whose last index is last. OpenID
// Federation 1.0 Section 4: every statement after the first is a Subordinate Statement, except a trailing Trust Anchor
// Entity Configuration, and each Subordinate Statement but the last is issued by an Intermediate Entity.
func trustChainIntermediates(last int, lastIsConfiguration bool) (intermediates int) {
	issued := last
	if last >= 2 && lastIsConfiguration {
		issued = last - 1
	}

	return max(issued-1, 0)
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

	_, insecure := errors.AsType[x509.InsecureAlgorithmError](err)

	return err == nil || insecure || errors.Is(err, x509.ErrUnsupportedAlgorithm)
}

type instant time.Time

func (t instant) Now() time.Time {
	return time.Time(t)
}

func (t instant) NowUTC() time.Time {
	return time.Time(t).UTC()
}

func parseResponseURI(responseURI string) (parsed *url.URL, err error) {
	if parsed, err = url.Parse(responseURI); err != nil || !parsed.IsAbs() || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: the response uri is not an absolute url", ErrClientIdentity)
	}

	return parsed, nil
}

var (
	_ clock.Clock = instant{}
)
