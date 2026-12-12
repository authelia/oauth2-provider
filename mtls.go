// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"authelia.com/provider/oauth2/x/errorsx"
)

// X509CertificateSHA256Thumbprint returns the RFC 8705 Section 3.1 'x5t#S256' confirmation value for cert, being the
// base64url encoding without padding of the SHA-256 digest over the DER encoding of the certificate. It returns an
// empty string when cert is nil, so callers can treat 'no certificate' and 'no binding' identically.
func X509CertificateSHA256Thumbprint(cert *x509.Certificate) (x5t string) {
	if cert == nil {
		return ""
	}

	sum := sha256.Sum256(cert.Raw)

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

const (
	// maxPresentedIntermediates bounds the certificates a client or proxy can present for chain building.
	maxPresentedIntermediates = 10

	// maxPresentedRSAKeyBits bounds the RSA keys of presented certificates, matching the limit crypto/tls applies to
	// handshake certificates, as Go's x509 package applies none and verification cost grows with the modulus.
	maxPresentedRSAKeyBits = 8192
)

// ClientCertificateFromRequest returns the X.509 certificate the client authenticated with, or nil when it presented
// none. It is the single point at which RFC 8705 obtains a certificate.
//
// When header is not empty the certificate comes only from that header, as forwarded by a TLS terminating reverse
// proxy (see RFC 8705 Section 6.5), and r.TLS is ignored because its peer certificate belongs to the proxy. Otherwise
// it comes only from r.TLS. A header present on more than one field line is an error.
//
// The header is trusted as authored by the proxy, and this package does not authenticate it. Establishing that trust
// is the responsibility of the application: it MUST only accept the header from the trusted proxy, and it MUST remove
// the header named by GetMTLSClientCertificateHeader, and the one named by GetMTLSClientCertificateChainHeader, from
// every request that did not arrive through that proxy. The proxy in turn MUST overwrite or remove both headers on
// every request it forwards, including those whose client presented no certificate: Traefik's 'passTLSClientCert' for
// example sets its header only when a certificate was presented and otherwise forwards a client supplied one, and
// Envoy must use 'SANITIZE_SET' rather than an appending 'forward_client_cert_details' mode at the edge.
//
// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.4
// See: https://www.rfc-editor.org/rfc/rfc9440#section-3
func ClientCertificateFromRequest(r *http.Request, header string) (cert *x509.Certificate, err error) {
	if r == nil {
		return nil, nil
	}

	if header != "" {
		cert, _, err = forwardedClientCertificate(r, header)

		return cert, err
	}

	if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
		return r.TLS.PeerCertificates[0], nil
	}

	return nil, nil
}

// ClientCertificateChainVerified reports whether the certificate ClientCertificateFromRequest returns has a validated
// chain. RFC 8705 Section 2.1 requires a validated chain for the 'tls_client_auth' method; Section 2.2's
// 'self_signed_tls_client_auth' matches a registered key directly and does not.
//
// A forwarded certificate is validated here against GetMTLSClientCertificateRoots, using as intermediates those from
// GetMTLSClientCertificateIntermediates and any the proxy forwarded, either after the leaf in the certificate header or
// in GetMTLSClientCertificateChainHeader. Forwarded intermediates are never trusted on their own, as several proxies
// forward the chain the client sent rather than the one they validated. Without configured roots a forwarded
// certificate is never reported verified. The trust requirements of ClientCertificateFromRequest apply to both
// headers.
//
// On a direct connection a chain Go validated against the listener's ClientCAs is accepted. Otherwise, as with a
// listener configured RequestClientCert or RequireAnyClientCert, the peer certificates are validated against the
// configured roots in the same way.
//
// At most 10 presented intermediates and RSA keys of at most 8192 bits are accepted for chain building.
//
// See: https://www.rfc-editor.org/rfc/rfc8705#section-2.1
// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.3
func ClientCertificateChainVerified(ctx context.Context, config MTLSConfigProvider, r *http.Request) (verified bool) {
	if r == nil || config == nil {
		return false
	}

	cert, verify, err := clientCertificateFromRequest(ctx, config, r)

	return err == nil && cert != nil && verify() == nil
}

// clientCertificateFromRequest returns the certificate ClientCertificateFromRequest does, with a function that
// validates its chain on demand, so the cost of validation is only paid by the methods that require it.
func clientCertificateFromRequest(ctx context.Context, config MTLSConfigProvider, r *http.Request) (cert *x509.Certificate, verify func() error, err error) {
	roots, intermediates := config.GetMTLSClientCertificateRoots(ctx), config.GetMTLSClientCertificateIntermediates(ctx)

	if header := config.GetMTLSClientCertificateHeader(ctx); header != "" {
		var chain []*x509.Certificate

		if cert, chain, err = forwardedClientCertificate(r, header); err != nil || cert == nil {
			return nil, nil, err
		}

		chainHeader := config.GetMTLSClientCertificateChainHeader(ctx)

		return cert, func() error {
			if chainHeader != "" {
				extra, e := ParseClientCertificateChainHeader(r.Header.Values(chainHeader))
				if e != nil {
					return e
				}

				chain = append(chain, extra...)
			}

			return verifyClientCertificateChain(cert, chain, roots, intermediates)
		}, nil
	}

	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, nil, nil
	}

	peers := r.TLS.PeerCertificates

	return peers[0], func() error {
		if len(r.TLS.VerifiedChains) != 0 {
			return nil
		}

		return verifyClientCertificateChain(peers[0], peers[1:], roots, intermediates)
	}, nil
}

func forwardedClientCertificate(r *http.Request, header string) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	values := r.Header.Values(header)

	switch {
	case len(values) > 1:
		return nil, nil, errors.New("the client certificate header was present more than once")
	case len(values) == 0 || values[0] == "":
		return nil, nil, nil
	}

	return parseClientCertificateHeader(values[0])
}

func verifyClientCertificateChain(leaf *x509.Certificate, presented []*x509.Certificate, roots, intermediates *x509.CertPool) (err error) {
	if roots == nil {
		return errors.New("no trust anchors are configured to validate the client certificate chain against")
	}

	if len(presented) > maxPresentedIntermediates {
		return fmt.Errorf("the client certificate was presented with %d intermediate certificates which exceeds the maximum of %d", len(presented), maxPresentedIntermediates)
	}

	pool := x509.NewCertPool()

	if intermediates != nil {
		pool = intermediates.Clone()
	}

	for _, cert := range presented {
		if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > maxPresentedRSAKeyBits {
			return fmt.Errorf("the client certificate was presented with an intermediate certificate whose RSA key exceeds %d bits", maxPresentedRSAKeyBits)
		}

		pool.AddCert(cert)
	}

	if _, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: pool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("the client certificate chain could not be validated: %w", err)
	}

	return nil
}

// ValidateClientCertificateBinding performs the RFC 8705 Section 3 resource server check for a certificate-bound
// access token, returning the certificate the connection was authenticated with. It is the single entry point for
// that check.
//
// boundX5T is the 'cnf' member 'x5t#S256' obtained by introspecting the access token (see
// GetMTLSConfirmationX509SHA256Thumbprint) and must not be empty; header is the trusted proxy header name passed to
// ClientCertificateFromRequest. Every failure returns an error wrapping ErrInvalidToken.
func ValidateClientCertificateBinding(r *http.Request, header, boundX5T string) (cert *x509.Certificate, err error) {
	if boundX5T == "" {
		return nil, errorsx.WithStack(ErrInvalidToken.WithHint("The access token is not bound to a client certificate."))
	}

	if cert, err = ClientCertificateFromRequest(r, header); err != nil {
		return nil, errorsx.WithStack(ErrInvalidToken.WithHint("The client certificate could not be read.").WithWrap(err).WithDebugError(err))
	}

	if cert == nil {
		return nil, errorsx.WithStack(ErrInvalidToken.WithHint("The access token is bound to a client certificate but the request was not made over a mutually authenticated TLS connection."))
	}

	if subtle.ConstantTimeCompare([]byte(boundX5T), []byte(X509CertificateSHA256Thumbprint(cert))) != 1 {
		return nil, errorsx.WithStack(ErrInvalidToken.WithHint("The client certificate does not match the certificate the access token is bound to."))
	}

	return cert, nil
}

// MTLSBoundSession is implemented by sessions that can be bound to a mutual-TLS client certificate per RFC 8705
// Section 3. The binding is the base64url SHA-256 thumbprint of the certificate's DER encoding, the same value used
// for 'x5t#S256' in the 'cnf' claim.
//
// Both accessors are required. The setter is what RestoreConfirmation uses to recover the binding from a stateless
// token, whose own claims are the only record of what it is bound to; a session implementing only the getter reports
// such a token as unbound.
type MTLSBoundSession interface {
	// SetClientCertificateSHA256Thumbprint records the certificate thumbprint (x5t#S256) the token is bound to.
	SetClientCertificateSHA256Thumbprint(x5t string)

	// GetClientCertificateSHA256Thumbprint returns the bound certificate thumbprint, or an empty string when the
	// session is not certificate bound.
	GetClientCertificateSHA256Thumbprint() (x5t string)
}
