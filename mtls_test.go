// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestX509CertificateSHA256Thumbprint(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})

	sum := sha256.Sum256(cert.Raw)

	assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), X509CertificateSHA256Thumbprint(cert))
	assert.Len(t, X509CertificateSHA256Thumbprint(cert), 43)
	assert.Empty(t, X509CertificateSHA256Thumbprint(nil))
}

func TestParseClientCertificateHeader(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "leaf"}})
	issuer := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "issuer"}, SerialNumber: 2})

	testCases := []struct {
		name  string
		value string
		err   string
	}{
		{name: "ShouldParseTraefikV3BareBase64DER", value: encodeTraefikV3(cert)},
		{name: "ShouldParseTraefikV2EscapedPEM", value: encodeEscapedPEM(cert)},
		{name: "ShouldParseNginxEscapedPEM", value: encodeEscapedPEM(cert)},
		{name: "ShouldParsePlainPEM", value: encodePEM(cert)},
		{name: "ShouldParsePEMWithoutLineBreaks", value: "-----BEGIN CERTIFICATE-----" + encodeTraefikV3(cert) + "-----END CERTIFICATE-----"},
		{name: "ShouldParseBase64URLAlphabet", value: base64.RawURLEncoding.EncodeToString(cert.Raw)},
		{name: "ShouldTakeTheLeafOfACommaSeparatedChain", value: encodeTraefikV3(cert) + "," + encodeTraefikV3(issuer)},
		{name: "ShouldTakeTheLeafOfAConcatenatedPEMChain", value: encodePEM(cert) + encodePEM(issuer)},
		{name: "ShouldParseRFC9440ByteSequence", value: ":" + encodeTraefikV3(cert) + ":"},
		{name: "ShouldParseRFC9440ByteSequenceWithoutPadding", value: ":" + base64.RawStdEncoding.EncodeToString(cert.Raw) + ":"},
		{name: "ShouldParseRFC9440ByteSequenceWithParameters", value: ":" + encodeTraefikV3(cert) + ":;a=1"},
		{name: "ShouldParseCaddyBase64DER", value: encodeTraefikV3(cert)},
		{name: "ShouldTakeTheLeafOfHAProxyConcatenatedDER", value: base64.StdEncoding.EncodeToString(append(append([]byte{}, cert.Raw...), issuer.Raw...))},
		{name: "ShouldParseEnvoyXFCCCert", value: `By=spiffe://proxy;Hash=` + xfccHash(cert) + `;Cert="` + encodeEscapedPEM(cert) + `";Subject="CN=leaf,O=Example"`},
		{name: "ShouldParseEnvoyXFCCCertAndChain", value: `By=spiffe://proxy;Hash=` + xfccHash(cert) + `;Cert="` + encodeEscapedPEM(cert) + `";Chain="` + url.PathEscape(encodePEM(cert)+encodePEM(issuer)) + `"`},
		{name: "ShouldParseEnvoyXFCCChainOnly", value: `Hash=` + xfccHash(cert) + `;Chain="` + url.PathEscape(encodePEM(cert)+encodePEM(issuer)) + `"`},
		{name: "ShouldParseEnvoyXFCCQuotedValuesWithSeparators", value: `By="spiffe://proxy/a,b;c=d";Hash=` + xfccHash(cert) + `;Subject="CN=\"x\",O=y";Cert="` + encodeEscapedPEM(cert) + `"`},
		{name: "ShouldTakeTheFirstEnvoyXFCCElement", value: `Hash=` + xfccHash(cert) + `;Cert="` + encodeEscapedPEM(cert) + `",By=spiffe://proxy;Hash=` + xfccHash(issuer) + `;Cert="` + encodeEscapedPEM(issuer) + `"`},
		{name: "ShouldParseEnvoyXFCCJSON", value: encodeXFCCJSON(cert, nil)},
		{name: "ShouldParseEnvoyXFCCJSONChainOnly", value: encodeXFCCJSON(nil, []*x509.Certificate{cert, issuer})},
		{name: "ShouldParseRFC9440ByteSequenceWithEveryParameterType", value: ":" + encodeTraefikV3(cert) + `:;a=1;b="x,y\"z";c=?1;d=to/k:en;e=:AA==:;f=-1.5;g`},
		{name: "ShouldErrorOnEmptyValue", value: "", err: "the client certificate header was empty"},
		{name: "ShouldErrorOnRFC9440ListBehindAParameter", value: ":" + encodeTraefikV3(cert) + ":;x, :" + encodeTraefikV3(issuer) + ":", err: "the client certificate header was not a single structured field Byte Sequence"},
		{name: "ShouldErrorOnRFC9440MalformedParameterKey", value: ":" + encodeTraefikV3(cert) + ":;Bad", err: "the client certificate header contained a malformed structured field parameter"},
		{name: "ShouldErrorOnRFC9440UnterminatedParameterString", value: ":" + encodeTraefikV3(cert) + `:;a="x`, err: "the client certificate header contained a malformed structured field parameter value"},
		{name: "ShouldErrorOnRFC9440MalformedParameterNumber", value: ":" + encodeTraefikV3(cert) + ":;a=1.", err: "the client certificate header contained a malformed structured field parameter value"},
		{name: "ShouldErrorOnRFC9440TrailingData", value: ":" + encodeTraefikV3(cert) + `:;a="x" garbage`, err: "the client certificate header was not a single structured field Byte Sequence"},
		{name: "ShouldErrorOnRFC9440CharacterOutsideTheBase64Alphabet", value: ":" + encodeTraefikV3(cert)[:8] + " " + encodeTraefikV3(cert)[8:] + ":", err: "the client certificate header could not be decoded"},
		{name: "ShouldErrorOnEnvoyXFCCWithoutHash", value: `By=spiffe://proxy;Cert="` + encodeEscapedPEM(cert) + `"`, err: "the client certificate header did not include the forwarded client certificate hash"},
		{name: "ShouldErrorOnEnvoyXFCCWithTwoHashes", value: `Hash=` + xfccHash(cert) + `;Cert="` + encodeEscapedPEM(cert) + `";Hash=` + xfccHash(cert), err: "the client certificate header contained more than one forwarded client certificate hash"},
		{name: "ShouldErrorOnEnvoyXFCCCertificateInjectedThroughAURISAN", value: `By=spiffe://proxy;Hash=` + xfccHash(issuer) + `;Chain="` + url.PathEscape(encodePEM(issuer)) + `";Subject="CN=issuer";URI=spiffe://a;Cert="` + encodeEscapedPEM(cert) + `"`, err: "the client certificate header contained a forwarded client certificate that does not match the forwarded client certificate hash"},
		{name: "ShouldErrorOnEnvoyXFCCJSONHashMismatch", value: strings.Replace(encodeXFCCJSON(cert, nil), xfccHash(cert), xfccHash(issuer), 1), err: "the client certificate header contained a forwarded client certificate that does not match the forwarded client certificate hash"},
		{name: "ShouldErrorOnRFC9440List", value: ":" + encodeTraefikV3(cert) + ":, :" + encodeTraefikV3(issuer) + ":", err: "the client certificate header was not a single structured field Byte Sequence"},
		{name: "ShouldErrorOnUnterminatedRFC9440ByteSequence", value: ":" + encodeTraefikV3(cert), err: "the client certificate header was not a structured field Byte Sequence"},
		{name: "ShouldErrorOnEnvoyXFCCWithoutCertificate", value: `By=spiffe://proxy;Hash=` + xfccHash(cert) + `;Subject="CN=leaf"`, err: "the client certificate header did not include the forwarded client certificate or chain"},
		{name: "ShouldErrorOnEnvoyXFCCWithTwoCertificates", value: `Cert="` + encodeEscapedPEM(cert) + `";Cert="` + encodeEscapedPEM(issuer) + `"`, err: "the client certificate header contained more than one forwarded client certificate"},
		{name: "ShouldErrorOnEnvoyXFCCMalformedPair", value: `Hash=` + xfccHash(cert) + `;Cert`, err: "the client certificate header contained a forwarded client certificate element that is not a key value pair"},
		{name: "ShouldErrorOnMalformedEnvoyXFCCJSON", value: `[{"cert":1}]`, err: "the client certificate header could not be decoded as forwarded client certificate details"},
		{name: "ShouldErrorOnEmptyEnvoyXFCCJSON", value: `[]`, err: "the client certificate header did not contain any forwarded client certificate details"},
		{name: "ShouldErrorOnPEMThatIsNotACertificate", value: "-----BEGIN PRIVATE KEY-----" + encodeTraefikV3(cert) + "-----END PRIVATE KEY-----", err: "the client certificate header contained a PEM document that is not a certificate"},
		{name: "ShouldErrorOnPEMWithoutEndBoundary", value: "-----BEGIN CERTIFICATE-----" + encodeTraefikV3(cert), err: "the client certificate header contained a PEM document without an end boundary"},
		{name: "ShouldErrorOnAMalformedEndBoundaryBeforeAnotherDocument", value: "-----BEGIN CERTIFICATE-----" + encodeTraefikV3(cert) + "-----END CERTIFICATE-----BEGIN CERTIFICATE-----" + encodeTraefikV3(issuer) + "-----END CERTIFICATE-----", err: "the client certificate header contained data outside a PEM document"},
		{name: "ShouldErrorOnAMismatchedEndBoundaryLabel", value: "-----BEGIN CERTIFICATE-----" + encodeTraefikV3(cert) + "-----END PRIVATE KEY-----", err: "the client certificate header contained a PEM document without an end boundary"},
		{name: "ShouldErrorOnAnEndBoundaryDelimiterOnTheNextLine", value: "-----BEGIN CERTIFICATE-----\n" + encodeTraefikV3(cert) + "\n-----END CERTIFICATE\n-----\n", err: "the client certificate header contained a PEM document without an end boundary"},
		{name: "ShouldErrorOnABeginBoundaryDelimiterOnTheNextLine", value: "-----BEGIN CERTIFICATE\n-----\n" + encodeTraefikV3(cert) + "\n-----END CERTIFICATE-----\n", err: "the client certificate header contained a PEM document that is not a certificate"},
		{name: "ShouldErrorOnABoundaryWithoutTheLabelSeparator", value: "-----BEGINCERTIFICATE-----" + encodeTraefikV3(cert) + "-----END CERTIFICATE-----", err: "the client certificate header contained a PEM document that is not a certificate"},
		{name: "ShouldErrorOnDataAfterAPEMDocument", value: encodePEM(cert) + "junk", err: "the client certificate header contained data outside a PEM document"},
		{name: "ShouldErrorOnACorruptChainEntry", value: encodeTraefikV3(cert) + ",!!!", err: "the client certificate header could not be decoded"},
		{name: "ShouldErrorOnUndecodableValue", value: "!!!not base64!!!", err: "the client certificate header could not be decoded"},
		{name: "ShouldErrorOnNonCertificateDER", value: base64.StdEncoding.EncodeToString([]byte("definitely not a certificate")), err: "the client certificate header did not contain a valid X.509 certificate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ParseClientCertificateHeader(tc.value)

			if tc.err != "" {
				assert.Nil(t, actual)
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, actual)
			assert.Equal(t, cert.Raw, actual.Raw)
		})
	}
}

func TestClientCertificateFromRequest(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "leaf"}})
	other := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "other"}, SerialNumber: 2})

	const header = "X-Forwarded-Tls-Client-Cert"

	newRequest := func(peer *x509.Certificate, headerName, headerValue string) *http.Request {
		r := &http.Request{Header: http.Header{}}

		if peer != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
		}

		if headerName != "" {
			r.Header.Set(headerName, headerValue)
		}

		return r
	}

	t.Run("ShouldReturnThePeerCertificateWhenNoHeaderIsConfigured", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(cert, "", ""), "")

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})

	t.Run("ShouldPreferTheHeaderOverThePeerCertificate", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(other, header, encodeTraefikV3(cert)), header)

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})

	t.Run("ShouldIgnoreThePeerCertificateWhenAHeaderIsConfiguredButAbsent", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(other, "", ""), header)

		require.NoError(t, err)
		assert.Nil(t, actual)
	})

	t.Run("ShouldReadTheHeaderWhenThereIsNoPeerCertificate", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(nil, header, encodeTraefikV3(cert)), header)

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})

	t.Run("ShouldIgnoreTheHeaderWhenNoHeaderIsConfigured", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(nil, header, encodeTraefikV3(cert)), "")

		require.NoError(t, err)
		assert.Nil(t, actual)
	})

	t.Run("ShouldReturnNothingWhenNoCertificateIsPresented", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(nil, "", ""), header)

		require.NoError(t, err)
		assert.Nil(t, actual)
	})

	t.Run("ShouldReturnNothingForANilRequest", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(nil, header)

		require.NoError(t, err)
		assert.Nil(t, actual)
	})

	t.Run("ShouldErrorOnAMalformedHeader", func(t *testing.T) {
		actual, err := ClientCertificateFromRequest(newRequest(nil, header, "!!!"), header)

		assert.Nil(t, actual)
		assert.ErrorContains(t, err, "the client certificate header could not be decoded")
	})

	t.Run("ShouldRejectMoreThanOneHeaderValue", func(t *testing.T) {
		r := newRequest(nil, header, encodeTraefikV3(other))
		r.Header.Add(header, encodeTraefikV3(cert))

		actual, err := ClientCertificateFromRequest(r, header)

		assert.Nil(t, actual)
		assert.EqualError(t, err, "the client certificate header was present more than once")
	})

	t.Run("ShouldIgnoreAnEmptyPeerCertificateSlice", func(t *testing.T) {
		r := &http.Request{Header: http.Header{}, TLS: &tls.ConnectionState{}}
		r.Header.Set(header, encodeTraefikV3(cert))

		actual, err := ClientCertificateFromRequest(r, header)

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})
}

func TestClientCertificateChainVerified(t *testing.T) {
	root, rootKey := gen.MustCertificateAndKey(gen.CertificateOptions{Subject: pkix.Name{CommonName: "root"}, IsCA: true})
	intermediate, intermediateKey := gen.MustCertificateAndKey(gen.CertificateOptions{Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, SerialNumber: 2, Issuer: root, IssuerKey: rootKey})
	leaf := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "leaf"}, SerialNumber: 3, Issuer: intermediate, IssuerKey: intermediateKey})
	selfSigned := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "leaf"}, SerialNumber: 4})
	otherRoot := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "other"}, IsCA: true, SerialNumber: 5})

	const (
		header      = "X-Forwarded-Tls-Client-Cert"
		chainHeader = "Client-Cert-Chain"
	)

	pool := func(certs ...*x509.Certificate) *x509.CertPool {
		p := x509.NewCertPool()

		for _, c := range certs {
			p.AddCert(c)
		}

		return p
	}

	forwarded := func(values map[string][]string) func() *http.Request {
		return func() *http.Request {
			r := &http.Request{Header: http.Header{}, TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{otherRoot}, VerifiedChains: [][]*x509.Certificate{{otherRoot}}}}

			for name, vs := range values {
				for _, v := range vs {
					r.Header.Add(name, v)
				}
			}

			return r
		}
	}

	direct := func(verified bool, peers ...*x509.Certificate) func() *http.Request {
		return func() *http.Request {
			r := &http.Request{Header: http.Header{}, TLS: &tls.ConnectionState{PeerCertificates: peers}}

			if verified {
				r.TLS.VerifiedChains = [][]*x509.Certificate{peers}
			}

			return r
		}
	}

	testCases := []struct {
		name     string
		config   *Config
		request  func() *http.Request
		expected bool
	}{
		{
			name:     "ShouldVerifyAChainForwardedInTheCertificateHeader",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request:  forwarded(map[string][]string{header: {encodeTraefikV3(leaf) + "," + encodeTraefikV3(intermediate)}}),
			expected: true,
		},
		{
			name:     "ShouldVerifyALeafWithConfiguredIntermediates",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request:  forwarded(map[string][]string{header: {encodeEscapedPEM(leaf)}}),
			expected: true,
		},
		{
			name:     "ShouldVerifyARFC9440ChainHeader",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateChainHeader: chainHeader, MTLSClientCertificateRoots: pool(root)},
			request:  forwarded(map[string][]string{header: {":" + encodeTraefikV3(leaf) + ":"}, chainHeader: {":" + encodeTraefikV3(intermediate) + ":, :" + encodeTraefikV3(root) + ":"}}),
			expected: true,
		},
		{
			name:     "ShouldVerifyARFC9440ChainHeaderSplitAcrossFieldLines",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateChainHeader: chainHeader, MTLSClientCertificateRoots: pool(root)},
			request:  forwarded(map[string][]string{header: {":" + encodeTraefikV3(leaf) + ":"}, chainHeader: {":" + encodeTraefikV3(otherRoot) + ":", ":" + encodeTraefikV3(intermediate) + ":"}}),
			expected: true,
		},
		{
			name:     "ShouldVerifyAnHAProxyConcatenatedDERChainHeader",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateChainHeader: chainHeader, MTLSClientCertificateRoots: pool(root)},
			request:  forwarded(map[string][]string{header: {encodeTraefikV3(leaf)}, chainHeader: {base64.StdEncoding.EncodeToString(append(append([]byte{}, intermediate.Raw...), root.Raw...))}}),
			expected: true,
		},
		{
			name:     "ShouldVerifyAnEnvoyXFCCChain",
			config:   &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request:  forwarded(map[string][]string{header: {`By=spiffe://proxy;Hash=` + xfccHash(leaf) + `;Cert="` + encodeEscapedPEM(leaf) + `";Chain="` + url.PathEscape(encodePEM(leaf)+encodePEM(intermediate)) + `"`}}),
			expected: true,
		},
		{
			name:    "ShouldRejectAForwardedChainWithoutConfiguredRoots",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateIntermediates: pool(intermediate)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(leaf) + "," + encodeTraefikV3(intermediate) + "," + encodeTraefikV3(root)}}),
		},
		{
			name:    "ShouldRejectALeafWithoutIntermediates",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(leaf)}}),
		},
		{
			name:    "ShouldRejectASelfSignedCertificate",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(selfSigned)}}),
		},
		{
			name:    "ShouldNotTrustAForwardedRoot",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(otherRoot)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(leaf) + "," + encodeTraefikV3(intermediate) + "," + encodeTraefikV3(root)}}),
		},
		{
			name:    "ShouldNotUseTheChainHeaderWhenNotConfigured",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: forwarded(map[string][]string{header: {":" + encodeTraefikV3(leaf) + ":"}, chainHeader: {":" + encodeTraefikV3(intermediate) + ":"}}),
		},
		{
			name:    "ShouldRejectAMalformedChainHeader",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateChainHeader: chainHeader, MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(leaf)}, chainHeader: {"!!!"}}),
		},
		{
			name:    "ShouldRejectAMalformedForwardedCertificate",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: forwarded(map[string][]string{header: {"not-a-certificate"}}),
		},
		{
			name:    "ShouldRejectAnEmptyRFC9440ByteSequence",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: forwarded(map[string][]string{header: {"::"}}),
		},
		{
			name:    "ShouldRejectMoreThanOneForwardedCertificate",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request: forwarded(map[string][]string{header: {encodeTraefikV3(leaf), encodeTraefikV3(leaf)}}),
		},
		{
			name:    "ShouldRejectAMissingForwardedCertificateDespiteAVerifiedProxyConnection",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: forwarded(nil),
		},
		{
			name:     "ShouldReportAPeerChainGoVerified",
			config:   &Config{},
			request:  direct(true, selfSigned),
			expected: true,
		},
		{
			name:    "ShouldRejectAnUnverifiedPeerChainWithoutConfiguredRoots",
			config:  &Config{MTLSClientCertificateIntermediates: pool(intermediate)},
			request: direct(false, leaf),
		},
		{
			name:     "ShouldVerifyAnUnverifiedPeerChainAgainstTheConfiguredRoots",
			config:   &Config{MTLSClientCertificateRoots: pool(root)},
			request:  direct(false, leaf, intermediate),
			expected: true,
		},
		{
			name:     "ShouldVerifyAnUnverifiedPeerLeafWithConfiguredIntermediates",
			config:   &Config{MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request:  direct(false, leaf),
			expected: true,
		},
		{
			name:    "ShouldRejectAnUnverifiedSelfSignedPeer",
			config:  &Config{MTLSClientCertificateRoots: pool(root), MTLSClientCertificateIntermediates: pool(intermediate)},
			request: direct(false, selfSigned),
		},
		{
			name:    "ShouldRejectAConnectionWithoutAPeerCertificate",
			config:  &Config{MTLSClientCertificateRoots: pool(root)},
			request: direct(false),
		},
		{
			name:    "ShouldRejectANilRequest",
			config:  &Config{MTLSClientCertificateHeader: header, MTLSClientCertificateRoots: pool(root)},
			request: func() *http.Request { return nil },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ClientCertificateChainVerified(context.TODO(), tc.config, tc.request()))
		})
	}

	t.Run("ShouldRejectANilConfig", func(t *testing.T) {
		assert.False(t, ClientCertificateChainVerified(context.TODO(), nil, direct(true, leaf)()))
	})
}

func TestVerifyClientCertificateChainLimits(t *testing.T) {
	root, rootKey := gen.MustCertificateAndKey(gen.CertificateOptions{Subject: pkix.Name{CommonName: "root"}, IsCA: true})
	intermediate, intermediateKey := gen.MustCertificateAndKey(gen.CertificateOptions{Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, SerialNumber: 2, Issuer: root, IssuerKey: rootKey})
	leaf := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "leaf"}, SerialNumber: 3, Issuer: intermediate, IssuerKey: intermediateKey})

	roots := x509.NewCertPool()
	roots.AddCert(root)

	t.Run("ShouldVerifyWithinTheLimits", func(t *testing.T) {
		presented := make([]*x509.Certificate, maxPresentedIntermediates)

		for i := range presented {
			presented[i] = intermediate
		}

		assert.NoError(t, verifyClientCertificateChain(leaf, presented, roots, nil))
	})

	t.Run("ShouldRejectTooManyIntermediates", func(t *testing.T) {
		presented := make([]*x509.Certificate, maxPresentedIntermediates+1)

		for i := range presented {
			presented[i] = intermediate
		}

		assert.EqualError(t, verifyClientCertificateChain(leaf, presented, roots, nil), "the client certificate was presented with 11 intermediate certificates which exceeds the maximum of 10")
	})

	t.Run("ShouldRejectAnOversizedRSAIntermediate", func(t *testing.T) {
		oversized := &x509.Certificate{PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), maxPresentedRSAKeyBits), E: 65537}}

		assert.EqualError(t, verifyClientCertificateChain(leaf, []*x509.Certificate{intermediate, oversized}, roots, nil), "the client certificate was presented with an intermediate certificate whose RSA key exceeds 8192 bits")
	})

	t.Run("ShouldRejectWithoutRoots", func(t *testing.T) {
		assert.EqualError(t, verifyClientCertificateChain(leaf, []*x509.Certificate{intermediate}, nil, nil), "no trust anchors are configured to validate the client certificate chain against")
	})

	t.Run("ShouldReportTheValidationFailure", func(t *testing.T) {
		assert.ErrorContains(t, verifyClientCertificateChain(leaf, nil, roots, nil), "the client certificate chain could not be validated")
	})
}

func TestParseClientCertificateChainHeader(t *testing.T) {
	root := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "root"}, IsCA: true})
	intermediate := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, SerialNumber: 2})

	testCases := []struct {
		name   string
		values []string
		err    string
	}{
		{name: "ShouldParseARFC9440List", values: []string{":" + encodeTraefikV3(intermediate) + ":, :" + encodeTraefikV3(root) + ":"}},
		{name: "ShouldParseARFC9440ListSplitAcrossFieldLines", values: []string{":" + encodeTraefikV3(intermediate) + ":", "", ":" + encodeTraefikV3(root) + ":"}},
		{name: "ShouldParseConcatenatedDER", values: []string{base64.StdEncoding.EncodeToString(append(append([]byte{}, intermediate.Raw...), root.Raw...))}},
		{name: "ShouldParseConcatenatedPEM", values: []string{encodeEscapedPEM(intermediate) + encodeEscapedPEM(root)}},
		{name: "ShouldErrorOnAMalformedEndBoundaryBeforeAnotherDocument", values: []string{"-----BEGIN CERTIFICATE-----" + encodeTraefikV3(intermediate) + "-----END CERTIFICATE-----BEGIN CERTIFICATE-----" + encodeTraefikV3(root) + "-----END CERTIFICATE-----"}, err: "the client certificate chain header contained data outside a PEM document"},
		{name: "ShouldParseARFC9440ListWithParameters", values: []string{":" + encodeTraefikV3(intermediate) + ":;a=1;b=\"x,y\"\t,\t:" + encodeTraefikV3(root) + ":"}},
		{name: "ShouldErrorOnATrailingComma", values: []string{":" + encodeTraefikV3(intermediate) + ":, :" + encodeTraefikV3(root) + ":,"}, err: "the client certificate chain header was not a structured field List of Byte Sequences"},
		{name: "ShouldErrorOnAMixedList", values: []string{":" + encodeTraefikV3(intermediate) + ":, " + encodeTraefikV3(root)}, err: "the client certificate chain header was not a structured field Byte Sequence"},
		{name: "ShouldErrorOnAnEmptyByteSequence", values: []string{"::"}, err: "the client certificate chain header was empty"},
		{name: "ShouldErrorOnAnUndecodableValue", values: []string{":!!!:"}, err: "the client certificate chain header could not be decoded"},
		{name: "ShouldErrorOnNonCertificateDER", values: []string{base64.StdEncoding.EncodeToString([]byte("not a certificate"))}, err: "the client certificate chain header did not contain a valid X.509 certificate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ParseClientCertificateChainHeader(tc.values)

			if tc.err != "" {
				assert.Nil(t, actual)
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.Len(t, actual, 2)
			assert.Equal(t, intermediate.Raw, actual[0].Raw)
			assert.Equal(t, root.Raw, actual[1].Raw)
		})
	}

	t.Run("ShouldReturnNothingWithoutValues", func(t *testing.T) {
		actual, err := ParseClientCertificateChainHeader(nil)

		require.NoError(t, err)
		assert.Empty(t, actual)
	})
}

func TestParseClientCertificateHeaderEmptyByteSequence(t *testing.T) {
	actual, err := ParseClientCertificateHeader("::")

	require.NoError(t, err)
	assert.Nil(t, actual)
}

func TestValidateClientCertificateBinding(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})
	other := gen.MustCertificate(gen.CertificateOptions{SerialNumber: 2})

	newRequest := func(peer *x509.Certificate) *http.Request {
		r := &http.Request{Header: http.Header{}}

		if peer != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
		}

		return r
	}

	t.Run("ShouldAcceptTheBoundCertificate", func(t *testing.T) {
		actual, err := ValidateClientCertificateBinding(newRequest(cert), "", X509CertificateSHA256Thumbprint(cert))

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})

	t.Run("ShouldRejectADifferentCertificate", func(t *testing.T) {
		actual, err := ValidateClientCertificateBinding(newRequest(other), "", X509CertificateSHA256Thumbprint(cert))

		assert.Nil(t, actual)
		assert.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("ShouldRejectNoCertificate", func(t *testing.T) {
		actual, err := ValidateClientCertificateBinding(newRequest(nil), "", X509CertificateSHA256Thumbprint(cert))

		assert.Nil(t, actual)
		assert.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("ShouldRejectAnEmptyBinding", func(t *testing.T) {
		actual, err := ValidateClientCertificateBinding(newRequest(cert), "", "")

		assert.Nil(t, actual)
		assert.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("ShouldReadTheConfiguredHeader", func(t *testing.T) {
		r := &http.Request{Header: http.Header{}}
		r.Header.Set("X-Forwarded-Tls-Client-Cert", encodeTraefikV3(cert))

		actual, err := ValidateClientCertificateBinding(r, "X-Forwarded-Tls-Client-Cert", X509CertificateSHA256Thumbprint(cert))

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)
	})

	t.Run("ShouldRejectAMalformedConfiguredHeader", func(t *testing.T) {
		r := &http.Request{Header: http.Header{}}
		r.Header.Set("X-Forwarded-Tls-Client-Cert", "not-a-certificate")

		actual, err := ValidateClientCertificateBinding(r, "X-Forwarded-Tls-Client-Cert", X509CertificateSHA256Thumbprint(cert))

		assert.Nil(t, actual)
		assert.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("ShouldPairWithTheIntrospectionAccessor", func(t *testing.T) {
		claims := map[string]any{jwt.ClaimConfirmation: map[string]any{jwt.ClaimConfirmationX509SHA256Thumbprint: X509CertificateSHA256Thumbprint(cert)}}

		actual, err := ValidateClientCertificateBinding(newRequest(cert), "", GetMTLSConfirmationX509SHA256Thumbprint(claims))

		require.NoError(t, err)
		assert.Equal(t, cert.Raw, actual.Raw)
	})
}

func TestParseClientCertificateHeaderPreservesPlus(t *testing.T) {
	for i := int64(1); i < 40; i++ {
		cert := gen.MustCertificate(gen.CertificateOptions{SerialNumber: i})

		encoded := encodeTraefikV3(cert)
		if !containsPlus(encoded) {
			continue
		}

		actual, err := ParseClientCertificateHeader("%20" + encoded)

		require.NoError(t, err)
		require.NotNil(t, actual)
		assert.Equal(t, cert.Raw, actual.Raw)

		return
	}

	t.Skip("no certificate in the sample encoded with a '+'")
}

func containsPlus(v string) bool {
	for _, r := range v {
		if r == '+' {
			return true
		}
	}

	return false
}

func encodeTraefikV3(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}

func encodePEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func encodeEscapedPEM(cert *x509.Certificate) string {
	return url.PathEscape(encodePEM(cert))
}

func encodeXFCCJSON(cert *x509.Certificate, chain []*x509.Certificate) string {
	element := map[string]any{"by": []string{"spiffe://proxy"}}

	switch {
	case cert != nil:
		element["hash"] = xfccHash(cert)
	case len(chain) != 0:
		element["hash"] = xfccHash(chain[0])
	}

	if cert != nil {
		element["cert"] = encodePEM(cert)
	}

	if len(chain) != 0 {
		pems := make([]string, len(chain))

		for i, c := range chain {
			pems[i] = encodePEM(c)
		}

		element["chain"] = pems
	}

	value, err := json.Marshal([]any{element})
	if err != nil {
		panic(err)
	}

	return string(value)
}

func xfccHash(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)

	return hex.EncodeToString(sum[:])
}
