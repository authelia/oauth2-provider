// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ParseClientCertificateHeader decodes the client certificate a TLS terminating proxy forwarded, returning the leaf.
// It returns a nil certificate and no error for an empty RFC 9440 Byte Sequence, which is what a proxy wrapping an
// empty placeholder in colons sends when the client presented no certificate.
//
// No single encoding is prescribed, so every form the supported proxies emit is accepted:
//
//   - RFC 9440 'Client-Cert': a Byte Sequence ':<base64 DER>:'. HAProxy and Caddy can be configured to emit it.
//   - URL-escaped PEM: nginx '$ssl_client_escaped_cert'.
//   - Base64 DER: Caddy '{http.request.tls.client.certificate_der_base64}', HAProxy '%[ssl_c_der,base64]', and
//     Traefik 'passTLSClientCert', which strips the PEM armor and comma separates the certificates the client sent.
//   - Envoy 'x-forwarded-client-cert', text or JSON. The first element is used, which is the one the edge proxy set
//     when it sanitizes the header. The leaf is its 'Cert' or else the first certificate of its 'Chain', and must
//     match its 'Hash'.
//
// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.2
func ParseClientCertificateHeader(value string) (cert *x509.Certificate, err error) {
	cert, _, err = parseClientCertificateHeader(value)

	return cert, err
}

// ParseClientCertificateChainHeader decodes the intermediate certificates a TLS terminating proxy forwarded in a header
// separate from the leaf. Each value is an RFC 9440 'Client-Cert-Chain' List of Byte Sequences, which may be split
// across field lines, concatenated PEM, optionally URL-escaped, or comma separated base64 DER, each of which may hold
// concatenated certificates as HAProxy '%[ssl_c_chain_der,base64]' does. Envoy's 'x-forwarded-client-cert' carries
// its chain itself and is not accepted here.
//
// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.3
func ParseClientCertificateChainHeader(values []string) (chain []*x509.Certificate, err error) {
	var certs []*x509.Certificate

	for _, value := range values {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}

		if certs, err = parseCertificateList(value); err != nil {
			return nil, fmt.Errorf("the client certificate chain header %w", err)
		}

		chain = append(chain, certs...)
	}

	return chain, nil
}

func parseClientCertificateHeader(value string) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	if value = strings.TrimSpace(value); value == "" {
		return nil, nil, errors.New("the client certificate header was empty")
	}

	var certs []*x509.Certificate

	switch {
	case value[0] == '[':
		leaf, chain, err = parseXFCCJSON(value)
	case value[0] == ':':
		leaf, err = parseClientCertByteSequence(value)
	case isXFCCText(value):
		leaf, chain, err = parseXFCCText(value)
	default:
		if certs, err = parseCertificateList(value); err == nil {
			leaf, chain = certs[0], certs[1:]
		}
	}

	if err != nil {
		return nil, nil, fmt.Errorf("the client certificate header %w", err)
	}

	return leaf, chain, nil
}

func parseClientCertByteSequence(value string) (cert *x509.Certificate, err error) {
	var (
		der  []byte
		next int
	)

	if der, next, err = parseStructuredByteSequence(value, 0); err != nil {
		return nil, err
	}

	if next != len(value) {
		return nil, errors.New("was not a single structured field Byte Sequence")
	}

	if len(der) == 0 {
		return nil, nil
	}

	if cert, err = x509.ParseCertificate(der); err != nil {
		return nil, fmt.Errorf("did not contain a valid X.509 certificate: %w", err)
	}

	return cert, nil
}

func parseCertificateList(value string) (certs []*x509.Certificate, err error) {
	if strings.HasPrefix(value, ":") {
		return parseStructuredCertificateList(value)
	}

	if strings.ContainsRune(value, '%') {
		if unescaped, e := url.PathUnescape(value); e == nil {
			value = unescaped
		}
	}

	if strings.Contains(value, pemArmorBegin) {
		return parsePEMCertificates(value)
	}

	var (
		der    []byte
		parsed []*x509.Certificate
	)

	for item := range strings.SplitSeq(value, ",") {
		if der, err = decodeCertificateBase64(item); err != nil {
			return nil, err
		}

		if parsed, err = parseCertificatesDER(der); err != nil {
			return nil, err
		}

		certs = append(certs, parsed...)
	}

	return certs, nil
}

func parsePEMCertificates(value string) (certs []*x509.Certificate, err error) {
	var (
		der    []byte
		parsed []*x509.Certificate
	)

	for rest := value; ; {
		begin := strings.Index(rest, pemArmorBegin)
		if begin < 0 {
			begin = len(rest)
		}

		// ASVS v5.0.0-2.2.1: Unexpected data between certificates is refused.
		if strings.Trim(rest[:begin], " \t\r\n,") != "" {
			return nil, errors.New("contained data outside a PEM document")
		}

		if begin == len(rest) {
			break
		}

		rest = rest[begin+len(pemArmorBegin):]

		index := strings.Index(rest, pemArmorDelim)
		// ASVS v5.0.0-2.2.1: Only certificates are accepted.
		if index < 0 || rest[:index] != pemLabelCert {
			return nil, errors.New("contained a PEM document that is not a certificate")
		}

		rest = rest[index+len(pemArmorDelim):]

		end := strings.Index(rest, pemArmorEnd)
		if end < 0 {
			return nil, errors.New("contained a PEM document without an end boundary")
		}

		body := rest[:end]

		rest = rest[end+len(pemArmorEnd):]

		if index = strings.Index(rest, pemArmorDelim); index < 0 || rest[:index] != pemLabelCert {
			return nil, errors.New("contained a PEM document without an end boundary")
		}

		rest = rest[index+len(pemArmorDelim):]

		if der, err = decodeCertificateBase64(body); err != nil {
			return nil, err
		}

		if parsed, err = parseCertificatesDER(der); err != nil {
			return nil, err
		}

		certs = append(certs, parsed...)
	}

	if len(certs) == 0 {
		return nil, errors.New("did not contain a certificate")
	}

	return certs, nil
}

// See: https://www.rfc-editor.org/rfc/rfc8941#section-4.2.1
func parseStructuredCertificateList(value string) (certs []*x509.Certificate, err error) {
	var (
		der  []byte
		cert *x509.Certificate
	)

	for pos := 0; ; {
		if der, pos, err = parseStructuredByteSequence(value, pos); err != nil {
			return nil, err
		}

		if len(der) == 0 {
			return nil, errors.New("was empty")
		}

		if cert, err = x509.ParseCertificate(der); err != nil {
			return nil, fmt.Errorf("did not contain a valid X.509 certificate: %w", err)
		}

		certs = append(certs, cert)

		if pos = skipStructuredOWS(value, pos); pos == len(value) {
			return certs, nil
		}

		if value[pos] != ',' {
			return nil, errors.New("was not a structured field List of Byte Sequences")
		}

		if pos = skipStructuredOWS(value, pos+1); pos == len(value) {
			return nil, errors.New("was not a structured field List of Byte Sequences")
		}
	}
}

// See: https://www.rfc-editor.org/rfc/rfc8941#section-4.2.7
func parseStructuredByteSequence(value string, pos int) (der []byte, next int, err error) {
	var body string

	if pos >= len(value) || value[pos] != ':' {
		return nil, pos, errors.New("was not a structured field Byte Sequence")
	}

	if body, next, err = parseStructuredByteSequenceBody(value, pos); err != nil {
		return nil, pos, err
	}

	if der, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(body, "=")); err != nil {
		return nil, pos, fmt.Errorf("could not be decoded: %w", err)
	}

	if next, err = skipStructuredParameters(value, next); err != nil {
		return nil, pos, err
	}

	return der, next, nil
}

// See: https://www.rfc-editor.org/rfc/rfc8941#section-4.2.3.2
func skipStructuredParameters(value string, pos int) (next int, err error) {
	for pos < len(value) && value[pos] == ';' {
		for pos++; pos < len(value) && value[pos] == ' '; pos++ {
		}

		if pos >= len(value) || (!isLowerAlpha(value[pos]) && value[pos] != '*') {
			return pos, errors.New("contained a malformed structured field parameter")
		}

		for pos < len(value) && (isLowerAlpha(value[pos]) || isDigit(value[pos]) || strings.IndexByte("_-.*", value[pos]) >= 0) {
			pos++
		}

		if pos < len(value) && value[pos] == '=' {
			if pos, err = skipStructuredBareItem(value, pos+1); err != nil {
				return pos, err
			}
		}
	}

	return pos, nil
}

// See: https://www.rfc-editor.org/rfc/rfc8941#section-4.2.3.1
//
//nolint:gocyclo
func skipStructuredBareItem(value string, pos int) (next int, err error) {
	errBareItem := errors.New("contained a malformed structured field parameter value")

	if pos >= len(value) {
		return pos, errBareItem
	}

	switch c := value[pos]; {
	case c == '-' || isDigit(c):
		if c == '-' {
			pos++
		}

		start, dot := pos, -1

		for ; pos < len(value) && (isDigit(value[pos]) || (value[pos] == '.' && dot < 0)); pos++ {
			if value[pos] == '.' {
				dot = pos
			}
		}

		switch digits := pos - start; {
		case digits == 0 || (dot < 0 && digits > 15):
			return pos, errBareItem
		case dot >= 0 && (dot == pos-1 || dot-start > 12 || pos-dot-1 > 3):
			return pos, errBareItem
		}

		return pos, nil
	case c == '"':
		for pos++; pos < len(value); pos++ {
			switch b := value[pos]; {
			case b == '\\':
				if pos++; pos >= len(value) || (value[pos] != '"' && value[pos] != '\\') {
					return pos, errBareItem
				}
			case b == '"':
				return pos + 1, nil
			case b < 0x20 || b > 0x7e:
				return pos, errBareItem
			}
		}

		return pos, errBareItem
	case c == ':':
		_, next, err = parseStructuredByteSequenceBody(value, pos)

		return next, err
	case c == '?':
		if pos+1 >= len(value) || (value[pos+1] != '0' && value[pos+1] != '1') {
			return pos, errBareItem
		}

		return pos + 2, nil
	case isAlpha(c) || c == '*':
		for pos++; pos < len(value) && (isTokenChar(value[pos]) || value[pos] == ':' || value[pos] == '/'); pos++ {
		}

		return pos, nil
	default:
		return pos, errBareItem
	}
}

func parseStructuredByteSequenceBody(value string, pos int) (body string, next int, err error) {
	end := strings.IndexByte(value[pos+1:], ':')
	if end < 0 {
		return "", pos, errors.New("was not a structured field Byte Sequence")
	}

	body = value[pos+1 : pos+1+end]

	if strings.IndexFunc(body, func(r rune) bool { return !isBase64Rune(r) }) >= 0 {
		return "", pos, errors.New("could not be decoded: a structured field Byte Sequence contained a character outside the base64 alphabet")
	}

	return body, pos + end + 2, nil
}

func skipStructuredOWS(value string, pos int) int {
	for pos < len(value) && (value[pos] == ' ' || value[pos] == '\t') {
		pos++
	}

	return pos
}

func isBase64Rune(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '='
}

func isLowerAlpha(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isAlpha(c byte) bool {
	return isLowerAlpha(c) || (c >= 'A' && c <= 'Z')
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// See: https://www.rfc-editor.org/rfc/rfc9110#section-5.6.2
func isTokenChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func parseCertificatesDER(der []byte) (certs []*x509.Certificate, err error) {
	if len(der) == 0 {
		return nil, errors.New("was empty")
	}

	if certs, err = x509.ParseCertificates(der); err != nil {
		return nil, fmt.Errorf("did not contain a valid X.509 certificate: %w", err)
	}

	return certs, nil
}

func decodeCertificateBase64(value string) (der []byte, err error) {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '=':
			return -1
		case '-':
			return '+'
		case '_':
			return '/'
		default:
			return r
		}
	}, value)

	if compact == "" {
		return nil, errors.New("was empty")
	}

	if der, err = base64.RawStdEncoding.DecodeString(compact); err != nil {
		return nil, fmt.Errorf("could not be decoded: %w", err)
	}

	return der, nil
}

func isXFCCText(value string) bool {
	index := strings.IndexByte(value, '=')
	if index <= 0 {
		return false
	}

	key := value[:index]

	for _, k := range xfccKeys {
		if strings.EqualFold(key, k) {
			return true
		}
	}

	return false
}

// See: https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#x-forwarded-client-cert
func parseXFCCText(value string) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	var (
		element    = splitXFCC(value, ',')[0]
		cert       string
		chainValue string
		hash       string
		hasCert    bool
		hasChain   bool
		hasHash    bool
	)

	for _, pair := range splitXFCC(element, ';') {
		key, val, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, nil, errors.New("contained a forwarded client certificate element that is not a key value pair")
		}

		switch {
		case strings.EqualFold(key, "cert"):
			// ASVS v5.0.0-15.3.7: A repeated key is refused as its value would be ambiguous.
			if hasCert {
				return nil, nil, errors.New("contained more than one forwarded client certificate")
			}

			cert, hasCert = unquoteXFCC(val), true
		case strings.EqualFold(key, "chain"):
			// ASVS v5.0.0-15.3.7: A repeated key is refused as its value would be ambiguous.
			if hasChain {
				return nil, nil, errors.New("contained more than one forwarded client certificate chain")
			}

			chainValue, hasChain = unquoteXFCC(val), true
		case strings.EqualFold(key, "hash"):
			// ASVS v5.0.0-15.3.7: A repeated key is refused as its value would be ambiguous.
			if hasHash {
				return nil, nil, errors.New("contained more than one forwarded client certificate hash")
			}

			hash, hasHash = unquoteXFCC(val), true
		}
	}

	if leaf, chain, err = xfccCertificates(cert, chainValue, url.PathUnescape); err != nil {
		return nil, nil, err
	}

	if err = validateXFCCHash(leaf, hash); err != nil {
		return nil, nil, err
	}

	return leaf, chain, nil
}

// See: https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#json-format
func parseXFCCJSON(value string) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	var elements []struct {
		Hash  string   `json:"hash"`
		Cert  string   `json:"cert"`
		Chain []string `json:"chain"`
	}

	if err = json.Unmarshal([]byte(value), &elements); err != nil {
		return nil, nil, fmt.Errorf("could not be decoded as forwarded client certificate details: %w", err)
	}

	if len(elements) == 0 {
		return nil, nil, errors.New("did not contain any forwarded client certificate details")
	}

	if leaf, chain, err = xfccCertificates(elements[0].Cert, strings.Join(elements[0].Chain, ""), func(s string) (string, error) { return s, nil }); err != nil {
		return nil, nil, err
	}

	if err = validateXFCCHash(leaf, elements[0].Hash); err != nil {
		return nil, nil, err
	}

	return leaf, chain, nil
}

// validateXFCCHash requires the leaf to be the certificate Envoy hashed. Envoy writes the 'URI', 'DNS' and 'By' values
// of the text format unquoted from the certificates, so a subject alternative name can carry its own 'Cert' or
// 'Chain' pair; the 'Hash' pair precedes every value taken from the client certificate and is the digest of the
// certificate Envoy authenticated.
func validateXFCCHash(leaf *x509.Certificate, hash string) (err error) {
	if hash == "" {
		return errors.New("did not include the forwarded client certificate hash")
	}

	sum := sha256.Sum256(leaf.Raw)

	// ASVS v5.0.0-11.4.3: The SHA-256 hash which the proxy sent must match the certificate.
	if !strings.EqualFold(hash, hex.EncodeToString(sum[:])) {
		return errors.New("contained a forwarded client certificate that does not match the forwarded client certificate hash")
	}

	return nil
}

func xfccCertificates(cert, chainValue string, unescape func(string) (string, error)) (leaf *x509.Certificate, chain []*x509.Certificate, err error) {
	var certs []*x509.Certificate

	if chainValue != "" {
		if chainValue, err = unescape(chainValue); err != nil {
			return nil, nil, fmt.Errorf("contained a forwarded client certificate chain that could not be unescaped: %w", err)
		}

		if chain, err = parsePEMCertificates(chainValue); err != nil {
			return nil, nil, err
		}
	}

	if cert == "" {
		if len(chain) == 0 {
			return nil, nil, errors.New("did not include the forwarded client certificate or chain")
		}

		return chain[0], chain[1:], nil
	}

	if cert, err = unescape(cert); err != nil {
		return nil, nil, fmt.Errorf("contained a forwarded client certificate that could not be unescaped: %w", err)
	}

	if certs, err = parsePEMCertificates(cert); err != nil {
		return nil, nil, err
	}

	// ASVS v5.0.0-15.3.7: The value must have exactly one certificate.
	if len(certs) != 1 {
		return nil, nil, errors.New("contained more than one forwarded client certificate")
	}

	leaf = certs[0]

	intermediates := make([]*x509.Certificate, 0, len(chain))

	for _, c := range chain {
		if !bytes.Equal(c.Raw, leaf.Raw) {
			intermediates = append(intermediates, c)
		}
	}

	return leaf, intermediates, nil
}

func splitXFCC(value string, separator byte) (parts []string) {
	var (
		quoted, escaped bool
		start           int
	)

	for i := range len(value) {
		switch c := value[i]; {
		case escaped:
			escaped = false
		case c == '\\' && quoted:
			escaped = true
		case c == '"':
			quoted = !quoted
		case c == separator && !quoted:
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}

	return append(parts, value[start:])
}

func unquoteXFCC(value string) string {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}

	return strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`)
}
