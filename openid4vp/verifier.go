// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

// Verifier is the OpenID4VP Verifier.
type Verifier struct {
	Config Config
	Store  Storage
}

// Config configures the Verifier. The zero value of every option follows HAIP; each non-HAIP behavior is an opt-in.
//
// The Anchors, Revocation, Resolver, Binder, Status and Policy hooks run when the response is received. An error from
// any of them discards the presentation as a failed validation does, and an infrastructure failure such as an
// unreachable revocation service is not told apart: when the remaining presentations do not satisfy the query the
// response is rejected, the Wallet receives 400 and Complete returns *RejectedError. OpenID4VP 1.0 Section 8.6.
type Config struct {
	// Identity supplies the Verifier's key, certificate chain and Client Identifier Prefix. Required.
	Identity ClientIdentityProvider

	// Anchors supplies the trust anchors of Credential Issuers. Required. An error discards the presentation.
	Anchors x5c.TrustAnchorProvider

	// Revocation checks the revocation status of Issuer chains. Optional. An error discards the presentation.
	Revocation x5c.RevocationChecker

	// Resolver resolves Issuer keys through a mechanism other than x5c. Optional and outside HAIP. An error discards
	// the presentation. A credential it verifies has no certificate chain, so it never matches a trusted_authorities
	// query of type aki (OpenID4VP 1.0 Section 6.1.1.1), and it alone never sets Presentation.IssuerBound.
	Resolver sdjwtvc.IssuerKeyResolver

	// Binder binds the Issuer identity to the credential, for both mechanisms. Optional. An error discards the
	// presentation. Returning nil vouches that iss names the Issuer, for example through a SAN of the leaf certificate,
	// a configured mapping, or JWT VC Issuer Metadata keyed by iss, and sets Presentation.IssuerBound when iss is
	// present. SD-JWT VC Section 2.5.
	Binder sdjwtvc.IssuerBinder

	// Status checks the Status List entry each credential references, once the credential is otherwise valid and
	// matches its Credential Query, and before the Policy. A status that is not accepted, or that cannot be
	// determined, discards the presentation; nil discards every credential that references a Status List unless
	// Credential.AllowUncheckedStatus, and Credential sets the other status opt-ins. Fetching a Status List Token tells
	// the status provider which list is being checked. Token Status List Section 8.3 and Section 12.3.
	Status statuslist.Checker

	// Policy is the application's decision on each cryptographically valid presentation. Required. An error discards
	// the presentation. OpenID4VP 1.0 Section 8.6.
	Policy PresentationPolicy

	// Credential is the SD-JWT VC verification policy; the zero value is HAIP.
	Credential sdjwtvc.Policy

	// Authorities matches trusted_authorities types other than aki, such as FederationAuthorityMatcher for
	// openid_federation. A credential whose query names a type without a matcher is discarded. OpenID4VP 1.0 Section
	// 6.1.1.
	Authorities map[string]dcql.AuthorityMatcher

	// Types decides type matches beyond vct and aka_vcts. Optional. OpenID4VP 1.0 Appendix B.3.5.
	Types dcql.TypeResolver

	// Clock is the clock of every time comparison; nil uses the system clock.
	Clock clock.Provider

	// RequestURI is the base https URL of the Request URI endpoint; the request handle is appended as a path
	// segment. Required by the redirect flows. OpenID4VP 1.0 Section 5.10.
	RequestURI string

	// ResponseURI is the https URL of the response endpoint. Required by the redirect flows. OpenID4VP 1.0 Section 8.2.
	ResponseURI string

	// Origins are the web origins of the Verifier's own pages that may start a Digital Credentials API request, each
	// in its serialized form: https, a lowercase host, a port only when it is not 443, and nothing else. Required by
	// the Digital Credentials API flow. OpenID4VP 1.0 Appendix A.2 and Appendix A.4.
	Origins []string

	// WalletScheme is the Wallet authorization endpoint the request link targets: WalletSchemeOpenID4VP (default),
	// WalletSchemeHAIP, or another absolute URI. The javascript, data, vbscript and file schemes are refused, since a
	// browser would execute or read them locally instead of handing the request to a Wallet. HAIP 1.0 Section 5.1.
	WalletScheme string

	// WalletIssuer is the issuer of a Wallet using dynamic discovery; empty selects static discovery. OpenID4VP 1.0
	// Section 5.8.
	WalletIssuer string

	// RequestObjectSigningAlgs are the Request Object signing algorithms; default ES256. HAIP 1.0 Section 7.
	RequestObjectSigningAlgs []jose.SignatureAlgorithm

	// KeyBindingAlgs are the Key Binding JWT algorithms accepted and published as kb-jwt_alg_values; default ES256.
	// OpenID4VP 1.0 Appendix B.3.4.
	KeyBindingAlgs []jose.SignatureAlgorithm

	// ResponseEncryptionAlg is the JWE alg of the key each transaction generates for an encrypted response; default
	// ECDH-ES, which HAIP 1.0 Section 5 requires. The algorithms of jwt.HPKEEncryptionKeyAlgorithms and
	// jwt.HPKEPostQuantumEncryptionKeyAlgorithms are also permitted, which are experimental. An integrated encryption
	// algorithm is not, as the response has the enc the Verifier selects. With PrefixOpenIDFederation it is the alg of
	// the published encryption keys. OpenID4VP 1.0 Section 8.3.
	ResponseEncryptionAlg jose.KeyAlgorithm

	// TransactionLifespan is the lifespan of a transaction and the exp of its Request Object; default 5 minutes.
	TransactionLifespan time.Duration

	// KeyBindingMaxAge is the maximum age of a Key Binding JWT iat; default TransactionLifespan.
	KeyBindingMaxAge time.Duration

	// MaxResponseBytes limits the body of a response; default 1 MiB.
	MaxResponseBytes int64

	// MaxPresentationBytes limits each presentation before it is parsed; default 256 KiB.
	MaxPresentationBytes int

	// MaxPresentations limits the presentations of one VP Token; default 16.
	MaxPresentations int

	// AllowUnencryptedResponse permits ResponseModeDirectPost. Outside HAIP 1.0 Section 5.
	AllowUnencryptedResponse bool

	// AllowUnsignedRequest permits the unsigned redirect_uri Client Identifier Prefix. Outside HAIP 1.0 Section 5.
	AllowUnsignedRequest bool

	// AllowX509SANDNS permits the x509_san_dns Client Identifier Prefix. Outside HAIP 1.0 Section 5.
	AllowX509SANDNS bool

	// AllowOpenIDFederation permits the openid_federation Client Identifier Prefix, for the redirect flows and for a
	// signed Digital Credentials API request. An encrypted response then requires Identity to implement
	// ResponseDecryptionKeyProvider, and the application publishes the Verifier metadata, see VerifierMetadata, in its
	// Entity Configuration. Outside HAIP 1.0 Section 5. OpenID4VP 1.0 Section 5.9.3.
	AllowOpenIDFederation bool

	// AllowCrossDevice permits FlowCrossDevice, whose response is not bound to the End-User's browser session.
	// OpenID4VP 1.0 Section 14.2.
	AllowCrossDevice bool

	// AllowUnboundPresentation accepts a credential carrying cnf without a Key Binding JWT when the query does not
	// require Cryptographic Holder Binding. HAIP 1.0 Section 6.1.1.1.
	AllowUnboundPresentation bool

	// AllowRequestObjectRefetch permits fetching a Request Object more than once.
	AllowRequestObjectRefetch bool
}

// Validate checks the configuration common to both transports and applies the defaults. The redirect entry points
// also check RequestURI and ResponseURI, and the Digital Credentials API entry points Origins.
func (c *Config) Validate() (err error) {
	switch {
	case c.Identity == nil:
		return fmt.Errorf("%w: the identity provider is missing", ErrInvalidConfig)
	// ASVS v5.0.0-9.1.3: key material must come from a pre-configured trusted source, so nothing is verified without a
	// provider of trust anchors.
	case c.Anchors == nil:
		return fmt.Errorf("%w: the trust anchor provider is missing", ErrInvalidConfig)
	case c.Policy == nil:
		return fmt.Errorf("%w: the presentation policy is missing", ErrInvalidConfig)
	case c.TransactionLifespan < 0, c.KeyBindingMaxAge < 0, c.MaxResponseBytes < 0, c.MaxPresentationBytes < 0, c.MaxPresentations < 0:
		return fmt.Errorf("%w: a lifespan or limit is negative", ErrInvalidConfig)
	}

	// ASVS v5.0.0-11.6.2: only approved algorithms may be used for key exchange, which are ECDH-ES and those of HPKE.
	if c.ResponseEncryptionAlg != "" && !isResponseEncryptionAlgorithm(c.ResponseEncryptionAlg) {
		return fmt.Errorf("%w: the response encryption algorithm is not ecdh-es or an hpke key encryption algorithm", ErrInvalidConfig)
	}

	if c.WalletScheme == "" {
		c.WalletScheme = WalletSchemeOpenID4VP
	}

	// ASVS v5.0.0-1.2.2: only safe URL schemes are permitted, so those which a browser executes or reads locally are
	// refused.
	if parsed, perr := url.Parse(c.WalletScheme); perr != nil || parsed.Scheme == "" || slices.Contains(forbiddenWalletSchemes, strings.ToLower(parsed.Scheme)) {
		return fmt.Errorf("%w: the wallet scheme must be an absolute uri of a scheme a wallet can handle", ErrInvalidConfig)
	}

	// The authorization endpoint must not include a fragment. RFC 6749 Section 3.1.
	if strings.Contains(c.WalletScheme, "#") {
		return fmt.Errorf("%w: the wallet scheme must not include a fragment", ErrInvalidConfig)
	}

	c.applyDefaults()

	return nil
}

// validateRedirect checks the endpoints of the redirect flows. OpenID4VP 1.0 Section 5.10 and Section 8.2.
func (c *Config) validateRedirect() (err error) {
	switch {
	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL schemes are permitted and TLS must be used, so the endpoint must
	// be an https URL.
	case !isHTTPSURL(c.RequestURI):
		return fmt.Errorf("%w: the request uri must be an absolute https url without userinfo or a fragment", ErrInvalidConfig)
	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL schemes are permitted and TLS must be used, so the endpoint must
	// be an https URL.
	case !isHTTPSURL(c.ResponseURI):
		return fmt.Errorf("%w: the response uri must be an absolute https url without userinfo or a fragment", ErrInvalidConfig)
	}

	return nil
}

// validateDCAPI checks the origins of the Digital Credentials API flow. OpenID4VP 1.0 Appendix A.2.
func (c *Config) validateDCAPI() (err error) {
	if len(c.Origins) == 0 {
		return fmt.Errorf("%w: the origins are missing", ErrInvalidConfig)
	}

	for _, origin := range c.Origins {
		// ASVS v5.0.0-2.2.1, v5.0.0-12.2.1: input must be validated against the expected structure, so an origin must
		// be the exact form of an https origin.
		if !isSerializedOrigin(origin) {
			return fmt.Errorf("%w: an origin is not the serialized form of an https origin", ErrInvalidConfig)
		}
	}

	return nil
}

// isSerializedOrigin reports whether value is the ASCII serialization of an https origin: the scheme, a lowercase ASCII
// host and a port other than 443, with no other component. RFC 6454 Section 6.2.
func isSerializedOrigin(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= utf8.RuneSelf {
			return false
		}
	}

	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != schemeHTTPS || parsed.Hostname() == "" || parsed.Host != strings.ToLower(parsed.Host) {
		return false
	}

	if port := parsed.Port(); port != "" {
		number, perr := strconv.Atoi(port)

		if perr != nil || port == portHTTPS || strconv.Itoa(number) != port || number < 1 || number > 65535 {
			return false
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return false
	}

	return schemeHTTPS+"://"+parsed.Host == value
}

func (c *Config) applyDefaults() {
	if len(c.RequestObjectSigningAlgs) == 0 {
		c.RequestObjectSigningAlgs = slices.Clone(defaultAlgorithms)
	}

	if len(c.KeyBindingAlgs) == 0 {
		c.KeyBindingAlgs = slices.Clone(defaultAlgorithms)
	}

	if c.ResponseEncryptionAlg == "" {
		c.ResponseEncryptionAlg = jose.ECDH_ES
	}

	if c.TransactionLifespan == 0 {
		c.TransactionLifespan = DefaultTransactionLifespan
	}

	if c.KeyBindingMaxAge == 0 {
		c.KeyBindingMaxAge = c.TransactionLifespan
	}

	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}

	if c.MaxPresentationBytes == 0 {
		c.MaxPresentationBytes = DefaultMaxPresentationBytes
	}

	if c.MaxPresentations == 0 {
		c.MaxPresentations = DefaultMaxPresentations
	}
}
