// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwtvc"
)

// Flow is the flow of a transaction: FlowSameDevice, FlowCrossDevice or FlowDCAPI.
type Flow string

const (
	// FlowSameDevice is the flow where the Wallet runs on the device of the End-User's browser and returns the
	// End-User to the Verifier. It is the default. OpenID4VP 1.0 Section 13.3, HAIP 1.0 Section 5.1.
	FlowSameDevice Flow = "same_device"

	// FlowCrossDevice is the flow where the Wallet runs on another device, typically reached through a QR code. The
	// response cannot be bound to the End-User's browser session, so session fixation is not prevented. OpenID4VP 1.0
	// Section 14.2.
	FlowCrossDevice Flow = "cross_device"

	// FlowDCAPI is the flow where the Verifier's page invokes the Wallet through the Digital Credentials API and receives
	// the response from the browser. OpenID4VP 1.0 Appendix A, HAIP 1.0 Section 5.2.
	FlowDCAPI Flow = "dc_api"
)

// Status is the state of a transaction: StatusCreated, StatusRequested or StatusResponded.
type Status string

const (
	// StatusCreated is a transaction whose Request Object has not been fetched.
	StatusCreated Status = "created"

	// StatusRequested is a transaction whose request has been delivered and which awaits the response.
	StatusRequested Status = "requested"

	// StatusResponded is a transaction whose response has been received and validated.
	StatusResponded Status = "responded"
)

// TransactionParams are the parameters of a new transaction.
type TransactionParams struct {
	// Query is the DCQL query of the request. Required.
	Query *dcql.Query

	// Flow is FlowSameDevice (default) or FlowCrossDevice, which requires Config.AllowCrossDevice.
	Flow Flow

	// ResponseMode is ResponseModeDirectPostJWT (default) or ResponseModeDirectPost, which requires
	// Config.AllowUnencryptedResponse.
	ResponseMode string

	// RedirectURI is the https URL of the frontend the Wallet returns the End-User to in the same-device flow, where
	// it is required. The response code is added to it as the response_code query parameter. It must be empty in the
	// cross-device flow. OpenID4VP 1.0 Section 8.2.
	RedirectURI string

	// Context is opaque application data kept with the transaction.
	Context json.RawMessage
}

// TransactionHandle is what the application receives for a new transaction.
type TransactionHandle struct {
	// TransactionID is the secret which identifies the transaction. Keep it in the End-User's session and nowhere
	// else; only its digest is stored. OpenID4VP 1.0 Section 13.3 and Section 14.3.3.
	TransactionID string

	// AuthorizationURI is the link which carries the request to the Wallet: client_id, client_metadata, request_uri
	// and request_uri_method post for a signed request, every parameter by value for an unsigned one. No
	// client_metadata is sent with PrefixOpenIDFederation, whose Wallet ignores it (OpenID4VP 1.0 Section 5.9.3).
	AuthorizationURI string

	// ExpiresAt is when the transaction expires.
	ExpiresAt time.Time
}

// Transaction is the stored state of one presentation request. It must survive a JSON round trip.
type Transaction struct {
	// IDSignature is the Signature of the transaction ID; the ID itself is never stored.
	IDSignature string `json:"id_signature"`

	// RequestHandle is the path segment of the request_uri, empty for an unsigned request and for FlowDCAPI.
	RequestHandle string `json:"request_handle"`

	// State is the state value of the request and the kid of DecryptionKey. FlowDCAPI sends no state and uses it only
	// as the kid. OpenID4VP 1.0 Appendix A.2.
	State string `json:"state"`

	// Nonce is the nonce value of the request.
	Nonce string `json:"nonce"`

	// WalletNonce is the wallet_nonce received when the Request Object was fetched.
	WalletNonce string `json:"wallet_nonce"`

	// ClientID is the full Client Identifier of the request, empty for an unsigned FlowDCAPI request.
	ClientID string `json:"client_id"`

	// Flow is the flow of the transaction.
	Flow Flow `json:"flow"`

	// Origin is the origin of the page which started a FlowDCAPI transaction, empty for the other flows.
	Origin string `json:"origin"`

	// Protocol is the Digital Credentials API protocol of a FlowDCAPI transaction, empty for the other flows.
	Protocol string `json:"protocol"`

	// ResponseMode is the response mode of the request.
	ResponseMode string `json:"response_mode"`

	// RedirectURI is the frontend URL of the same-device flow.
	RedirectURI string `json:"redirect_uri"`

	// Query is the DCQL query of the request.
	Query *dcql.Query `json:"query"`

	// DecryptionKey is the ephemeral private key of the response encryption; nil for ResponseModeDirectPost and
	// ResponseModeDCAPI, for PrefixOpenIDFederation, whose response is decrypted with a key of the
	// ResponseDecryptionKeyProvider, and once a response is stored.
	DecryptionKey *jose.JSONWebKey `json:"decryption_key"`

	// Status is the state of the transaction.
	Status Status `json:"status"`

	// Outcome is the result of the response, set with StatusResponded.
	Outcome *Outcome `json:"outcome"`

	// ResponseCodeSignature is the Signature of the response code issued with the outcome, empty when none was issued.
	ResponseCodeSignature string `json:"response_code_signature"`

	// Context is the opaque application data of TransactionParams or DCAPIParams.
	Context json.RawMessage `json:"context,omitempty"`

	CreatedAt   time.Time `json:"created_at"`
	RequestedAt time.Time `json:"requested_at"`
	RespondedAt time.Time `json:"responded_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Outcome is the result of a response: the accepted presentations and the discarded ones, the Wallet's error, or the
// reason the Verifier rejected the response.
type Outcome struct {
	// Presentations are the accepted presentations by Credential Query id.
	Presentations map[string][]*Presentation `json:"presentations"`

	// Discarded are the presentations which failed validation or the policy. OpenID4VP 1.0 Section 8.6.
	Discarded []*Discarded `json:"discarded"`

	// WalletError is the error response of the Wallet. OpenID4VP 1.0 Section 8.5.
	WalletError *WalletError `json:"wallet_error"`

	// Rejected is the reason the Verifier rejected the response, empty when it was not rejected.
	Rejected string `json:"rejected"`
}

// Presentation is a verified presentation in a serializable form. Certificates are DER and the holder key is public.
//
// The identity of the Issuer is the leaf of IssuerCertificates when IssuerMechanism is x5c. ClaimedIssuer identifies
// the Issuer only when IssuerBound is set, since no mechanism authenticates iss by itself (SD-JWT VC Section 2.5,
// OpenID4VP 1.0 Section 14.4).
type Presentation struct {
	// QueryID is the id of the Credential Query the presentation answers.
	QueryID string `json:"query_id"`

	// Format is the Credential Format Identifier.
	Format string `json:"format"`

	// Type is the vct value.
	Type string `json:"type"`

	// AlsoKnownAs is the aka_vcts value.
	AlsoKnownAs []string `json:"also_known_as"`

	// Claims is the processed payload of the credential. It is the map the outcome stores, so mutating it changes what
	// is stored.
	Claims map[string]any `json:"claims"`

	// Status is the status claim.
	Status map[string]any `json:"status"`

	// StatusChecked reports whether Config.Status determined and accepted the Status List entry. Token Status List
	// Section 8.3.
	StatusChecked bool `json:"status_checked"`

	// StatusValue is the Status List entry value when StatusChecked is set. Token Status List Section 7.
	StatusValue uint8 `json:"status_value"`

	// IssuerMechanism is the mechanism which established the Issuer key.
	IssuerMechanism string `json:"issuer_mechanism"`

	// IssuerCertificates is the validated Issuer chain as DER, leaf first.
	IssuerCertificates [][]byte `json:"issuer_certificates"`

	// ClaimedIssuer is the iss claim of the credential. It is not authenticated unless IssuerBound is set.
	ClaimedIssuer string `json:"claimed_issuer"`

	// IssuerBound reports whether ClaimedIssuer is authenticated: it is set and Config.Binder accepted the credential,
	// for either mechanism. A Config.Resolver alone never sets it. SD-JWT VC Section 2.5, OpenID4VP 1.0 Section 14.4.
	IssuerBound bool `json:"issuer_bound"`

	// HolderKey is the public cnf key which verified the Key Binding JWT.
	HolderKey *jose.JSONWebKey `json:"holder_key"`

	// HolderBound reports whether Cryptographic Holder Binding was verified.
	HolderBound bool `json:"holder_bound"`

	// Match is the result of matching the Credential Query.
	Match *dcql.Match `json:"match"`

	// Unrequested are the disclosed claims the query did not request.
	Unrequested []claimspath.Pointer `json:"unrequested"`

	// Credential is the verified credential, set only while PresentationPolicy.CheckPresentation runs.
	Credential *sdjwtvc.VerifiedCredential `json:"-"`
}

// IssuerChain parses IssuerCertificates.
func (p *Presentation) IssuerChain() (chain []*x509.Certificate, err error) {
	chain = make([]*x509.Certificate, 0, len(p.IssuerCertificates))

	for _, der := range p.IssuerCertificates {
		var certificate *x509.Certificate

		if certificate, err = x509.ParseCertificate(der); err != nil {
			return nil, err
		}

		chain = append(chain, certificate)
	}

	return chain, nil
}

// Discarded is a presentation removed from the result. OpenID4VP 1.0 Section 8.6.
type Discarded struct {
	// QueryID is the id of the Credential Query.
	QueryID string `json:"query_id"`

	// Index is the position of the presentation in the VP Token array of QueryID.
	Index int `json:"index"`

	// Reason is the cause of the discard.
	Reason string `json:"reason"`
}

// WalletError is an error response of the Wallet. OpenID4VP 1.0 Section 8.5.
type WalletError struct {
	Code        string `json:"code"`
	Description string `json:"description"`
}

// Error implements error.
func (e *WalletError) Error() string {
	return "openid4vp wallet returned the error " + e.Code
}

// NewTransaction creates and stores a transaction for one presentation request. OpenID4VP 1.0 Section 13.3.
func (v *Verifier) NewTransaction(ctx context.Context, params *TransactionParams) (handle *TransactionHandle, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return nil, err
	}

	if err = config.validateRedirect(); err != nil {
		return nil, err
	}

	if v.Store == nil {
		return nil, fmt.Errorf("%w: the store is missing", ErrInvalidConfig)
	}

	if params, err = config.validateParams(params); err != nil {
		return nil, err
	}

	now := clock.GetClock(ctx, config.Clock).NowUTC()

	var (
		clientID string
		signed   bool
	)

	if clientID, signed, err = config.clientID(ctx, now); err != nil {
		return nil, err
	}

	record := &Transaction{
		ClientID:     clientID,
		Flow:         params.Flow,
		ResponseMode: params.ResponseMode,
		RedirectURI:  params.RedirectURI,
		Query:        params.Query,
		Status:       StatusCreated,
		Context:      slices.Clone(params.Context),
		CreatedAt:    now,
		ExpiresAt:    now.Add(config.TransactionLifespan),
	}

	var id string

	// An unsigned request carries its parameters in the link, so it has no request handle and no Request Object can
	// be served for it. OpenID4VP 1.0 Section 5.9.3.
	if id, err = initializeRecord(record, signed, config.ResponseEncryptionAlg); err != nil {
		return nil, err
	}

	if err = config.validateResponseKeys(record); err != nil {
		return nil, err
	}

	if !signed {
		record.Status, record.RequestedAt = StatusRequested, now
	}

	var uri string

	if uri, err = config.authorizationURI(record, signed); err != nil {
		return nil, err
	}

	if err = v.Store.CreateVPTransaction(ctx, record); err != nil {
		return nil, err
	}

	return &TransactionHandle{TransactionID: id, AuthorizationURI: uri, ExpiresAt: record.ExpiresAt}, nil
}

// initializeRecord sets the random values of a new record, with a request handle when handle is set, its IDSignature,
// and for an encrypted response mode the ephemeral key of the alg unless the Client Identifier has PrefixOpenIDFederation, and
// returns the transaction ID.
func initializeRecord(record *Transaction, handle bool, alg jose.KeyAlgorithm) (id string, err error) {
	values := []*string{&id, &record.Nonce, &record.State}

	if handle {
		values = append(values, &record.RequestHandle)
	}

	for _, value := range values {
		if *value, err = randomValue(); err != nil {
			return "", err
		}
	}

	record.IDSignature = Signature(id)

	// OpenID4VP 1.0 Section 5.1, Section 5.9.3, Section 8.3 and Appendix A.2, HAIP 1.0 Section 5.
	if record.encrypted() && !record.federated() {
		var key any

		if key, err = generateDecryptionKey(alg); err != nil {
			return "", err
		}

		// ASVS v5.0.0-11.6.1: keys must be generated securely, so each transaction has a new key which is erased once
		// the response is stored.
		record.DecryptionKey = &jose.JSONWebKey{Key: key, KeyID: record.State, Algorithm: string(alg), Use: keyUseEncryption}
	}

	return id, nil
}

func generateDecryptionKey(alg jose.KeyAlgorithm) (key any, err error) {
	// ASVS v5.0.0-11.2.3, v5.0.0-11.6.1: keys must be generated from a CSPRNG for an approved algorithm with at least
	// 128 bits of security.
	switch alg {
	case jose.HPKE_1_KE:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case jose.HPKE_2_KE:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case jose.HPKE_3_KE:
		return ecdh.X25519().GenerateKey(rand.Reader)
	case jose.HPKE_8_KE:
		return hpke.MLKEM768P256().GenerateKey()
	case jose.HPKE_9_KE:
		return hpke.MLKEM768X25519().GenerateKey()
	case jose.HPKE_10_KE:
		return hpke.MLKEM1024P384().GenerateKey()
	case jose.HPKE_12_KE:
		return hpke.MLKEM768().GenerateKey()
	case jose.HPKE_13_KE:
		return hpke.MLKEM1024().GenerateKey()
	default:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
}

// encrypted reports whether the response mode of the transaction is encrypted.
func (t *Transaction) encrypted() bool {
	return t.ResponseMode == ResponseModeDirectPostJWT || t.ResponseMode == ResponseModeDCAPIJWT
}

func (t *Transaction) federated() bool {
	return strings.HasPrefix(t.ClientID, string(PrefixOpenIDFederation)+clientIDSeparator)
}

// permitsResponseEncryptionAlgorithm returns true if the response of the transaction can be encrypted with alg. The keys of
// a transaction which has no key of its own are published in the metadata of the Verifier, where each has its own alg.
func (t *Transaction) permitsResponseEncryptionAlgorithm(alg string) bool {
	if t.DecryptionKey != nil {
		return t.DecryptionKey.Algorithm == alg
	}

	return isResponseEncryptionAlgorithm(jose.KeyAlgorithm(alg))
}

func (c *Config) validateResponseKeys(record *Transaction) (err error) {
	// OpenID4VP 1.0 Section 5.9.3 and Section 8.3.
	// ASVS v5.0.0-16.5.3: a missing key must not fail open, so an encrypted response mode needs a provider of
	// decryption keys.
	if !record.encrypted() || !record.federated() {
		return nil
	}

	if _, ok := c.Identity.(ResponseDecryptionKeyProvider); !ok {
		return fmt.Errorf("%w: the identity provider supplies no response decryption keys for the openid_federation client identifier prefix", ErrInvalidConfig)
	}

	return nil
}

func (c *Config) validateParams(params *TransactionParams) (validated *TransactionParams, err error) {
	if params == nil {
		return nil, fmt.Errorf("%w: the parameters are missing", ErrInvalidParams)
	}

	if err = validateQueryContext(params.Query, params.Context); err != nil {
		return nil, err
	}

	validated = new(*params)

	if err = c.validateFlow(validated); err != nil {
		return nil, err
	}

	switch validated.ResponseMode {
	case "":
		validated.ResponseMode = ResponseModeDirectPostJWT
	case ResponseModeDirectPostJWT:
	case ResponseModeDirectPost:
		// ASVS v5.0.0-14.2.3: sensitive data must not reach other parties, so an unencrypted response needs
		// AllowUnencryptedResponse, which is not the default.
		if !c.AllowUnencryptedResponse {
			return nil, fmt.Errorf("%w: the unencrypted response mode is not allowed", ErrInvalidParams)
		}
	default:
		return nil, fmt.Errorf("%w: the response mode is not supported", ErrInvalidParams)
	}

	return validated, nil
}

// validateQueryContext checks the query and the application context of new transaction parameters.
func validateQueryContext(query *dcql.Query, appContext json.RawMessage) (err error) {
	if query == nil {
		return fmt.Errorf("%w: the query is missing", ErrInvalidParams)
	}

	if err = query.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}

	if len(appContext) != 0 && !json.Valid(appContext) {
		return fmt.Errorf("%w: the context is not valid json", ErrInvalidParams)
	}

	return nil
}

func (c *Config) validateFlow(params *TransactionParams) (err error) {
	switch params.Flow {
	case "":
		params.Flow = FlowSameDevice
	case FlowSameDevice:
	case FlowCrossDevice:
		// OpenID4VP 1.0 Section 14.2.
		// ASVS v5.0.0-10.1.2: a response must be bound to the session which started the flow. The cross-device flow can
		// not do so and needs AllowCrossDevice, which is not the default.
		if !c.AllowCrossDevice {
			return fmt.Errorf("%w: the cross-device flow is not allowed", ErrInvalidParams)
		}
	default:
		return fmt.Errorf("%w: the flow is not supported", ErrInvalidParams)
	}

	if params.Flow == FlowCrossDevice {
		if params.RedirectURI != "" {
			return fmt.Errorf("%w: the cross-device flow has no redirect uri", ErrInvalidParams)
		}

		return nil
	}

	// OpenID4VP 1.0 Section 8.2.
	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL schemes are permitted and TLS must be used, so the redirect must
	// be an https URL.
	if !isHTTPSURL(params.RedirectURI) {
		return fmt.Errorf("%w: the redirect uri must be an absolute https url without userinfo or a fragment", ErrInvalidParams)
	}

	// The response code is added to the redirect uri. OpenID4VP 1.0 Section 13.3.
	// ASVS v5.0.0-15.3.7: ambiguous parameters must be refused, so the redirect can not already have a response code.
	if parsed, perr := url.Parse(params.RedirectURI); perr != nil || parsed.Query().Has(parameterResponseCode) {
		return fmt.Errorf("%w: the redirect uri already carries a response_code parameter", ErrInvalidParams)
	}

	return nil
}

// identity fetches the Verifier's Client Identity.
func (c *Config) identity(ctx context.Context) (identity *ClientIdentity, err error) {
	if identity, err = c.Identity.GetVerifierIdentity(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClientIdentity, err)
	}

	if identity == nil {
		return nil, fmt.Errorf("%w: the client identity is missing", ErrClientIdentity)
	}

	return identity, nil
}

func (c *Config) clientID(ctx context.Context, now time.Time) (clientID string, signed bool, err error) {
	var identity *ClientIdentity

	if identity, err = c.identity(ctx); err != nil {
		return "", false, err
	}

	switch identity.Prefix {
	case PrefixRedirectURI:
		// ASVS v5.0.0-4.1.5: a sensitive message should have a signature in addition to TLS, so an unsigned request
		// needs AllowUnsignedRequest, which is not the default.
		if !c.AllowUnsignedRequest {
			return "", false, fmt.Errorf("%w: the redirect_uri client identifier prefix is not allowed", ErrInvalidConfig)
		}
	case PrefixX509SANDNS:
		if !c.AllowX509SANDNS {
			return "", false, fmt.Errorf("%w: the x509_san_dns client identifier prefix is not allowed", ErrInvalidConfig)
		}
	case PrefixOpenIDFederation:
		if !c.AllowOpenIDFederation {
			return "", false, fmt.Errorf("%w: the openid_federation client identifier prefix is not allowed", ErrInvalidConfig)
		}
	}

	if clientID, err = c.validatedClientID(identity, now); err != nil {
		return "", false, err
	}

	return clientID, identity.Signed(), nil
}

// validatedClientID validates the identity and returns its Client Identifier.
func (c *Config) validatedClientID(identity *ClientIdentity, now time.Time) (clientID string, err error) {
	if err = identity.validate(now); err != nil {
		return "", err
	}

	// HAIP 1.0 Section 7.
	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may sign a token.
	if identity.Signed() && !slices.Contains(c.RequestObjectSigningAlgs, jose.SignatureAlgorithm(identity.Key.Algorithm)) {
		return "", fmt.Errorf("%w: the signing key algorithm is not a request object signing algorithm", ErrClientIdentity)
	}

	return identity.ClientID(c.ResponseURI)
}

// isHTTPSURL reports whether value is an absolute https URL with a host and without userinfo or a fragment.
func isHTTPSURL(value string) bool {
	parsed, err := url.Parse(value)

	return err == nil && parsed.Scheme == schemeHTTPS && parsed.Hostname() != "" && parsed.User == nil && !strings.Contains(value, "#")
}
