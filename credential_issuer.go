// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialIssuerConfigProvider is the configuration provider for the OpenID4VCI Credential Issuer. It is not part of
// the Configurator; a Configurator which does not implement it disables the Credential Issuer.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2
type CredentialIssuerConfigProvider interface {
	// GetCredentialIssuerConfig returns the Credential Issuer configuration. Has no default; nil disables the
	// Credential Issuer.
	GetCredentialIssuerConfig(ctx context.Context) (config *CredentialIssuerConfig)
}

// CredentialIssuerConfig is the configuration of the Credential Issuer, which is co-located with the authorization
// server and identified by its issuer identifier.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialIssuerConfig struct {
	// Configurations is the supported credential configurations, advertised as
	// 'credential_configurations_supported'.
	Configurations []*CredentialConfiguration

	// Display is the display properties of the Credential Issuer, advertised as 'display'.
	Display []CredentialIssuerDisplay

	// BatchSize is the maximum number of proofs in a Credential Request, advertised as 'batch_credential_issuance'.
	// Zero disables batch issuance; otherwise it must be 2 or greater.
	BatchSize int

	// CredentialEndpoint is the URL of the Credential Endpoint. Defaults to the issuer with the path '/credential'.
	CredentialEndpoint string

	// NonceEndpoint is the URL of the Nonce Endpoint, advertised when a configuration requires binding. Defaults to
	// the issuer with the path '/nonce'.
	NonceEndpoint string

	// NonceLifespan is the lifespan of a 'c_nonce'. Defaults to 5 minutes.
	NonceLifespan time.Duration

	// AllowBearerAccessTokens permits access tokens which are not sender-constrained at the Credential Endpoint, the
	// Deferred Credential Endpoint and the Notification Endpoint. Such a token is refused with 'invalid_token' unless
	// its lifetime, from the time it was requested to its expiry, is 5 minutes or less. OpenID4VCI 1.0 Section 13.10.
	AllowBearerAccessTokens bool

	// DeferredCredentialEndpoint is the URL of the Deferred Credential Endpoint, advertised as
	// 'deferred_credential_endpoint'. Has no default; empty disables deferred issuance, and a credential dataset
	// provider which defers is then a server error.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9
	DeferredCredentialEndpoint string

	// DeferredLifespan is the lifespan of a deferred issuance transaction. Defaults to 24 hours.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
	DeferredLifespan time.Duration

	// DeferredInterval is the polling 'interval' returned with a 'transaction_id' when the credential dataset provider
	// does not set one and the deferred transaction stores none, rounded up to whole seconds. Defaults to 5 seconds.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
	DeferredInterval time.Duration

	// NotificationEndpoint is the URL of the Notification Endpoint. Has no default; empty disables notifications. Each
	// Credential Response and Deferred Credential Response with credentials carries a 'notification_id', and the
	// endpoint is advertised as 'notification_endpoint', only when this, Notifications, and storage implementing
	// CredentialNotificationStorage are all present.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
	NotificationEndpoint string

	// NotificationLifespan is the lifespan of a 'notification_id'. Defaults to 7 days.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
	NotificationLifespan time.Duration

	// Notifications receives each distinct event of a Notification Request. Required for notifications.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11
	Notifications CredentialNotificationHandler

	// CredentialOfferEndpoint is the base URL Credential Offers are served from by reference, as the
	// 'credential_offer_uri' of an offer is this URL with the path segment of the offer identifier appended. Has no
	// default; empty serves Credential Offers by value only.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.3
	CredentialOfferEndpoint string

	// OfferLifespan is the lifespan of a Credential Offer, and with it of its 'issuer_state'. A redeemed pre-authorized
	// code with a 'tx_code' presented again only revokes the tokens issued from it within this lifespan. Defaults to 5
	// minutes.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	OfferLifespan time.Duration

	// PreAuthorizedCode enables the pre-authorized code grant: NewCredentialOffer may offer it, and the token endpoint
	// handler of compose.OpenID4VCIPreAuthorizedCodeFactory redeems the code. It is off by default.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.5
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	PreAuthorizedCode bool

	// PreAuthorizedAnonymousAccess lets a token request which identifies no client redeem a pre-authorized code, and
	// advertises 'pre-authorized_grant_anonymous_access_supported'. An anonymous grant never gets a refresh token, and
	// its access token is only accepted at the Credential Endpoint while this is on. It has no effect unless
	// PreAuthorizedCode is on. A Credential Issuer with this on does not conform to HAIP, which requires client
	// authentication at the token endpoint (HAIP Section 4.4.1).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.3
	PreAuthorizedAnonymousAccess bool

	// TxCodeLength is the number of digits of the 'tx_code' generated for a pre-authorized code. Defaults to 6, and
	// must be 4 or greater.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	TxCodeLength int

	// TxCodeMaxAttempts is the number of wrong 'tx_code' attempts a pre-authorized code allows. Every request which
	// reaches the 'tx_code' check reserves an attempt before its value is compared, a wrong value counts and a matching
	// one releases its reservation, and the code can no longer be redeemed once the last one is wrong. A redeemed code
	// presented again counts no attempt, and only revokes within OfferLifespan. Defaults to 5.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
	TxCodeMaxAttempts int

	// Encryption enables encrypted requests and responses at the Credential Endpoint and the Deferred Credential
	// Endpoint. Has no default; nil refuses both.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
	Encryption *CredentialEncryptionConfig

	// SignedMetadata signs the Credential Issuer metadata served to a Wallet which prefers 'application/jwt'. Has no
	// default; nil serves only JSON. Build it with NewCredentialIssuerMetadataSigner, or with
	// NewCredentialIssuerMetadataTrustChainSigner for OpenID Federation 1.0.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
	SignedMetadata *CredentialIssuerMetadataSigner

	// KeyAttestations enables key attestations in the 'key_attestation' header of a 'jwt' key proof and as the
	// 'attestation' proof type. Has no default; nil refuses both.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D
	KeyAttestations *CredentialKeyAttestationConfig

	// Status enables library-managed Status Lists for the credentials whose dataset sets StatusID. Has no default;
	// nil leaves the 'status' claim to the dataset.
	//
	// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
	Status *CredentialStatusConfig

	// Strategy issues and validates the 'c_nonce' values. Required when a configuration requires binding; see
	// compose.NewOpenID4VCIStrategy.
	Strategy CredentialIssuerStrategy

	// Keys provides the key and certificate chain each credential is signed with. Required by the Credential
	// Endpoint.
	Keys sdjwtvc.IssuerKeyProvider

	// Datasets provides the Credential Dataset of each credential. Required by the Credential Endpoint. It must also
	// implement DeferredCredentialDatasetProvider to defer issuance.
	Datasets CredentialDatasetProvider
}

// CredentialDatasetProvider provides the Credential Dataset of each credential the Credential Endpoint issues.
type CredentialDatasetProvider interface {
	// GetCredentialDataset returns the Credential Dataset of the credential at index of the Credential Request,
	// bound to holderKey, which is nil when the configuration does not require binding. The key attestation of
	// holderKey, if any, is request.GetKeyAttestations()[index]. It is called once for each credential, so each can carry its own status list index and expiry. ErrCredentialIssuancePending, or a
	// CredentialIssuancePending, defers the whole request; any other error which is not an *RFC6749Error is returned as
	// ErrCredentialRequestDenied.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.2
	// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
	GetCredentialDataset(ctx context.Context, request CredentialRequester, configuration *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (dataset *CredentialDataset, err error)
}

// CredentialDataset is the content of one SD-JWT VC. The library sets 'vct', 'aka_vcts', 'cnf' and 'iat'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3
type CredentialDataset struct {
	// Claims are the claims of the credential. They must not carry 'vct', 'aka_vcts' or 'cnf'; 'iat' is replaced.
	Claims map[string]any

	// Disclosable selects the selectively disclosable claims.
	Disclosable []claimspath.Pointer

	// Decoys is the decoy digest policy.
	Decoys sdjwt.DecoyPolicy

	// AlsoKnownAs is the 'aka_vcts' value. Nil omits the claim.
	AlsoKnownAs []string

	// AllowMissingStatusList permits a 'status' claim without 'status_list'. HAIP Section 6.1.
	AllowMissingStatusList bool

	// StatusID, when not empty, allocates a Status List entry for this credential under the application's identifier
	// and sets the 'status' claim, which Claims must then not carry. Requires CredentialIssuerConfig.Status. One
	// identifier may hold several entries, such as those of a batch.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-6.2
	StatusID string
}

// CredentialIssuerStrategy is the Credential Issuer strategy.
type CredentialIssuerStrategy interface {
	// NewCredentialNonce returns a new 'c_nonce' value.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2
	NewCredentialNonce(ctx context.Context) (nonce string, err error)

	// ValidateCredentialNonce returns an error wrapping ErrInvalidNonce if the 'c_nonce' value was not issued by
	// NewCredentialNonce or has expired.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ValidateCredentialNonce(ctx context.Context, nonce string) (err error)

	// ValidateCredentialProofs validates the key proofs of a Credential Request for the configuration and the
	// authenticated client, which is nil when there is none, and returns the holder keys with their key attestations.
	// It returns an error wrapping ErrInvalidProof for an invalid proof or key attestation and ErrInvalidNonce for an
	// invalid 'c_nonce'. The result has one Attestations entry for each key; when the configuration has
	// KeyAttestationsRequired every key must have one, or the Credential Request fails with a server error. Keys past
	// the batch size are dropped.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.4
	ValidateCredentialProofs(ctx context.Context, client Client, configuration *CredentialConfiguration, proofs *CredentialProofs) (result *CredentialProofResult, err error)

	// NewCredentialOfferHandle returns a new random Credential Offer handle, such as an 'issuer_state' value, a
	// deferred 'transaction_id' or a 'notification_id', and its signature, which is the only part stored. Every handle
	// kind shares this strategy, so storage must keep each kind in its own key space.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	NewCredentialOfferHandle(ctx context.Context) (value, signature string, err error)

	// CredentialOfferHandleSignature returns the signature of a handle issued by NewCredentialOfferHandle, an offer
	// handle, a 'transaction_id' or a 'notification_id' alike, or an error wrapping ErrNotFound when the value was not
	// issued by it.
	CredentialOfferHandleSignature(ctx context.Context, value string) (signature string, err error)
}

// CredentialOfferTxCodeStrategy is implemented by a CredentialIssuerStrategy which signs the 'tx_code' of a
// pre-authorized code, so that only the signature is stored. The pre-authorized code grant requires it for an offer
// with a 'tx_code'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
type CredentialOfferTxCodeStrategy interface {
	// CredentialOfferTxCodeSignatures returns the signatures of the 'tx_code' bound to the signature of its
	// pre-authorized code: first the one under the current secret, which is the one stored, then one under each
	// rotated secret. A presented 'tx_code' is right when one of its signatures is the stored signature.
	CredentialOfferTxCodeSignatures(ctx context.Context, code, txCode string) (signatures []string, err error)
}

// Configuration returns the credential configuration with the identifier, or nil.
func (c *CredentialIssuerConfig) Configuration(id string) *CredentialConfiguration {
	if c == nil {
		return nil
	}

	for _, configuration := range c.Configurations {
		if configuration != nil && configuration.ID == id {
			return configuration
		}
	}

	return nil
}

// ConfigurationByScope returns the credential configuration with the scope, or nil.
func (c *CredentialIssuerConfig) ConfigurationByScope(scope string) *CredentialConfiguration {
	if c == nil || scope == "" {
		return nil
	}

	for _, configuration := range c.Configurations {
		if configuration != nil && configuration.Scope == scope {
			return configuration
		}
	}

	return nil
}

// CredentialConfiguration is a credential configuration supported by the Credential Issuer.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3.2
type CredentialConfiguration struct {
	// ID is the credential configuration identifier, the key in 'credential_configurations_supported'.
	ID string

	// Format is the Credential Format. Defaults to 'dc+sd-jwt', the only supported format.
	Format string

	// Scope is the scope value requesting this credential. Required by HAIP Section 4.1 and unique per configuration.
	Scope string

	// VCT is the SD-JWT VC type.
	VCT string

	// CredentialSigningAlgValuesSupported is the algorithms the Credential Issuer signs the credential with.
	CredentialSigningAlgValuesSupported []string

	// CryptographicBindingMethodsSupported is the binding methods; non-empty requires cryptographic key binding.
	// Only 'jwk' is supported.
	CryptographicBindingMethodsSupported []string

	// ProofSigningAlgValuesSupported is the algorithms of the 'jwt' key proof. Defaults to ES256 when binding is
	// required.
	ProofSigningAlgValuesSupported []jose.SignatureAlgorithm

	// KeyAttestationsRequired requires a key attestation with every key proof and is published as
	// 'key_attestations_required' on each proof type. Nil does not require one. Requires
	// CredentialIssuerConfig.KeyAttestations.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
	KeyAttestationsRequired *KeyAttestationRequirement

	// AttestationProofSigningAlgValuesSupported is the algorithms of the 'attestation' proof type. Non-empty enables
	// the proof type; requires CredentialIssuerConfig.KeyAttestations.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.3
	AttestationProofSigningAlgValuesSupported []jose.SignatureAlgorithm

	// Display is the display properties of the credential, advertised in 'credential_metadata'.
	Display []CredentialDisplay

	// Claims is the claims descriptions of the credential, advertised in 'credential_metadata'.
	Claims []CredentialClaimDescription

	// Extra is the additional parameters of the credential configuration. A key naming a parameter this type defines
	// is an error.
	Extra map[string]any
}

// RequiresBinding returns true if the credential requires cryptographic key binding.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func (c *CredentialConfiguration) RequiresBinding() bool {
	return c != nil && len(c.CryptographicBindingMethodsSupported) != 0
}

// CredentialIssuerDisplay is the display properties of the Credential Issuer for a language.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialIssuerDisplay struct {
	Name   string          `json:"name,omitempty"`
	Locale string          `json:"locale,omitempty"`
	Logo   *CredentialLogo `json:"logo,omitempty"`
}

// CredentialDisplay is the display properties of a credential for a language.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialDisplay struct {
	Name            string          `json:"name"`
	Locale          string          `json:"locale,omitempty"`
	Logo            *CredentialLogo `json:"logo,omitempty"`
	Description     string          `json:"description,omitempty"`
	BackgroundColor string          `json:"background_color,omitempty"`
	BackgroundImage *CredentialLogo `json:"background_image,omitempty"`
	TextColor       string          `json:"text_color,omitempty"`
}

// CredentialLogo is a logo or background image.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialLogo struct {
	URI     string `json:"uri"`
	AltText string `json:"alt_text,omitempty"`
}

// CredentialClaimDescription is a claims description object.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-B.2
type CredentialClaimDescription struct {
	Path      claimspath.Pointer       `json:"path"`
	Mandatory bool                     `json:"mandatory,omitempty"`
	Display   []CredentialClaimDisplay `json:"display,omitempty"`
}

// CredentialClaimDisplay is the display properties of a claim for a language.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-B.2
type CredentialClaimDisplay struct {
	Name   string `json:"name,omitempty"`
	Locale string `json:"locale,omitempty"`
}

// ValidateCredentialIssuerConfig returns an error wrapping ErrServerError for a Credential Issuer configuration that
// must not be published or used.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.1
func ValidateCredentialIssuerConfig(issuer string, config *CredentialIssuerConfig) (err error) {
	if config == nil {
		return errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer is not configured."))
	}

	// OpenID4VCI 1.0 Section 12.2.1.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The Credential Issuer Identifier must be an https URL.
	if !isCredentialIssuerURL(issuer, false) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer identifier '%s' must be an absolute 'https' URL without a query or fragment component.", issuer))
	}

	if len(config.Configurations) == 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no credential configurations."))
	}

	for _, validate := range []func(config *CredentialIssuerConfig) error{
		validateCredentialIssuerEndpoints,
		validateCredentialIssuerDeferral,
		validateCredentialIssuerNotification,
		validateCredentialIssuerEncryption,
		validateCredentialIssuerSignedMetadata,
		validateCredentialIssuerDisplay,
		validateCredentialIssuerKeyAttestations,
		validateCredentialIssuerStatus,
	} {
		if err = validate(config); err != nil {
			return err
		}
	}

	ids := make(map[string]struct{}, len(config.Configurations))
	scopes := make(map[string]struct{}, len(config.Configurations))

	for i, configuration := range config.Configurations {
		if configuration == nil {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration at index %d is nil.", i))
		}

		if configuration.ID == "" {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration at index %d has no identifier.", i))
		}

		// ASVS v5.0.0-2.2.3: Combined values must be consistent. The identifier of a configuration is unique, so a
		// request can not match two.
		if _, ok := ids[configuration.ID]; ok {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' is defined more than once.", configuration.ID))
		}

		ids[configuration.ID] = struct{}{}

		// HAIP Section 4.1.
		if configuration.Scope == "" {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has no scope.", configuration.ID))
		}

		// RFC 6749 Section 3.3.
		// ASVS v5.0.0-2.2.1: Values must have the expected characters. The scope must be one valid scope token.
		if !isCredentialScopeToken(configuration.Scope) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the scope '%s' which is not a single scope token.", configuration.ID, configuration.Scope))
		}

		// ASVS v5.0.0-2.2.3: Combined values must be consistent. A scope grants exactly one configuration.
		if _, ok := scopes[configuration.Scope]; ok {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the scope '%s' of another credential configuration.", configuration.ID, configuration.Scope))
		}

		scopes[configuration.Scope] = struct{}{}

		if err = validateCredentialConfiguration(configuration); err != nil {
			return err
		}

		if err = validateCredentialConfigurationKeyAttestations(config, configuration); err != nil {
			return err
		}
	}

	return nil
}

func validateCredentialIssuerEndpoints(config *CredentialIssuerConfig) (err error) {
	// OpenID4VCI 1.0 Section 12.2.4.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	if !isCredentialIssuerURL(config.CredentialEndpoint, true) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Endpoint '%s' must be an absolute 'https' URL without a fragment component.", config.CredentialEndpoint))
	}

	// HAIP Section 4.1.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL, and is required when keys
	// are bound.
	if (config.NonceEndpoint != "" || slices.ContainsFunc(config.Configurations, (*CredentialConfiguration).RequiresBinding)) && !isCredentialIssuerURL(config.NonceEndpoint, true) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Nonce Endpoint '%s' must be an absolute 'https' URL without a fragment component.", config.NonceEndpoint))
	}

	// OpenID4VCI 1.0 Section 4.1.3.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	if config.CredentialOfferEndpoint != "" && !isCredentialIssuerURL(config.CredentialOfferEndpoint, false) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Offer Endpoint '%s' must be an absolute 'https' URL without a query or fragment component.", config.CredentialOfferEndpoint))
	}

	if config.OfferLifespan < 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The Credential Offer lifespan must not be negative."))
	}

	// OpenID4VCI 1.0 Section 13.6.
	// ASVS v5.0.0-6.5.4: An out-of-band code needs 20 bits of entropy, which 6 digits are accepted for. The minimum
	// enforced is 4 digits, so TxCodeLength must stay at its default of 6 or more to meet this.
	if config.TxCodeLength != 0 && config.TxCodeLength < credentialOfferTxCodeMinLength {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Offer 'tx_code' length %d must be %d or greater.", config.TxCodeLength, credentialOfferTxCodeMinLength))
	}

	// ASVS v5.0.0-6.6.3: An out-of-band code must be protected against brute force. The number of attempts can not be
	// configured as unlimited.
	if config.TxCodeMaxAttempts < 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The Credential Offer 'tx_code' maximum attempts must not be negative."))
	}

	if config.BatchSize != 0 && config.BatchSize < 2 {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer batch size %d must be 2 or greater.", config.BatchSize))
	}

	return nil
}

func validateCredentialIssuerDeferral(config *CredentialIssuerConfig) (err error) {
	// OpenID4VCI 1.0 Section 12.2.4.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	if config.DeferredCredentialEndpoint != "" && !isCredentialIssuerURL(config.DeferredCredentialEndpoint, true) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Deferred Credential Endpoint '%s' must be an absolute 'https' URL without a fragment component.", config.DeferredCredentialEndpoint))
	}

	if config.DeferredLifespan < 0 || config.DeferredInterval < 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The deferred issuance lifespan and interval must not be negative."))
	}

	return nil
}

func validateCredentialIssuerNotification(config *CredentialIssuerConfig) (err error) {
	// OpenID4VCI 1.0 Section 12.2.4.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	if config.NotificationEndpoint != "" && !isCredentialIssuerURL(config.NotificationEndpoint, true) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Notification Endpoint '%s' must be an absolute 'https' URL without a fragment component.", config.NotificationEndpoint))
	}

	if config.NotificationLifespan < 0 {
		return errorsx.WithStack(ErrServerError.WithDebug("The notification lifespan must not be negative."))
	}

	return nil
}

func validateCredentialIssuerDisplay(config *CredentialIssuerConfig) (err error) {
	if locale, ok := duplicateLocale(config.Display, func(display CredentialIssuerDisplay) string { return display.Locale }); ok {
		return errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer display has more than one object for the locale '%s'.", locale))
	}

	for _, display := range config.Display {
		if display.Logo != nil && display.Logo.URI == "" {
			return errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer display logo has no URI."))
		}
	}

	return nil
}

func validateCredentialConfiguration(configuration *CredentialConfiguration) (err error) {
	if configuration.Format != FormatSDJWTVC {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the unsupported format '%s'.", configuration.ID, configuration.Format))
	}

	// OpenID4VCI 1.0 Appendix A.3.2.
	if configuration.VCT == "" {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has no 'vct'.", configuration.ID))
	}

	if err = validateCredentialConfigurationBinding(configuration); err != nil {
		return err
	}

	if err = validateCredentialConfigurationDisplay(configuration); err != nil {
		return err
	}

	if err = validateCredentialClaimDescriptions(configuration); err != nil {
		return err
	}

	for name := range configuration.Extra {
		if isCredentialConfigurationMetadataParameter(name) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' extra parameter '%s' collides with a defined parameter.", configuration.ID, name))
		}
	}

	return nil
}

func validateCredentialConfigurationBinding(configuration *CredentialConfiguration) (err error) {
	for _, method := range configuration.CryptographicBindingMethodsSupported {
		if method != CredentialBindingMethodJWK {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the unsupported cryptographic binding method '%s'.", configuration.ID, method))
		}
	}

	// OpenID4VCI 1.0 Section 12.2.4.
	if configuration.RequiresBinding() != (len(configuration.ProofSigningAlgValuesSupported) != 0) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' must have proof signing algorithms if and only if it has cryptographic binding methods.", configuration.ID))
	}

	// OpenID4VCI 1.0 Appendix F.1.
	for _, alg := range configuration.ProofSigningAlgValuesSupported {
		// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may be used, and never none. Symmetric algorithms are refused
		// as well.
		if string(alg) == jwt.JSONWebTokenAlgNone || jwt.IsSignedJWTClientSecretAlgStr(string(alg)) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the proof signing algorithm '%s' which is not an asymmetric algorithm.", configuration.ID, alg))
		}

		// ASVS v5.0.0-9.1.2: Only algorithms of the allowlist of the library may be configured.
		if !slices.Contains(jwt.SignatureAlgorithms, alg) && !slices.Contains(jwt.MLDSASignatureAlgorithms, alg) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the proof signing algorithm '%s' which is not a supported signature algorithm.", configuration.ID, alg))
		}
	}

	return nil
}

func validateCredentialIssuerKeyAttestations(config *CredentialIssuerConfig) (err error) {
	// ASVS v5.0.0-9.1.3: Keys must come from a trusted source. Key attestations can not be enabled without trust
	// anchors.
	if config.KeyAttestations != nil && reflection.IsNil(config.KeyAttestations.Anchors) {
		return errorsx.WithStack(ErrServerError.WithDebug("The key attestation configuration has no trust anchors."))
	}

	return nil
}

func validateCredentialIssuerStatus(config *CredentialIssuerConfig) (err error) {
	status := config.Status

	switch {
	case status == nil:
		return nil
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	case !isCredentialIssuerURL(status.Endpoint, false):
		return errorsx.WithStack(ErrServerError.WithDebugf("The Status List endpoint '%s' must be an absolute 'https' URL without a query or fragment component.", status.Endpoint))
	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	case status.AggregationEndpoint != "" && !isCredentialIssuerURL(status.AggregationEndpoint, true):
		// Token Status List Section 9.1.
		return errorsx.WithStack(ErrServerError.WithDebugf("The Status List Aggregation endpoint '%s' must be an absolute 'https' URL without a fragment component.", status.AggregationEndpoint))
	case reflection.IsNil(status.Keys):
		return errorsx.WithStack(ErrServerError.WithDebug("The status list configuration has no signing key provider."))
	// ASVS v5.0.0-9.2.1: A token must have a validity time span. A Status List Token always expires.
	case status.TokenLifespan <= 0:
		return errorsx.WithStack(ErrServerError.WithDebug("The Status List Token lifespan must be positive."))
	// ASVS v5.0.0-9.2.1: A token must only be used in its time span. The time a token is cached for is less than its
	// lifetime.
	case status.TokenTTL <= 0 || status.TokenTTL%time.Second != 0 || status.TokenTTL >= status.TokenLifespan:
		// Token Status List Section 5.1.
		return errorsx.WithStack(ErrServerError.WithDebug("The Status List Token 'ttl' must be a positive whole number of seconds less than the token lifespan."))
	default:
		return validateCredentialStatusList(status)
	}
}

func validateCredentialStatusList(status *CredentialStatusConfig) (err error) {
	// Token Status List Section 4.1.
	if status.Bits != 1 && status.Bits != 2 && status.Bits != 4 && status.Bits != 8 {
		return errorsx.WithStack(ErrServerError.WithDebugf("The status list bits %d must be 1, 2, 4 or 8.", status.Bits))
	}

	perByte := uint64(8 / status.Bits)

	switch {
	case status.Size == 0 || status.Size%perByte != 0:
		return errorsx.WithStack(ErrServerError.WithDebugf("The status list size %d must be a positive whole number of bytes at %d bits.", status.Size, status.Bits))
	// ASVS v5.0.0-15.2.2: Costly work must be bounded. The size of a list is limited.
	case status.Size/perByte > statuslist.DefaultMaxListBytes:
		// Token Status List Section 11.1.
		return errorsx.WithStack(ErrServerError.WithDebugf("The status list size %d must not exceed %d bytes uncompressed.", status.Size, statuslist.DefaultMaxListBytes))
	// ASVS v5.0.0-2.2.1: Values must be within their range. This also keeps the index limit from overflowing.
	case status.FillPercent < 1 || status.FillPercent > 100:
		return errorsx.WithStack(ErrServerError.WithDebugf("The status list fill percentage %d must be between 1 and 100.", status.FillPercent))
	default:
		return nil
	}
}

func validateCredentialConfigurationKeyAttestations(config *CredentialIssuerConfig, configuration *CredentialConfiguration) (err error) {
	if configuration.KeyAttestationsRequired == nil && len(configuration.AttestationProofSigningAlgValuesSupported) == 0 {
		return nil
	}

	if config.KeyAttestations == nil {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' uses key attestations but the Credential Issuer has no key attestation configuration.", configuration.ID))
	}

	// OpenID4VCI 1.0 Section 12.2.4: 'proof_types_supported' is present if and only if binding is required.
	if !configuration.RequiresBinding() {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' uses key attestations but does not require cryptographic binding.", configuration.ID))
	}

	// OpenID4VCI 1.0 Appendix D.1.
	for _, alg := range configuration.AttestationProofSigningAlgValuesSupported {
		// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may be used, and never none. Symmetric algorithms are refused
		// as well.
		if string(alg) == jwt.JSONWebTokenAlgNone || jwt.IsSignedJWTClientSecretAlgStr(string(alg)) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the attestation proof signing algorithm '%s' which is not an asymmetric algorithm.", configuration.ID, alg))
		}

		// ASVS v5.0.0-9.1.2: Only algorithms of the allowlist of the library may be configured.
		if !slices.Contains(jwt.SignatureAlgorithms, alg) && !slices.Contains(jwt.MLDSASignatureAlgorithms, alg) {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has the attestation proof signing algorithm '%s' which is not a supported JWS algorithm.", configuration.ID, alg))
		}
	}

	if requirement := configuration.KeyAttestationsRequired; requirement != nil && (slices.Contains(requirement.KeyStorage, "") || slices.Contains(requirement.UserAuthentication, "")) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' key attestation requirement has an empty value.", configuration.ID))
	}

	return nil
}

func validateCredentialConfigurationDisplay(configuration *CredentialConfiguration) (err error) {
	if locale, ok := duplicateLocale(configuration.Display, func(display CredentialDisplay) string { return display.Locale }); ok {
		return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' display has more than one object for the locale '%s'.", configuration.ID, locale))
	}

	for _, display := range configuration.Display {
		switch {
		case display.Name == "":
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' display has no name.", configuration.ID))
		case display.Logo != nil && display.Logo.URI == "":
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' display logo has no URI.", configuration.ID))
		case display.BackgroundImage != nil && display.BackgroundImage.URI == "":
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' display background image has no URI.", configuration.ID))
		}
	}

	return nil
}

// validateCredentialClaimDescriptions applies OpenID4VCI 1.0 Appendix B.2 and B.3.
func validateCredentialClaimDescriptions(configuration *CredentialConfiguration) (err error) {
	for i, claim := range configuration.Claims {
		if err = claim.Path.Validate(); err != nil {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' claim at index %d has an invalid path: %s.", configuration.ID, i, err))
		}

		if locale, ok := duplicateLocale(claim.Display, func(display CredentialClaimDisplay) string { return display.Locale }); ok {
			return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' claim at index %d display has more than one object for the locale '%s'.", configuration.ID, i, locale))
		}

		for j := range i {
			if isContradictoryClaimsPath(configuration.Claims[j].Path, claim.Path) {
				return errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' claims at index %d and %d are repeated or contradictory.", configuration.ID, j, i))
			}
		}
	}

	return nil
}

// isContradictoryClaimsPath returns true if the pointers address the same claim, or address the same claim as both an
// array and an object, or address the same array with both null and an index.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-B.3
func isContradictoryClaimsPath(a, b claimspath.Pointer) bool {
	n := min(len(a), len(b))

	for i := range n {
		x, y := a[i], b[i]

		switch {
		case x.IsKey() && y.IsKey():
			if x.KeyName() != y.KeyName() {
				return false
			}
		case x.IsIndex() && y.IsIndex():
			if x.IndexValue() != y.IndexValue() {
				return false
			}
		case x.IsWildcard() && y.IsWildcard():
			continue
		default:
			return true
		}
	}

	return len(a) == len(b)
}

// duplicateLocale returns the first repeated locale, compared case-insensitively.
//
// See: https://datatracker.ietf.org/doc/html/rfc5646#section-2.1.1
func duplicateLocale[T any](displays []T, locale func(display T) string) (duplicate string, ok bool) {
	seen := make(map[string]struct{}, len(displays))

	for _, display := range displays {
		value := locale(display)
		key := strings.ToLower(value)

		if _, ok = seen[key]; ok {
			return value, true
		}

		seen[key] = struct{}{}
	}

	return "", false
}

// isCredentialScopeToken returns true if the value is one scope-token.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.3
func isCredentialScopeToken(value string) bool {
	if value == "" {
		return false
	}

	for i := range len(value) {
		// ASVS v5.0.0-2.2.1: Values must have the expected characters. Only those RFC 6749 permits in a scope are
		// accepted.
		if c := value[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}

	return true
}

func isCredentialIssuerURL(value string, query bool) bool {
	u, err := url.Parse(value)
	if err != nil {
		return false
	}

	switch {
	// ASVS v5.0.0-12.2.1, v5.0.0-1.2.2: External services must use TLS and only safe URL schemes. The URL must use
	// https, without user information or a fragment.
	case u.Scheme != consts.SchemeHTTPS, u.Host == "", u.User != nil, strings.Contains(value, "#"):
		return false
	case !query && (u.RawQuery != "" || u.ForceQuery):
		return false
	default:
		return true
	}
}

func cloneCredentialIssuerConfig(config *CredentialIssuerConfig) *CredentialIssuerConfig {
	cfg := *config

	cfg.Display = slices.Clone(cfg.Display)
	cfg.Encryption = cloneCredentialEncryptionConfig(config.Encryption)

	if config.KeyAttestations != nil {
		attestations := *config.KeyAttestations
		cfg.KeyAttestations = &attestations
	}

	if config.Status != nil {
		status := *config.Status
		cfg.Status = &status
	}

	cfg.Configurations = make([]*CredentialConfiguration, len(config.Configurations))

	for i, configuration := range config.Configurations {
		if configuration == nil {
			continue
		}

		c := *configuration

		c.CredentialSigningAlgValuesSupported = slices.Clone(c.CredentialSigningAlgValuesSupported)
		c.CryptographicBindingMethodsSupported = slices.Clone(c.CryptographicBindingMethodsSupported)
		c.ProofSigningAlgValuesSupported = slices.Clone(c.ProofSigningAlgValuesSupported)
		c.AttestationProofSigningAlgValuesSupported = slices.Clone(c.AttestationProofSigningAlgValuesSupported)

		if requirement := configuration.KeyAttestationsRequired; requirement != nil {
			c.KeyAttestationsRequired = &KeyAttestationRequirement{KeyStorage: slices.Clone(requirement.KeyStorage), UserAuthentication: slices.Clone(requirement.UserAuthentication)}
		}

		c.Display = slices.Clone(c.Display)
		c.Claims = slices.Clone(c.Claims)

		cfg.Configurations[i] = &c
	}

	return &cfg
}
