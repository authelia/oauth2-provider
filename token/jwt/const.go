// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/hpke"
	"regexp"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
)

// securityEventMaxExponent bounds the exponent of a JSON number which is converted exactly, as the size of the result
// grows with it.
// ASVS v5.0.0-15.2.2: Expensive work is bounded. A number in a security event cannot use memory without limit.
const securityEventMaxExponent = 1000

const (
	// SigningMethodNone is the none signature algorithm, meaning an unsecured JWT.
	SigningMethodNone = jose.SignatureAlgorithm(JSONWebTokenAlgNone)

	// UnsafeAllowNoneSignatureType is unsafe to use and should be use to correctly sign and verify alg:none JWT tokens.
	UnsafeAllowNoneSignatureType unsafeNoneMagicConstant = "none signing method allowed"
)

const (
	// ClaimJWTID is the jti claim name.
	ClaimJWTID = consts.ClaimJWTID
	// ClaimSessionID is the sid claim name.
	ClaimSessionID = consts.ClaimSessionID
	// ClaimIssuedAt is the iat claim name.
	ClaimIssuedAt = consts.ClaimIssuedAt
	// ClaimNotBefore is the nbf claim name.
	ClaimNotBefore = consts.ClaimNotBefore
	// ClaimRequestedAt is the rat claim name.
	ClaimRequestedAt = consts.ClaimRequestedAt
	// ClaimExpirationTime is the exp claim name.
	ClaimExpirationTime = consts.ClaimExpirationTime
	// ClaimAuthenticationTime is the auth_time claim name.
	ClaimAuthenticationTime = consts.ClaimAuthenticationTime
	// ClaimIssuer is the iss claim name.
	ClaimIssuer = consts.ClaimIssuer
	// ClaimSubject is the sub claim name.
	ClaimSubject = consts.ClaimSubject
	// ClaimAudience is the aud claim name.
	ClaimAudience = consts.ClaimAudience
	// ClaimGroups is the groups claim name.
	ClaimGroups = consts.ClaimGroups
	// ClaimFullName is the name claim name.
	ClaimFullName = consts.ClaimFullName
	// ClaimPreferredUsername is the preferred_username claim name.
	ClaimPreferredUsername = consts.ClaimPreferredUsername
	// ClaimPreferredEmail is the email claim name.
	ClaimPreferredEmail = consts.ClaimPreferredEmail
	// ClaimEmailVerified is the email_verified claim name.
	ClaimEmailVerified = consts.ClaimEmailVerified
	// ClaimAuthorizedParty is the azp claim name.
	ClaimAuthorizedParty = consts.ClaimAuthorizedParty
	// ClaimAuthenticationContextClassReference is the acr claim name.
	ClaimAuthenticationContextClassReference = consts.ClaimAuthenticationContextClassReference
	// ClaimAuthenticationMethodsReference is the amr claim name.
	ClaimAuthenticationMethodsReference = consts.ClaimAuthenticationMethodsReference
	// ClaimClientIdentifier is the client_id claim name.
	ClaimClientIdentifier = consts.ClaimClientIdentifier
	// ClaimScope is the scope claim name.
	ClaimScope = consts.ClaimScope
	// ClaimScopeNonStandard is the scp claim name.
	ClaimScopeNonStandard = consts.ClaimScopeNonStandard
	// ClaimExtra is the ext claim name.
	ClaimExtra = consts.ClaimExtra
	// ClaimActive is the active claim name.
	ClaimActive = consts.ClaimActive
	// ClaimUsername is the username claim name.
	ClaimUsername = consts.ClaimUsername
	// ClaimTokenIntrospection is the token_introspection claim name.
	ClaimTokenIntrospection = consts.ClaimTokenIntrospection
	// ClaimAccessTokenHash is the at_hash claim name.
	ClaimAccessTokenHash = consts.ClaimAccessTokenHash
	// ClaimCodeHash is the c_hash claim name.
	ClaimCodeHash = consts.ClaimCodeHash
	// ClaimStateHash is the s_hash claim name.
	ClaimStateHash = consts.ClaimStateHash
	// ClaimNonce is the nonce claim name.
	ClaimNonce = consts.ClaimNonce
	// ClaimAuthorizedActor is the may_act claim name.
	ClaimAuthorizedActor = consts.ClaimAuthorizedActor
	// ClaimActor is the act claim name.
	ClaimActor = consts.ClaimActor
	// ClaimEvents is the events claim name.
	ClaimEvents = consts.ClaimEvents
	// ClaimSubjectIdentifier is the sub_id claim name.
	ClaimSubjectIdentifier = consts.ClaimSubjectIdentifier
	// ClaimTransaction is the txn claim name.
	ClaimTransaction = consts.ClaimTransaction
	// ClaimEventBackChannelLogout is the back-channel logout event identifier used as a key of the events claim.
	ClaimEventBackChannelLogout = consts.ClaimEventBackChannelLogout
	// ClaimConfirmation is the cnf claim name.
	ClaimConfirmation = consts.ClaimConfirmation
	// ClaimAuthorizationDetails is the authorization_details claim name.
	ClaimAuthorizationDetails = consts.ClaimAuthorizationDetails
	// ClaimConfirmationJWKThumbprint is the jkt claim name.
	ClaimConfirmationJWKThumbprint = consts.ClaimConfirmationJWKThumbprint
	// ClaimConfirmationX509SHA256Thumbprint is the x5t#S256 claim name.
	ClaimConfirmationX509SHA256Thumbprint = consts.ClaimConfirmationX509SHA256Thumbprint
	// ClaimHTTPMethod is the htm claim name.
	ClaimHTTPMethod = consts.ClaimHTTPMethod
	// ClaimHTTPURI is the htu claim name.
	ClaimHTTPURI = consts.ClaimHTTPURI
	// ClaimDPoPAccessTokenHash is the ath claim name.
	ClaimDPoPAccessTokenHash = consts.ClaimDPoPAccessTokenHash
	// ClaimConfirmationJWK is the jwk claim name.
	ClaimConfirmationJWK = consts.ClaimConfirmationJWK
	// ClaimDPoPCodeHash is the c_s256 claim name.
	ClaimDPoPCodeHash = consts.ClaimDPoPCodeHash
)

const (
	// JSONWebTokenHeaderKeyIdentifier is the kid header parameter name.
	JSONWebTokenHeaderKeyIdentifier = consts.JSONWebTokenHeaderKeyIdentifier
	// JSONWebTokenHeaderAlgorithm is the alg header parameter name.
	JSONWebTokenHeaderAlgorithm = consts.JSONWebTokenHeaderAlgorithm
	// JSONWebTokenHeaderEncryptionAlgorithm is the enc header parameter name.
	JSONWebTokenHeaderEncryptionAlgorithm = consts.JSONWebTokenHeaderEncryptionAlgorithm
	// JSONWebTokenHeaderCompressionAlgorithm is the zip header parameter name.
	JSONWebTokenHeaderCompressionAlgorithm = consts.JSONWebTokenHeaderCompressionAlgorithm
	// JSONWebTokenHeaderPBES2Count is the p2c header parameter name.
	JSONWebTokenHeaderPBES2Count = consts.JSONWebTokenHeaderPBES2Count

	// JSONWebTokenHeaderType is the typ header parameter name.
	JSONWebTokenHeaderType = consts.JSONWebTokenHeaderType
	// JSONWebTokenHeaderContentType is the cty header parameter name.
	JSONWebTokenHeaderContentType = consts.JSONWebTokenHeaderContentType
)

const (
	// JSONWebTokenUseSignature is the sig public key use value.
	JSONWebTokenUseSignature = consts.JSONWebTokenUseSignature
	// JSONWebTokenUseEncryption is the enc public key use value.
	JSONWebTokenUseEncryption = consts.JSONWebTokenUseEncryption
)

const (
	// JSONWebTokenTypeJWT is the JWT type header value.
	JSONWebTokenTypeJWT = consts.JSONWebTokenTypeJWT

	// JSONWebTokenTypeAccessToken represents the JWT type value for a JWT Profile Access Token.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc9068#section-2.1
	JSONWebTokenTypeAccessToken = consts.JSONWebTokenTypeAccessToken

	// JSONWebTokenTypeLogoutToken represents the JWT type value for OpenID Connect Back-Channel Logout 1.0.
	//
	// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken
	JSONWebTokenTypeLogoutToken = consts.JSONWebTokenTypeLogoutToken

	// JSONWebTokenTypeJWTSecuredAuthorizationRequest represents the JWT type value for JWT Secured Authorization Requests.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9101.html#section-4
	JSONWebTokenTypeJWTSecuredAuthorizationRequest = consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest

	// JSONWebTokenTypeClientAuthentication represents the JWT type value for Client Assertions.
	//
	// See: https://www.rfc-editor.org/rfc/rfc10070#section-4
	JSONWebTokenTypeClientAuthentication = consts.JSONWebTokenTypeClientAuthentication

	// JSONWebTokenTypeTokenIntrospection represents the JWT type value for a JWT Response for OAuth Token Introspection.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9701.html#section-5
	JSONWebTokenTypeTokenIntrospection = consts.JSONWebTokenTypeTokenIntrospection

	// JSONWebTokenTypeDPoP represents the JWT type value for a DPoP proof JWT.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9449#section-4.2
	JSONWebTokenTypeDPoP = consts.JSONWebTokenTypeDPoP

	// JSONWebTokenTypeDPoPIDToken represents the JWT type value for a key-bound ID Token.
	//
	// See: https://openid.net/specs/openid-connect-key-binding-1_0.html#section-4
	JSONWebTokenTypeDPoPIDToken = consts.JSONWebTokenTypeDPoPIDToken

	// JSONWebTokenTypeOpenID4VCIProof represents the JWT type value for an OpenID4VCI jwt key proof.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
	JSONWebTokenTypeOpenID4VCIProof = consts.JSONWebTokenTypeOpenID4VCIProof

	// JSONWebTokenTypeKeyAttestation represents the JWT type value for an OpenID4VCI key attestation.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
	JSONWebTokenTypeKeyAttestation = consts.JSONWebTokenTypeKeyAttestation

	// JSONWebTokenTypeSecurityEventToken represents the JWT type value for a Security Event Token.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8417.html#section-2.3
	JSONWebTokenTypeSecurityEventToken = consts.JSONWebTokenTypeSecurityEventToken
)

const (
	// JSONWebTokenAlgNone is the none algorithm value, meaning an unsecured JWT.
	JSONWebTokenAlgNone = consts.JSONWebTokenAlgNone
)

// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A date beyond this limit is set to it before it is converted.
const numericDateSecondsLimit = float64(1 << 62)

const (
	// DefaultJWEPBES2CountMinimum is the default smallest accepted 'p2c' header value of a JWE using a password based
	// key algorithm.
	// DEFAULT MISS ASVS v5.0.0-11.4.4: Keys derived from passwords need enough PBKDF2 iterations, which are 600,000
	// with SHA-256 and 210,000 with SHA-512. A JWE from a client is accepted from 200,000. JWEPBES2CountMinimum raises
	// this.
	DefaultJWEPBES2CountMinimum = 200000

	// DefaultJWEPBES2CountMaximum is the default largest accepted 'p2c' header value of a JWE using a password based
	// key algorithm. The value is chosen by the sender and sets the number of PBKDF2 iterations performed before the
	// JWE can be authenticated, so it is bounded to limit the work a party that is not yet authenticated can cause.
	// ASVS v5.0.0-15.2.2: Expensive work is bounded. The sender cannot choose more than this number of iterations.
	DefaultJWEPBES2CountMaximum = 600000
)

const (
	// SecurityEventTypeCAEPSessionRevoked is the event type URI of the CAEP session revoked security event.
	SecurityEventTypeCAEPSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	// SecurityEventTypeCAEPTokenClaimsChange is the event type URI of the CAEP token claims change security event.
	SecurityEventTypeCAEPTokenClaimsChange = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change" //nolint:gosec // G101: event type URI, not a credential.
	// SecurityEventTypeCAEPCredentialChange is the event type URI of the CAEP credential change security event.
	SecurityEventTypeCAEPCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change" //nolint:gosec // G101: event type URI, not a credential.
	// SecurityEventTypeCAEPAssuranceLevelChange is the event type URI of the CAEP assurance level change security event.
	SecurityEventTypeCAEPAssuranceLevelChange = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change" //nolint:gosec // G101: event type URI, not a credential.
	// SecurityEventTypeCAEPDeviceComplianceChange is the event type URI of the CAEP device compliance change security event.
	SecurityEventTypeCAEPDeviceComplianceChange = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
	// SecurityEventTypeCAEPSessionEstablished is the event type URI of the CAEP session established security event.
	SecurityEventTypeCAEPSessionEstablished = "https://schemas.openid.net/secevent/caep/event-type/session-established"
	// SecurityEventTypeCAEPSessionPresented is the event type URI of the CAEP session presented security event.
	SecurityEventTypeCAEPSessionPresented = "https://schemas.openid.net/secevent/caep/event-type/session-presented"
	// SecurityEventTypeCAEPRiskLevelChange is the event type URI of the CAEP risk level change security event.
	SecurityEventTypeCAEPRiskLevelChange = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"
	// SecurityEventTypeSSFVerification is the event type URI of the SSF verification security event.
	SecurityEventTypeSSFVerification = "https://schemas.openid.net/secevent/ssf/event-type/verification"
	// SecurityEventTypeSSFStreamUpdated is the event type URI of the SSF stream updated security event.
	SecurityEventTypeSSFStreamUpdated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
)

// The initiating_entity values (CAEP 1.0 Section 2).
const (
	// SecurityEventInitiatingEntityAdmin means an administrative action triggered the event (CAEP 1.0 Section 2).
	SecurityEventInitiatingEntityAdmin = "admin"
	// SecurityEventInitiatingEntityUser means an end-user action triggered the event (CAEP 1.0 Section 2).
	SecurityEventInitiatingEntityUser = "user"
	// SecurityEventInitiatingEntityPolicy means a policy evaluation triggered the event (CAEP 1.0 Section 2).
	SecurityEventInitiatingEntityPolicy = "policy"
	// SecurityEventInitiatingEntitySystem means a system or platform assertion triggered the event (CAEP 1.0 Section
	// 2).
	SecurityEventInitiatingEntitySystem = "system"
)

// The credential_type values (CAEP 1.0 Section 3.3.1). The set is open to any other value the Transmitter and the
// Receiver both support.
const (
	// CAEPCredentialTypePassword is the credential_type value for a password (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypePassword = "password"
	// CAEPCredentialTypePIN is the credential_type value for a PIN (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypePIN = "pin"
	// CAEPCredentialTypeX509 is the credential_type value for an X.509 certificate (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypeX509 = "x509"
	// CAEPCredentialTypeFIDO2Platform is the credential_type value for a FIDO2 platform authenticator (CAEP 1.0
	// Section 3.3.1).
	CAEPCredentialTypeFIDO2Platform = "fido2-platform"
	// CAEPCredentialTypeFIDO2Roaming is the credential_type value for a FIDO2 roaming authenticator (CAEP 1.0 Section
	// 3.3.1).
	CAEPCredentialTypeFIDO2Roaming = "fido2-roaming"
	// CAEPCredentialTypeFIDOU2F is the credential_type value for a FIDO U2F authenticator (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypeFIDOU2F = "fido-u2f"
	// CAEPCredentialTypeVerifiableCredential is the credential_type value for a verifiable credential (CAEP 1.0
	// Section 3.3.1).
	CAEPCredentialTypeVerifiableCredential = "verifiable-credential" //nolint:gosec // G101: credential type name, not a credential.
	// CAEPCredentialTypePhoneVoice is the credential_type value for a phone voice call (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypePhoneVoice = "phone-voice"
	// CAEPCredentialTypePhoneSMS is the credential_type value for a phone text message (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypePhoneSMS = "phone-sms"
	// CAEPCredentialTypeApp is the credential_type value for an application (CAEP 1.0 Section 3.3.1).
	CAEPCredentialTypeApp = "app"
)

// The change_type values (CAEP 1.0 Section 3.3.1).
const (
	// CAEPChangeTypeCreate is the change_type value for a credential that was created (CAEP 1.0 Section 3.3.1).
	CAEPChangeTypeCreate = "create"
	// CAEPChangeTypeRevoke is the change_type value for a credential that was revoked (CAEP 1.0 Section 3.3.1).
	CAEPChangeTypeRevoke = "revoke"
	// CAEPChangeTypeUpdate is the change_type value for a credential that was updated (CAEP 1.0 Section 3.3.1).
	CAEPChangeTypeUpdate = "update"
	// CAEPChangeTypeDelete is the change_type value for a credential that was deleted (CAEP 1.0 Section 3.3.1).
	CAEPChangeTypeDelete = "delete"
)

// The change_direction values (CAEP 1.0 Section 3.4.1).
const (
	// CAEPChangeDirectionIncrease is the change_direction value for an assurance level that increased (CAEP 1.0 Section
	// 3.4.1).
	CAEPChangeDirectionIncrease = "increase"
	// CAEPChangeDirectionDecrease is the change_direction value for an assurance level that decreased (CAEP 1.0 Section
	// 3.4.1).
	CAEPChangeDirectionDecrease = "decrease"
)

// The device compliance status values (CAEP 1.0 Section 3.5.1).
const (
	// CAEPDeviceComplianceCompliant is the status value for a device that is compliant (CAEP 1.0 Section 3.5.1).
	CAEPDeviceComplianceCompliant = "compliant"
	// CAEPDeviceComplianceNotCompliant is the status value for a device that is not compliant (CAEP 1.0 Section 3.5.1).
	CAEPDeviceComplianceNotCompliant = "not-compliant"
)

// The risk level values (CAEP 1.0 Section 3.8.1).
const (
	// CAEPRiskLevelLow is the risk level value 'LOW' (CAEP 1.0 Section 3.8.1).
	CAEPRiskLevelLow = "LOW"
	// CAEPRiskLevelMedium is the risk level value 'MEDIUM' (CAEP 1.0 Section 3.8.1).
	CAEPRiskLevelMedium = "MEDIUM"
	// CAEPRiskLevelHigh is the risk level value 'HIGH' (CAEP 1.0 Section 3.8.1).
	CAEPRiskLevelHigh = "HIGH"
)

// The stream status values (SSF 1.0 Section 8.1.2.1).
const (
	// SSFStreamStatusEnabled means the Transmitter delivers events on the stream (SSF 1.0 Section 8.1.2.1).
	SSFStreamStatusEnabled = "enabled"
	// SSFStreamStatusPaused means the Transmitter withholds events on the stream and should keep them (SSF 1.0 Section
	// 8.1.2.1).
	SSFStreamStatusPaused = "paused"
	// SSFStreamStatusDisabled means the Transmitter neither delivers nor holds events on the stream (SSF 1.0 Section
	// 8.1.2.1).
	SSFStreamStatusDisabled = "disabled"
)

const (
	securityEventTypePrefixCAEP = "https://schemas.openid.net/secevent/caep/event-type/"

	claimSecurityEventTimestamp   = "event_timestamp"
	jsonNull                      = "null"
	claimSecurityEventReasonAdmin = "reason_admin"
	claimSecurityEventReasonUser  = "reason_user"
)

const (
	// SecurityEventTypeRISCAccountCredentialChangeRequired is the event type URI of the RISC account credential change
	// required security event.
	SecurityEventTypeRISCAccountCredentialChangeRequired = "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required" //nolint:gosec // G101: event type URI, not a credential.
	// SecurityEventTypeRISCAccountPurged is the event type URI of the RISC account purged security event.
	SecurityEventTypeRISCAccountPurged = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
	// SecurityEventTypeRISCAccountDisabled is the event type URI of the RISC account disabled security event.
	SecurityEventTypeRISCAccountDisabled = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	// SecurityEventTypeRISCAccountEnabled is the event type URI of the RISC account enabled security event.
	SecurityEventTypeRISCAccountEnabled = "https://schemas.openid.net/secevent/risc/event-type/account-enabled"
	// SecurityEventTypeRISCIdentifierChanged is the event type URI of the RISC identifier changed security event.
	SecurityEventTypeRISCIdentifierChanged = "https://schemas.openid.net/secevent/risc/event-type/identifier-changed"
	// SecurityEventTypeRISCIdentifierRecycled is the event type URI of the RISC identifier recycled security event.
	SecurityEventTypeRISCIdentifierRecycled = "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled"
	// SecurityEventTypeRISCCredentialCompromise is the event type URI of the RISC credential compromise security event.
	SecurityEventTypeRISCCredentialCompromise = "https://schemas.openid.net/secevent/risc/event-type/credential-compromise" //nolint:gosec // G101: event type URI, not a credential.
	// SecurityEventTypeRISCOptIn is the event type URI of the RISC opt in security event.
	SecurityEventTypeRISCOptIn = "https://schemas.openid.net/secevent/risc/event-type/opt-in"
	// SecurityEventTypeRISCOptOutInitiated is the event type URI of the RISC opt out initiated security event.
	SecurityEventTypeRISCOptOutInitiated = "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated"
	// SecurityEventTypeRISCOptOutCancelled is the event type URI of the RISC opt out cancelled security event.
	SecurityEventTypeRISCOptOutCancelled = "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled"
	// SecurityEventTypeRISCOptOutEffective is the event type URI of the RISC opt out effective security event.
	SecurityEventTypeRISCOptOutEffective = "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective"
	// SecurityEventTypeRISCRecoveryActivated is the event type URI of the RISC recovery activated security event.
	SecurityEventTypeRISCRecoveryActivated = "https://schemas.openid.net/secevent/risc/event-type/recovery-activated"
	// SecurityEventTypeRISCRecoveryInformationChanged is the event type URI of the RISC recovery information changed
	// security event.
	SecurityEventTypeRISCRecoveryInformationChanged = "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed"
	// SecurityEventTypeRISCSessionsRevoked is the event type URI of the RISC sessions revoked security event. A SET of
	// this event type is refused (RISC 1.0 Section 2.11), other than by a Receiver that validates with
	// ValidateSecurityEventReceiver.
	//
	// Deprecated: use SecurityEventTypeCAEPSessionRevoked.
	SecurityEventTypeRISCSessionsRevoked = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"
)

// The account-disabled reason values (RISC 1.0 Section 2.3).
const (
	// RISCAccountDisabledReasonHijacking is the reason value for an account that was disabled because it was hijacked
	// (RISC 1.0 Section 2.3).
	RISCAccountDisabledReasonHijacking = "hijacking"
	// RISCAccountDisabledReasonBulkAccount is the reason value for an account that was disabled as a bulk account
	// (RISC 1.0 Section 2.3).
	RISCAccountDisabledReasonBulkAccount = "bulk-account"
)

const (
	// SubjectIdentifierFormatEmail is the subject identifier format for an email address.
	SubjectIdentifierFormatEmail = "email"
	// SubjectIdentifierFormatIssuerSubject is the subject identifier format for an issuer and subject pair.
	SubjectIdentifierFormatIssuerSubject = "iss_sub"
	// SubjectIdentifierFormatOpaque is the subject identifier format for an opaque identifier.
	SubjectIdentifierFormatOpaque = "opaque"
	// SubjectIdentifierFormatPhoneNumber is the subject identifier format for a phone number.
	SubjectIdentifierFormatPhoneNumber = "phone_number"
	// SubjectIdentifierFormatAccount is the subject identifier format for an account URI.
	SubjectIdentifierFormatAccount = "account"
	// SubjectIdentifierFormatDID is the subject identifier format for a decentralized identifier.
	SubjectIdentifierFormatDID = "did"
	// SubjectIdentifierFormatURI is the subject identifier format for a URI.
	SubjectIdentifierFormatURI = "uri"
	// SubjectIdentifierFormatAliases is the subject identifier format for a list of aliases.
	SubjectIdentifierFormatAliases = "aliases"
	// SubjectIdentifierFormatComplex is the subject identifier format for a complex identifier.
	SubjectIdentifierFormatComplex = "complex"
	// SubjectIdentifierFormatJWTID is the subject identifier format for a JWT identifier.
	SubjectIdentifierFormatJWTID = "jwt_id"
	// SubjectIdentifierFormatSAMLAssertionID is the subject identifier format for a SAML assertion identifier.
	SubjectIdentifierFormatSAMLAssertionID = "saml_assertion_id"
	// SubjectIdentifierFormatIPAddresses is the subject identifier format for a list of IP addresses.
	SubjectIdentifierFormatIPAddresses = "ip-addresses"
)

const (
	subjectIdentifierMemberFormat      = "format"
	subjectIdentifierMemberIdentifiers = "identifiers"

	subjectRuleStringOrURI = "a string without a ':' or a URI"
	subjectRuleURI         = "a URI"
)

const (
	uriPathChar  = `(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})`
	uriIPLiteral = `\[(?:[0-9A-Fa-f:.]+(?:%25(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+)?|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\]`
	uriAuthority = `(?:(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-Fa-f]{2})*@)?(?:` + uriIPLiteral + `|(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*)(?::[0-9]*)?`
)

const (
	// JWKLookupErrorClientNoJWKS is the JWKLookupError bit set when the client has no JSON Web Key Set.
	JWKLookupErrorClientNoJWKS uint32 = 1 << iota
)

// RSAMaximumKeySize is the largest accepted modulus for an RSA key supplied by a client. Neither the JOSE layer nor
// crypto/rsa bounds the modulus, and the cost of verifying a signature grows with the square of its size.
const RSAMaximumKeySize = 16384

const descriptionPublicClientSymmetric = "The client is a public client which must not use symmetric algorithms"

// Validation provides a backwards compatible error definition
// from `jwt-go` to `go-jose`.
const (
	ValidationErrorMalformed                      uint32 = 1 << iota // Token is malformed.
	ValidationErrorMalformedNotCompactSerialized                     // Token is malformed specifically it does not have the compact serialized format.
	ValidationErrorUnverifiable                                      // Token could not be verified because of signing problems.
	ValidationErrorSignatureInvalid                                  // Signature validation failed.
	ValidationErrorHeaderKeyIDInvalid                                // Header KID invalid error.
	ValidationErrorHeaderAlgorithmInvalid                            // Header ALG invalid error.
	ValidationErrorHeaderTypeInvalid                                 // Header TYP invalid error.
	ValidationErrorHeaderEncryptionTypeInvalid                       // Header TYP invalid error (JWE).
	ValidationErrorHeaderContentTypeInvalid                          // Header CTY invalid error (JWE).
	ValidationErrorHeaderEncryptionKeyIDInvalid                      // Header KID invalid error (JWE).
	ValidationErrorHeaderKeyAlgorithmInvalid                         // Header ALG invalid error (JWE).
	ValidationErrorHeaderContentEncryptionInvalid                    // Header ENC invalid error (JWE).
	ValidationErrorId                                                // Claim JTI validation failed.
	ValidationErrorAudience                                          // Claim AUD validation failed.
	ValidationErrorExpired                                           // Claim EXP validation failed.
	ValidationErrorIssuedAt                                          // Claim IAT validation failed.
	ValidationErrorNotValidYet                                       // Claim NBF validation failed.
	ValidationErrorIssuer                                            // Claim ISS validation failed.
	ValidationErrorSubject                                           // Claim SUB validation failed.
	ValidationErrorAuthorizedParty                                   // Claim AZP validation failed.
	ValidationErrorClaimsInvalid                                     // Generic claims validation error.
	ValidationErrorLifetime                                          // Claim NBF or EXP exceeds the maximum lifetime.
)

var (
	// SignatureAlgorithmsNone contain all algorithms including 'none'.
	// DEFAULT MISS ASVS v5.0.0-9.1.2: The allowlist must not have 'none', which this one does. It is the default of
	// Parse, ParseWithClaims and RequestObjectSigningAlgValues. An unsigned token still needs an explicit opt-in, by
	// the key function or by the registration of the client.
	SignatureAlgorithmsNone = []jose.SignatureAlgorithm{JSONWebTokenAlgNone, jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.Ed25519}

	// SignatureAlgorithms contain all algorithms excluding 'none'. 'EdDSA' is the polymorphic identifier of RFC 8037
	// Section 3.1 and 'Ed25519' the fully-specified identifier of RFC 9864 Table 2. 'Ed448' is absent as
	// authelia.com/provider/jose has no Ed448 implementation.
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist are used, and 'none' is not one. The key of each algorithm is
	// selected by its family, which prevents confusion of symmetric and asymmetric keys.
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not one.
	// RS256, RS384 and RS512 are listed for interoperability, as OpenID Connect requires RS256.
	SignatureAlgorithms = []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.Ed25519}

	// EncryptionKeyAlgorithms contains all valid JWE's for OAuth 2.0 and OpenID Connect 1.0. 'RSA1_5' is absent as it
	// is only permitted when an EnableRSA15KeyManagementProvider enables it.
	// ASVS v5.0.0-11.3.1, v5.0.0-11.3.2: Weak encryption padding is not used. RSA1_5 is absent, and every algorithm
	// here is approved.
	EncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.RSA_OAEP, jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512, jose.A128KW, jose.A192KW, jose.A256KW, jose.DIRECT, jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW, jose.A128GCMKW, jose.A192GCMKW, jose.A256GCMKW, jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW}

	// MLDSASignatureAlgorithms contains the ML-DSA algorithms, which are absent from SignatureAlgorithms as they are opt-in:
	// one is permitted when a key of the Issuer has it, including a verification only key of an
	// IssuerVerificationJWKProvider, or when a list of permitted algorithms names it.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9964#section-5
	// ASVS v5.0.0-11.2.2, v5.0.0-11.6.1: The library can move to post-quantum signatures. ML-DSA is available and is
	// opt-in.
	MLDSASignatureAlgorithms = []jose.SignatureAlgorithm{jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87}

	// HPKEEncryptionKeyAlgorithms contains the HPKE key encryption algorithms, which are absent from
	// EncryptionKeyAlgorithms as they are opt-in and experimental, since they implement a draft which may change in a
	// way which is not compatible: one is permitted when a key of the Issuer which decrypts has it, or when a list of
	// permitted algorithms names it.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-6.2
	// ASVS v5.0.0-11.2.2, v5.0.0-11.6.2: Key exchange can move to other approved algorithms. HPKE is available and is
	// opt-in.
	HPKEEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.HPKE_0_KE, jose.HPKE_1_KE, jose.HPKE_2_KE, jose.HPKE_3_KE, jose.HPKE_7_KE}

	// HPKEIntegratedEncryptionAlgorithms contains the HPKE integrated encryption algorithms, which encrypt the plaintext
	// themselves, so a JWE which uses one has no 'enc' header. They are opt-in and experimental as
	// HPKEEncryptionKeyAlgorithms are.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5.1
	HPKEIntegratedEncryptionAlgorithms = []jose.KeyAlgorithm{jose.HPKE_0, jose.HPKE_1, jose.HPKE_2, jose.HPKE_3, jose.HPKE_4, jose.HPKE_7}

	// HPKEPostQuantumEncryptionKeyAlgorithms contains the HPKE key encryption algorithms with an ML-KEM key, some
	// combined with an elliptic curve key. They are opt-in and experimental as
	// HPKEEncryptionKeyAlgorithms are, and IANA has not registered them.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02#section-4
	// ASVS v5.0.0-11.2.2, v5.0.0-11.6.2: Key exchange can move to post-quantum algorithms. ML-KEM is available and is
	// opt-in.
	HPKEPostQuantumEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.HPKE_8_KE, jose.HPKE_9_KE, jose.HPKE_10_KE, jose.HPKE_12_KE, jose.HPKE_13_KE}

	// ContentEncryptionAlgorithms contains all valid JWE content encryption algorithms for OAuth 2.0 and OpenID Connect 1.0.
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3, v5.0.0-11.3.5: Only approved authenticated encryption is used. This is
	// AES-GCM, or AES-CBC with HMAC in encrypt-then-MAC mode.
	ContentEncryptionAlgorithms = []jose.ContentEncryption{jose.A128CBC_HS256, jose.A192CBC_HS384, jose.A256CBC_HS512, jose.A128GCM, jose.A192GCM, jose.A256GCM}
)

// hpkePostQuantumKEMs is the KEM of each of HPKEPostQuantumEncryptionKeyAlgorithms.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02#section-4
var hpkePostQuantumKEMs = map[jose.KeyAlgorithm]hpke.KEM{
	jose.HPKE_8_KE:  hpke.MLKEM768P256(),
	jose.HPKE_9_KE:  hpke.MLKEM768X25519(),
	jose.HPKE_10_KE: hpke.MLKEM1024P384(),
	jose.HPKE_12_KE: hpke.MLKEM768(),
	jose.HPKE_13_KE: hpke.MLKEM1024(),
}

var securityEventTypes = map[string]func() SecurityEvent{}

var (
	// ASVS v5.0.0-1.3.12: Regular expressions do not backtrack exponentially. The Go engine runs in linear time.
	regexpSubjectPhoneNumber = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)
	regexpSubjectAccount     = regexp.MustCompile(`^(?i:acct):(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+@(?:(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+|\[[0-9A-Fa-f:.]+\])$`)
	regexpSubjectDID         = regexp.MustCompile(`^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?(?:\?(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*)?(?:#(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*)?$`)
	regexpURIScheme          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	regexpURIRemainder       = regexp.MustCompile(`^(?://` + uriAuthority + `(?:/` + uriPathChar + `*)*|/?(?:` + uriPathChar + `+(?:/` + uriPathChar + `*)*)?)(?:\?(?:` + uriPathChar + `|[/?])*)?(?:#(?:` + uriPathChar + `|[/?])*)?$`)
)

var (
	// ASVS v5.0.0-1.3.12: Regular expressions do not backtrack exponentially. The Go engine runs in linear time.
	reSignedJWT    = regexp.MustCompile(`^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.([-_A-Za-z0-9]+)?$`)
	reEncryptedJWT = regexp.MustCompile(`^[-_A-Za-z0-9]+\.(?:[-_A-Za-z0-9]*\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+|[-_A-Za-z0-9]+\.\.[-_A-Za-z0-9]+\.)$`)
)

var (
	// MarshalSingleStringAsArray controls whether a ClaimStrings with a single value marshals as an array rather than a string.
	MarshalSingleStringAsArray = true
	// TimePrecision is the precision used when converting times to a NumericDate.
	TimePrecision = time.Second
	// TimeFunc returns the current time when validating claims.
	TimeFunc = time.Now
)
