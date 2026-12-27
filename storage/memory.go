// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/clone"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/ssfreceiver"
	"authelia.com/provider/oauth2/x/errorsx"
)

// MemoryUserRelation is the credentials of a user in the memory store.
type MemoryUserRelation struct {
	Username string
	Password string
}

// DPoPProofMarker identifies a used DPoP proof for replay detection by its 'jti', method and normalized target URI,
// following the RFC 9449 Section 11.1 recommendation to store the 'jti' in the context of the target URI. It is not
// keyed on the proof key thumbprint or nonce, so the 'jti' namespace is shared by every client; see
// rfc9449.DPoPReplayStorage.
type DPoPProofMarker struct {
	JTI    string
	Method string
	URL    string
}

// JTIMarker identifies a used JWT for replay detection. RFC 7519 Section 4.1.7 only requires a 'jti' to be unique
// among the JWTs produced by one issuer, so a 'jti' is known only in the context of the issuer that produced it. For a
// client assertion the issuer is the client, as RFC 7521 Section 5.2 and OpenID Connect Core 1.0 Section 9 require the
// 'iss' claim to be the client_id.
type JTIMarker struct {
	Issuer string
	JTI    string
}

// SSFReceiverStreamKey identifies a Shared Signals Framework stream record of a Receiver by the issuer of the
// Transmitter and the stream ID.
type SSFReceiverStreamKey struct {
	Issuer   string
	StreamID string
}

// SSFReceiverTokenMarker identifies a received Security Event Token for replay detection. RFC 8417 Section 2.2
// requires a 'jti' to be unique within an event feed, so a 'jti' is known only in the context of the issuer and the
// stream it was received on.
type SSFReceiverTokenMarker struct {
	Issuer   string
	StreamID string
	JTI      string
}

// SSFRelayMarker identifies an underlying event relayed as a Shared Signals Framework Receiver, by the 'txn' the
// Security Event Tokens of the event share (SSF Section 4.1.9), the event type and the principal it is about.
type SSFRelayMarker struct {
	Transaction  string
	EventType    string
	PrincipalKey string
}

// SSFRelayMark is the mark of an SSFRelayMarker: the origin which identifies the Security Event Token the event was
// relayed from, and when the mark expires.
type SSFRelayMark struct {
	Origin    string
	ExpiresAt time.Time
}

// ClientValueMarker identifies a value a client sent in an authorization request, such as a PKCE code challenge or an
// OpenID Connect nonce, for detecting a client which reuses it.
type ClientValueMarker struct {
	ClientID string
	Value    string
}

// IDJAGRelationshipKey identifies an ID-JAG relationship by requesting client and requested audience.
type IDJAGRelationshipKey struct {
	ClientID string
	Audience string
}

// IDJAGAudienceSubjectKey identifies the End-User an ID-JAG is issued for by the Resource Authorization Server it is
// issued to and the subject of the session.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-5
type IDJAGAudienceSubjectKey struct {
	// Issuer is the issuer identifier of the Resource Authorization Server.
	Issuer string

	// Subject is the subject of the session.
	Subject string
}

// IDJAGSubjectKey identifies an ID-JAG subject within the namespace of its issuer, and of its tenant when the issuer
// is multi-tenant.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-3.1
type IDJAGSubjectKey struct {
	// Issuer is the 'iss' claim of the grant.
	Issuer string

	// Tenant is the 'tenant' claim of the grant, empty when the grant has none. A grant whose 'tenant' claim is
	// present but empty or not a string is not resolved.
	Tenant string

	// Subject is the 'sub' claim of the grant.
	Subject string
}

// IDJAGTenantKey identifies the 'iss' and 'tenant' claims trusted together for a recipient tenant.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
type IDJAGTenantKey struct {
	// Issuer is the 'iss' claim of the grant.
	Issuer string

	// Tenant is the 'tenant' claim of the grant.
	Tenant string

	// AudienceTenant is the 'aud_tenant' claim of the grant, empty when the 'aud' claim identifies the recipient tenant.
	AudienceTenant string
}

// IDJAGResourceKey identifies a protected resource governed for the issuer of a grant.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
type IDJAGResourceKey struct {
	// Issuer is the 'iss' claim of the grant.
	Issuer string

	// AudienceTenant is the 'aud_tenant' claim of the grant, empty when the grant has none.
	AudienceTenant string

	// Resource is the resource identifier.
	Resource string
}

// RFC7523SubjectKey identifies the subject of an RFC 7523 authorization grant within the namespace of its issuer.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-2.4.2
type RFC7523SubjectKey struct {
	// Issuer is the 'iss' claim of the grant.
	Issuer string

	// Subject is the 'sub' claim of the grant.
	Subject string
}

// MemoryStore is a reference storage implementation which keeps every record in memory. It is intended for tests and
// examples rather than production use. It does not implement Transactional, so a replay made while another request is
// writing its tokens does not revoke them.
//
// The used 'jti' values are kept in a separate map per purpose: ClientAssertionJTIs for client assertions,
// RFC7523JTIs for RFC 7523 authorization grants, TokenExchangeJTIs for RFC 8693 custom JWT subject and actor
// tokens, IDJAGJTIs for ID-JAG redemptions, and SSFReceiverTokens for the Security Event Tokens received as a Shared
// Signals Framework Receiver. SSFRelayMarkers holds the events relayed as one. Expired 'jti' values, relay markers,
// DPoP proof markers and DPoP nonces are no longer recognized once they expire, and are removed by the next insert
// into the same map once the prune interval has elapsed. Expired Client ID Metadata Document records are removed by
// DeleteExpiredClientIDMetadataDocuments, and expired OpenID Federation registrations by
// DeleteExpiredOpenIDFederationRegistrations.
//
// AccessTokenRequestIDs indexes every access token signature issued for a request ID, as one request may own several
// live access tokens (e.g. the OpenID Connect hybrid flow).
// MISS ASVS v5.0.0-2.3.3, v5.0.0-10.4.2, v5.0.0-10.4.5: An operation succeeds as a whole or is rolled back. This store
// does not implement Transactional, so the writes of one request are separate, and a code or refresh token replayed
// during them is refused without revoking the tokens. A production store must implement it.
// MISS ASVS v5.0.0-14.2.7: Outdated data is deleted. Expired codes, tokens and device, CIBA and PAR sessions are kept
// until they are deleted explicitly.
type MemoryStore struct {
	Clients                   map[string]oauth2.Client
	AuthorizeCodes            map[string]StoreAuthorizeCode
	IDSessions                map[string]oauth2.Requester
	AccessTokens              map[string]oauth2.Requester
	ClientRegistrationTokens  map[string]oauth2.Requester
	RefreshTokens             map[string]StoreRefreshToken
	DeviceCodes               map[string]oauth2.Requester
	UserCodes                 map[string]oauth2.Requester
	InvalidatedDeviceCodes    map[string]bool
	CIBASessions              map[string]oauth2.BackChannelAuthenticationRequester
	CIBARequestIDs            map[string]string
	InvalidatedCIBASessions   map[string]bool
	PKCES                     map[string]oauth2.Requester
	PKCEChallenges            map[ClientValueMarker]time.Time
	OpenIDConnectNonces       map[ClientValueMarker]time.Time
	Users                     map[string]MemoryUserRelation
	ClientAssertionJTIs       map[JTIMarker]time.Time
	RFC7523JTIs               map[JTIMarker]time.Time
	RFC7523TrustedIssuers     map[string]oauth2.RFC7523TrustedIssuer
	RFC7523Subjects           map[RFC7523SubjectKey]string
	TokenExchangeJTIs         map[JTIMarker]time.Time
	AccessTokenRequestIDs     map[string]map[string]struct{}
	RefreshTokenRequestIDs    map[string]string
	PARSessions               map[string]oauth2.AuthorizeRequester
	DPoPProofJTIs             map[DPoPProofMarker]time.Time
	DPoPNonces                map[string]time.Time
	IDJAGRelationships        map[IDJAGRelationshipKey]oauth2.IDJAGRelationship
	IDJAGTrustedIssuers       map[string]oauth2.IDJAGTrustedIssuer
	IDJAGSubjects             map[IDJAGSubjectKey]string
	IDJAGAudienceSubjects     map[IDJAGAudienceSubjectKey]string
	IDJAGAudienceClaims       map[IDJAGAudienceSubjectKey]map[string]any
	IDJAGTenants              map[IDJAGTenantKey]struct{}
	IDJAGResources            map[IDJAGResourceKey]struct{}
	IDJAGJTIs                 map[JTIMarker]time.Time
	SSFStreams                map[string]*oauth2.SSFStream
	SSFReceiverStreams        map[SSFReceiverStreamKey]*ssfreceiver.StreamRecord
	SSFReceiverTokens         map[SSFReceiverTokenMarker]time.Time
	SSFRelayMarkers           map[SSFRelayMarker]SSFRelayMark
	ClientRegistrationCounts  map[string]int64
	ClientIDMetadataDocuments map[string]StoreClientIDMetadataDocument
	Grants                    map[string]oauth2.Grant
	VPTransactions            map[string]*openid4vp.Transaction

	CredentialOffers            map[string]*oauth2.CredentialOfferState
	CredentialOfferIssuerStates map[string]string
	CredentialOfferCodes        map[string]string
	CredentialOfferRequesters   map[string]oauth2.Requester

	DeferredCredentials map[string]*oauth2.DeferredCredentialTransaction

	CredentialNotifications map[string]*oauth2.CredentialNotificationRecord

	CredentialStatusLists   map[string]*oauth2.CredentialStatusList
	CredentialStatusEntries map[string][]*oauth2.CredentialStatusEntry

	OpenIDFederationRegistrations map[string]StoreOpenIDFederationRegistration

	// Clock returns the current time, and must return the time of the oauth2.Clock of the provider. time.Now is used
	// when nil.
	Clock func() time.Time

	// ASVS v5.0.0-15.4.1: Data shared between goroutines is locked. Each map has a mutex.
	clientsMutex                  sync.RWMutex
	authorizeCodesMutex           sync.RWMutex
	idSessionsMutex               sync.RWMutex
	accessTokensMutex             sync.RWMutex
	clientRegistrationTokensMutex sync.RWMutex
	refreshTokensMutex            sync.RWMutex
	deviceCodesMutex              sync.RWMutex
	cibaSessionsMutex             sync.RWMutex
	pkcesMutex                    sync.RWMutex
	usersMutex                    sync.RWMutex
	jtisMutex                     sync.RWMutex
	accessTokenRequestIDsMutex    sync.RWMutex
	refreshTokenRequestIDsMutex   sync.RWMutex
	parSessionsMutex              sync.RWMutex
	dpopProofJTIsMutex            sync.RWMutex
	dpopNoncesMutex               sync.RWMutex
	idjagMutex                    sync.RWMutex
	rfc7523Mutex                  sync.RWMutex
	clientRegistrationCountsMutex sync.Mutex
	ssfStreamsMutex               sync.RWMutex
	ssfReceiverStreamsMutex       sync.RWMutex
	ssfReceiverTokensMutex        sync.RWMutex
	ssfRelayMarkersMutex          sync.Mutex
	grantsMutex                   sync.RWMutex
	credentialOffersMutex         sync.RWMutex
	deferredCredentialsMutex      sync.RWMutex
	credentialNotificationsMutex  sync.RWMutex
	credentialStatusMutex         sync.Mutex
	vpTransactionsMutex           sync.Mutex

	clientIDMetadataDocumentsMutex     sync.RWMutex
	openIDFederationRegistrationsMutex sync.RWMutex

	openIDFederationRegistrationsVersion uint64

	clientAssertionJTIsPruneAt time.Time
	rfc7523JTIsPruneAt         time.Time
	tokenExchangeJTIsPruneAt   time.Time
	dpopProofJTIsPruneAt       time.Time
	dpopNoncesPruneAt          time.Time
	idjagJTIsPruneAt           time.Time
	pkceChallengesPruneAt      time.Time
	openIDConnectNoncesPruneAt time.Time
	ssfReceiverTokensPruneAt   time.Time
	ssfRelayMarkersPruneAt     time.Time

	refreshTokenFamilies map[string]map[string]struct{}
}

func (s *MemoryStore) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}

	return time.Now()
}

// NewMemoryStore returns a new *MemoryStore with every map initialized.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Clients:                  make(map[string]oauth2.Client),
		AuthorizeCodes:           make(map[string]StoreAuthorizeCode),
		IDSessions:               make(map[string]oauth2.Requester),
		AccessTokens:             make(map[string]oauth2.Requester),
		ClientRegistrationTokens: make(map[string]oauth2.Requester),
		RefreshTokens:            make(map[string]StoreRefreshToken),
		DeviceCodes:              make(map[string]oauth2.Requester),
		UserCodes:                make(map[string]oauth2.Requester),
		InvalidatedDeviceCodes:   make(map[string]bool),
		CIBASessions:             make(map[string]oauth2.BackChannelAuthenticationRequester),
		CIBARequestIDs:           make(map[string]string),
		InvalidatedCIBASessions:  make(map[string]bool),
		PKCES:                    make(map[string]oauth2.Requester),
		PKCEChallenges:           make(map[ClientValueMarker]time.Time),
		OpenIDConnectNonces:      make(map[ClientValueMarker]time.Time),
		Users:                    make(map[string]MemoryUserRelation),
		AccessTokenRequestIDs:    make(map[string]map[string]struct{}),
		RefreshTokenRequestIDs:   make(map[string]string),
		ClientAssertionJTIs:      make(map[JTIMarker]time.Time),
		RFC7523JTIs:              make(map[JTIMarker]time.Time),
		RFC7523TrustedIssuers:    make(map[string]oauth2.RFC7523TrustedIssuer),
		RFC7523Subjects:          make(map[RFC7523SubjectKey]string),
		TokenExchangeJTIs:        make(map[JTIMarker]time.Time),
		PARSessions:              make(map[string]oauth2.AuthorizeRequester),
		DPoPProofJTIs:            make(map[DPoPProofMarker]time.Time),
		DPoPNonces:               make(map[string]time.Time),
		IDJAGRelationships:       make(map[IDJAGRelationshipKey]oauth2.IDJAGRelationship),
		IDJAGTrustedIssuers:      make(map[string]oauth2.IDJAGTrustedIssuer),
		IDJAGSubjects:            make(map[IDJAGSubjectKey]string),
		IDJAGAudienceSubjects:    make(map[IDJAGAudienceSubjectKey]string),
		IDJAGAudienceClaims:      make(map[IDJAGAudienceSubjectKey]map[string]any),
		IDJAGTenants:             make(map[IDJAGTenantKey]struct{}),
		IDJAGResources:           make(map[IDJAGResourceKey]struct{}),
		IDJAGJTIs:                make(map[JTIMarker]time.Time),
		ClientRegistrationCounts: make(map[string]int64),
		SSFStreams:               make(map[string]*oauth2.SSFStream),
		SSFReceiverStreams:       make(map[SSFReceiverStreamKey]*ssfreceiver.StreamRecord),
		SSFReceiverTokens:        make(map[SSFReceiverTokenMarker]time.Time),
		SSFRelayMarkers:          make(map[SSFRelayMarker]SSFRelayMark),
		Grants:                   make(map[string]oauth2.Grant),
		VPTransactions:           make(map[string]*openid4vp.Transaction),

		CredentialOffers:            make(map[string]*oauth2.CredentialOfferState),
		CredentialOfferIssuerStates: make(map[string]string),
		CredentialOfferCodes:        make(map[string]string),
		CredentialOfferRequesters:   make(map[string]oauth2.Requester),

		DeferredCredentials: make(map[string]*oauth2.DeferredCredentialTransaction),

		CredentialNotifications: make(map[string]*oauth2.CredentialNotificationRecord),

		ClientIDMetadataDocuments: make(map[string]StoreClientIDMetadataDocument),

		OpenIDFederationRegistrations: make(map[string]StoreOpenIDFederationRegistration),
	}
}

// StoreClientIDMetadataDocument is a serialized Client ID Metadata Document record and its expiry.
type StoreClientIDMetadataDocument struct {
	Data      []byte
	Domain    string
	ExpiresAt time.Time
}

// StoreOpenIDFederationRegistration is a serialized OpenID Federation registration, its domain, its expiry and its
// version.
type StoreOpenIDFederationRegistration struct {
	Data      []byte
	Domain    string
	ExpiresAt time.Time
	Version   uint64
}

// StoreAuthorizeCode is a stored authorization code request and whether it is active.
type StoreAuthorizeCode struct {
	active bool
	oauth2.Requester
}

// GetClaims returns the claims request of the stored request.
func (s StoreAuthorizeCode) GetClaims() *oauth2.ClaimsRequest {
	return getRequesterClaims(s.Requester)
}

// SetClaims sets the claims request of the stored request.
func (s StoreAuthorizeCode) SetClaims(claims *oauth2.ClaimsRequest) {
	setRequesterClaims(s.Requester, claims)
}

// StoreRefreshToken is a stored refresh token request and whether it is active.
type StoreRefreshToken struct {
	active               bool
	accessTokenSignature string
	graceDeadline        time.Time
	oauth2.Requester
}

func (s StoreRefreshToken) isActive(now time.Time) bool {
	// ASVS v5.0.0-10.4.5: Replay of a refresh token is mitigated. It is inactive once it is rotated or its grace period
	// ends.
	return s.active && (s.graceDeadline.IsZero() || now.Before(s.graceDeadline))
}

// GetClaims returns the claims request of the stored request.
func (s StoreRefreshToken) GetClaims() *oauth2.ClaimsRequest {
	return getRequesterClaims(s.Requester)
}

// SetClaims sets the claims request of the stored request.
func (s StoreRefreshToken) SetClaims(claims *oauth2.ClaimsRequest) {
	setRequesterClaims(s.Requester, claims)
}

func getRequesterClaims(request oauth2.Requester) *oauth2.ClaimsRequest {
	if requester, ok := request.(oauth2.ClaimsRequester); ok {
		return requester.GetClaims()
	}

	return nil
}

func setRequesterClaims(request oauth2.Requester, claims *oauth2.ClaimsRequest) {
	if requester, ok := request.(oauth2.ClaimsRequester); ok {
		requester.SetClaims(claims)
	}
}

// NewExampleStore returns a new *MemoryStore populated with example clients and an example user.
func NewExampleStore() *MemoryStore {
	store := NewMemoryStore()

	// MISS ASVS v5.0.0-11.4.2: Secrets are stored with a strong password hash. These bcrypt hashes have cost 4 and the
	// minimum is 10. This store is only an example.
	foobar := oauth2.NewBCryptClientSecret(`$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y`) // = "foobar".
	foobaz := oauth2.NewBCryptClientSecret(`$2a$04$4X4/mCFdQ9tmfjSBBk6RNOhg0MtKE0ql7BPyMHDuiuq7YeY6wGlh.`) // = "foobaz".

	myClient := newExampleClient("my-client", foobar, []oauth2.ClientSecret{foobaz}, consts.GrantTypeOAuthTokenExchange)

	customLifespanClient := &oauth2.DefaultClientWithCustomTokenLifespans{
		DefaultClient:  newExampleClient("custom-lifespan-client", foobar, []oauth2.ClientSecret{foobaz}),
		TokenLifespans: exampleLifespans(),
	}

	encodedClient := newExampleClient("encoded:client", oauth2.NewBCryptClientSecret(`$2a$04$8FzF6Ig9KHbTD8Q4VLOb5eIH8vbg.Lz3TXb2vAkDeP/XEDHmqCHGi`), nil) // = "encoded&password".

	// This store simply checks for equality, a real storage implementation would obviously use a hashing algorithm for
	// encrypting the user password.
	// MISS ASVS v5.0.0-6.3.2, v5.0.0-11.4.2: There are no default accounts, and passwords are stored hashed. This
	// account has a known password in plaintext. This store is only an example.
	user := MemoryUserRelation{Username: "peter", Password: "secret"}

	store.Clients = map[string]oauth2.Client{
		myClient.ID:                  myClient,
		customLifespanClient.GetID(): customLifespanClient,
		encodedClient.ID:             encodedClient,
	}

	store.Users = map[string]MemoryUserRelation{
		user.Username: user,
	}

	return store
}

func newExampleClient(id string, secret oauth2.ClientSecret, rotated []oauth2.ClientSecret, grantTypes ...string) *oauth2.DefaultClient {
	// MISS ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: A client has only the grants it needs, and never the implicit or password
	// grant. This client has both. This store is only an example.
	return &oauth2.DefaultClient{
		ID:                   id,
		ClientSecret:         secret,
		RotatedClientSecrets: rotated,
		RedirectURIs:         []string{"http://localhost:3846/callback"},
		ResponseTypes:        []string{"id_token", "code", "token", "id_token token", "code id_token", "code token", "code id_token token"},
		GrantTypes:           append([]string{"implicit", "refresh_token", "authorization_code", "password", "client_credentials"}, grantTypes...),
		Scopes:               []string{"oauth2", consts.ScopeOpenID, "photos", consts.ScopeOffline},
	}
}

func exampleLifespans() *oauth2.ClientLifespanConfig {
	return &oauth2.ClientLifespanConfig{
		AuthorizationCodeGrantAccessTokenLifespan:  new(31 * time.Hour),
		AuthorizationCodeGrantIDTokenLifespan:      new(32 * time.Hour),
		AuthorizationCodeGrantRefreshTokenLifespan: new(33 * time.Hour),
		ClientCredentialsGrantAccessTokenLifespan:  new(34 * time.Hour),
		ImplicitGrantAccessTokenLifespan:           new(35 * time.Hour),
		ImplicitGrantIDTokenLifespan:               new(36 * time.Hour),
		JwtBearerGrantAccessTokenLifespan:          new(37 * time.Hour),
		PasswordGrantAccessTokenLifespan:           new(38 * time.Hour),
		PasswordGrantRefreshTokenLifespan:          new(39 * time.Hour),
		RefreshTokenGrantIDTokenLifespan:           new(40 * time.Hour),
		RefreshTokenGrantAccessTokenLifespan:       new(41 * time.Hour),
		RefreshTokenGrantRefreshTokenLifespan:      new(42 * time.Hour),
		TokenExchangeGrantAccessTokenLifespan:      new(43 * time.Hour),
		TokenExchangeGrantRefreshTokenLifespan:     new(44 * time.Hour),
	}
}

// CreateOpenIDConnectSession stores the request against the signature.
func (s *MemoryStore) CreateOpenIDConnectSession(_ context.Context, signature string, request oauth2.Requester) error {
	lockedSet(&s.idSessionsMutex, s.IDSessions, signature, request)

	return nil
}

// GetOpenIDConnectSession returns the request stored against the signature, or oauth2.ErrNotFound when no session exists
// for it.
func (s *MemoryStore) GetOpenIDConnectSession(_ context.Context, signature string, request oauth2.Requester) (oauth2.Requester, error) {
	return lockedGet(&s.idSessionsMutex, s.IDSessions, signature)
}

// SetOpenIDConnectNonceUsed records the nonce as used by the client until expiresAt, returning
// oauth2.ErrOpenIDConnectNonceReused when the client already used it and the record has not expired.
func (s *MemoryStore) SetOpenIDConnectNonceUsed(_ context.Context, clientID, nonce string, expiresAt time.Time) error {
	s.idSessionsMutex.Lock()
	defer s.idSessionsMutex.Unlock()

	if s.OpenIDConnectNonces == nil {
		s.OpenIDConnectNonces = make(map[ClientValueMarker]time.Time)
	}

	// ASVS v5.0.0-10.5.1, v5.0.0-15.4.2: Replay is mitigated. A 'nonce' used before by the client is found and stored
	// in one locked step.
	if !setUnexpired(s.OpenIDConnectNonces, &s.openIDConnectNoncesPruneAt, ClientValueMarker{ClientID: clientID, Value: nonce}, expiresAt, s.now()) {
		return oauth2.ErrOpenIDConnectNonceReused
	}

	return nil
}

// DeleteOpenIDConnectSession deletes the request stored against the signature.
func (s *MemoryStore) DeleteOpenIDConnectSession(_ context.Context, signature string) error {
	lockedDelete(&s.idSessionsMutex, s.IDSessions, signature)

	return nil
}

// GetClient returns the client with the given id, or oauth2.ErrNotFound when no such client exists.
func (s *MemoryStore) GetClient(_ context.Context, id string) (oauth2.Client, error) {
	return lockedGet(&s.clientsMutex, s.Clients, id)
}

// GetClientIDMetadataDocument returns the stored record for id, or oauth2.ErrNotFound.
func (s *MemoryStore) GetClientIDMetadataDocument(_ context.Context, id string) (record *oauth2.ClientIDMetadataDocumentRecord, err error) {
	s.clientIDMetadataDocumentsMutex.RLock()
	stored, ok := s.ClientIDMetadataDocuments[id]
	s.clientIDMetadataDocumentsMutex.RUnlock()

	if !ok {
		return nil, oauth2.ErrNotFound
	}

	record = &oauth2.ClientIDMetadataDocumentRecord{}

	if err = json.Unmarshal(stored.Data, record); err != nil {
		return nil, err
	}

	return record, nil
}

// SetClientIDMetadataDocument creates or replaces the record for record.ID. The record is stored in its serialized
// form, as a persistent store would.
func (s *MemoryStore) SetClientIDMetadataDocument(_ context.Context, record *oauth2.ClientIDMetadataDocumentRecord) (err error) {
	if record == nil {
		return errors.New("the client id metadata document record is nil")
	}

	var data []byte

	if data, err = json.Marshal(record); err != nil {
		return err
	}

	s.clientIDMetadataDocumentsMutex.Lock()
	defer s.clientIDMetadataDocumentsMutex.Unlock()

	if s.ClientIDMetadataDocuments == nil {
		s.ClientIDMetadataDocuments = map[string]StoreClientIDMetadataDocument{}
	}

	s.ClientIDMetadataDocuments[record.ID] = StoreClientIDMetadataDocument{Data: data, Domain: record.Domain, ExpiresAt: record.ExpiresAt}

	return nil
}

// DeleteClientIDMetadataDocument removes the record for id.
func (s *MemoryStore) DeleteClientIDMetadataDocument(_ context.Context, id string) (err error) {
	lockedDelete(&s.clientIDMetadataDocumentsMutex, s.ClientIDMetadataDocuments, id)

	return nil
}

// DeleteExpiredClientIDMetadataDocuments removes every record whose ExpiresAt is before the given time.
func (s *MemoryStore) DeleteExpiredClientIDMetadataDocuments(_ context.Context, before time.Time) (err error) {
	s.clientIDMetadataDocumentsMutex.Lock()
	defer s.clientIDMetadataDocumentsMutex.Unlock()

	// ASVS v5.0.0-14.2.7: Outdated data is deleted. Expired documents are removed when the application calls this.
	maps.DeleteFunc(s.ClientIDMetadataDocuments, func(_ string, stored StoreClientIDMetadataDocument) bool {
		return stored.ExpiresAt.Before(before)
	})

	return nil
}

// CountClientIDMetadataDocuments returns the number of stored records whose Domain is domain.
func (s *MemoryStore) CountClientIDMetadataDocuments(_ context.Context, domain string) (count int, err error) {
	s.clientIDMetadataDocumentsMutex.RLock()
	defer s.clientIDMetadataDocumentsMutex.RUnlock()

	for _, stored := range s.ClientIDMetadataDocuments {
		if stored.Domain == domain {
			count++
		}
	}

	return count, nil
}

// GetOpenIDFederationRegistration returns the stored registration for id, or oauth2.ErrNotFound.
func (s *MemoryStore) GetOpenIDFederationRegistration(_ context.Context, id string) (registration *oauth2.OpenIDFederationRegistration, err error) {
	s.openIDFederationRegistrationsMutex.RLock()
	stored, ok := s.OpenIDFederationRegistrations[id]
	s.openIDFederationRegistrationsMutex.RUnlock()

	if !ok {
		return nil, oauth2.ErrNotFound
	}

	registration = &oauth2.OpenIDFederationRegistration{}

	if err = json.Unmarshal(stored.Data, registration); err != nil {
		return nil, err
	}

	registration.Version = stored.Version

	return registration, nil
}

// SetOpenIDFederationRegistration stores the registration for registration.ID, or returns
// oauth2.ErrSerializationFailure when its version is not the stored one. The registration is stored in its serialized
// form, as a persistent store would.
func (s *MemoryStore) SetOpenIDFederationRegistration(_ context.Context, registration *oauth2.OpenIDFederationRegistration) (err error) {
	if registration == nil {
		return errors.New("the OpenID Federation registration is nil")
	}

	var data []byte

	if data, err = json.Marshal(registration); err != nil {
		return err
	}

	s.openIDFederationRegistrationsMutex.Lock()
	defer s.openIDFederationRegistrationsMutex.Unlock()

	if s.OpenIDFederationRegistrations == nil {
		s.OpenIDFederationRegistrations = map[string]StoreOpenIDFederationRegistration{}
	}

	// The version of a registration which is not stored is zero.
	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. A registration changed since it
	// was read is not overwritten.
	if s.OpenIDFederationRegistrations[registration.ID].Version != registration.Version {
		return errorsx.WithStack(oauth2.ErrSerializationFailure)
	}

	s.openIDFederationRegistrationsVersion++

	s.OpenIDFederationRegistrations[registration.ID] = StoreOpenIDFederationRegistration{Data: data, Domain: registration.Domain, ExpiresAt: registration.ExpiresAt, Version: s.openIDFederationRegistrationsVersion}

	return nil
}

// DeleteOpenIDFederationRegistration removes the registration for id.
func (s *MemoryStore) DeleteOpenIDFederationRegistration(_ context.Context, id string) (err error) {
	s.openIDFederationRegistrationsMutex.Lock()
	defer s.openIDFederationRegistrationsMutex.Unlock()

	delete(s.OpenIDFederationRegistrations, id)

	return nil
}

// DeleteExpiredOpenIDFederationRegistrations removes every registration whose ExpiresAt is before the given time.
func (s *MemoryStore) DeleteExpiredOpenIDFederationRegistrations(_ context.Context, before time.Time) (err error) {
	s.openIDFederationRegistrationsMutex.Lock()
	defer s.openIDFederationRegistrationsMutex.Unlock()

	// ASVS v5.0.0-14.2.7: Outdated data is deleted. Expired registrations are removed when the application calls this.
	maps.DeleteFunc(s.OpenIDFederationRegistrations, func(_ string, stored StoreOpenIDFederationRegistration) bool {
		return stored.ExpiresAt.Before(before)
	})

	return nil
}

// CountOpenIDFederationRegistrations returns the number of stored registrations whose Domain is domain.
func (s *MemoryStore) CountOpenIDFederationRegistrations(_ context.Context, domain string) (count int, err error) {
	s.openIDFederationRegistrationsMutex.RLock()
	defer s.openIDFederationRegistrationsMutex.RUnlock()

	for _, stored := range s.OpenIDFederationRegistrations {
		if stored.Domain == domain {
			count++
		}
	}

	return count, nil
}

// RevokeClientIDMetadataDocumentRefreshTokens deactivates every refresh token issued to the client with the identifier
// id.
func (s *MemoryStore) RevokeClientIDMetadataDocumentRefreshTokens(_ context.Context, id string) (err error) {
	s.refreshTokensMutex.Lock()
	defer s.refreshTokensMutex.Unlock()

	for signature, rel := range s.RefreshTokens {
		if rel.Requester == nil {
			continue
		}

		if client := rel.GetClient(); client != nil && client.GetID() == id {
			// ASVS v5.0.0-7.4.1: Terminated sessions can not be used. Every refresh token of the client is made
			// inactive.
			rel.active = false
			s.RefreshTokens[signature] = rel
		}
	}

	return nil
}

// CreateClient stores the client, returning an error when a client with the same id already exists.
func (s *MemoryStore) CreateClient(_ context.Context, client oauth2.Client) (err error) {
	s.clientsMutex.Lock()
	defer s.clientsMutex.Unlock()

	id := client.GetID()

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing client is not
	// overwritten.
	if _, ok := s.Clients[id]; ok {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("Client with id '%s' already exists.", id))
	}

	s.Clients[id] = client

	return nil
}

// UpdateClient replaces the client stored with the given id. It returns an error when no such client exists, or when
// the id of the given client differs from id.
func (s *MemoryStore) UpdateClient(_ context.Context, id string, client oauth2.Client) (err error) {
	s.clientsMutex.Lock()
	defer s.clientsMutex.Unlock()

	if _, ok := s.Clients[id]; !ok {
		return errorsx.WithStack(oauth2.ErrNotFound.WithHintf("No client with id '%s' was found.", id))
	}

	// The id argument and the client's own id must agree.
	// ASVS v5.0.0-2.2.3: Related values must be consistent. A client can not be stored under the id of another one.
	if client.GetID() != id {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The client with id '%s' can not be updated with a client with id '%s'.", id, client.GetID()))
	}

	s.Clients[id] = client

	return nil
}

// DeleteClient removes the client with the given id, returning an error when no such client exists.
func (s *MemoryStore) DeleteClient(_ context.Context, id string) (err error) {
	if !lockedDelete(&s.clientsMutex, s.Clients, id) {
		return errorsx.WithStack(oauth2.ErrNotFound.WithHintf("No client with id '%s' was found.", id))
	}

	return nil
}

// SetTokenLifespans replaces the stored client with a copy that has the given lifespans. A client already returned by
// GetClient is not modified.
func (s *MemoryStore) SetTokenLifespans(clientID string, lifespans *oauth2.ClientLifespanConfig) error {
	s.clientsMutex.Lock()
	defer s.clientsMutex.Unlock()

	if client, ok := s.Clients[clientID]; ok {
		if clc, ok := client.(*oauth2.DefaultClientWithCustomTokenLifespans); ok {
			updated := *clc
			updated.SetTokenLifespans(lifespans)

			s.Clients[clientID] = &updated

			return nil
		}

		return oauth2.ErrorToRFC6749Error(errors.New("failed to set token lifespans due to failed client type assertion"))
	}

	return oauth2.ErrNotFound
}

// ClientAssertionJWTValid returns oauth2.ErrJTIKnown when the client has already used the 'jti' in an unexpired client
// assertion. The 'jti' is scoped to the client per RFC 7519 Section 4.1.7, see JTIMarker.
func (s *MemoryStore) ClientAssertionJWTValid(_ context.Context, clientID, jti string) error {
	return s.isJTIKnown(s.ClientAssertionJTIs, JTIMarker{Issuer: clientID, JTI: jti})
}

// SetClientAssertionJWT marks the 'jti' as used by the client until exp, returning oauth2.ErrJTIKnown when it is
// already marked. The 'jti' is scoped to the client per RFC 7519 Section 4.1.7, see JTIMarker.
func (s *MemoryStore) SetClientAssertionJWT(_ context.Context, clientID, jti string, exp time.Time) error {
	return s.setJTI(s.ClientAssertionJTIs, &s.clientAssertionJTIsPruneAt, JTIMarker{Issuer: clientID, JTI: jti}, exp)
}

func (s *MemoryStore) isJTIKnown(jtis map[JTIMarker]time.Time, marker JTIMarker) error {
	s.jtisMutex.RLock()
	defer s.jtisMutex.RUnlock()

	// ASVS v5.0.0-10.4.16: Client authentication resists replay. A 'jti' which was used is known until it expires.
	if exp, exists := jtis[marker]; exists && exp.After(s.now()) {
		return oauth2.ErrJTIKnown
	}

	return nil
}

func (s *MemoryStore) setJTI(jtis map[JTIMarker]time.Time, pruneAt *time.Time, marker JTIMarker, exp time.Time) error {
	s.jtisMutex.Lock()
	defer s.jtisMutex.Unlock()

	// ASVS v5.0.0-10.4.16, v5.0.0-15.4.2: Client authentication resists replay. A 'jti' is checked and stored in one
	// locked step, so only one use succeeds.
	if !setUnexpired(jtis, pruneAt, marker, exp, s.now()) {
		return oauth2.ErrJTIKnown
	}

	return nil
}

func setUnexpired[K comparable](entries map[K]time.Time, pruneAt *time.Time, key K, expiresAt, now time.Time) (ok bool) {
	pruneExpired(entries, pruneAt, now)

	if e, exists := entries[key]; exists && !e.Before(now) {
		return false
	}

	entries[key] = expiresAt

	return true
}

func pruneExpired[K comparable](entries map[K]time.Time, pruneAt *time.Time, now time.Time) {
	pruneExpiredFunc(entries, pruneAt, now, func(exp time.Time) time.Time { return exp })
}

func pruneExpiredFunc[K comparable, V any](entries map[K]V, pruneAt *time.Time, now time.Time, expiry func(V) time.Time) {
	if now.Before(*pruneAt) {
		return
	}

	*pruneAt = now.Add(memoryStorePruneInterval)

	// ASVS v5.0.0-14.2.7: Outdated data is deleted. Expired markers are removed on insert once per interval.
	maps.DeleteFunc(entries, func(_ K, value V) bool {
		return expiry(value).Before(now)
	})
}

func lockedGet[K comparable, V any](mu *sync.RWMutex, entries map[K]V, key K) (value V, err error) {
	// ASVS v5.0.0-15.4.1: Data shared between goroutines is locked.
	mu.RLock()
	defer mu.RUnlock()

	value, ok := entries[key]
	if !ok {
		return value, oauth2.ErrNotFound
	}

	return value, nil
}

func lockedSet[K comparable, V any](mu sync.Locker, entries map[K]V, key K, value V) {
	// ASVS v5.0.0-15.4.1: Data shared between goroutines is locked.
	mu.Lock()
	defer mu.Unlock()

	entries[key] = value
}

func lockedDelete[K comparable, V any](mu sync.Locker, entries map[K]V, key K) (found bool) {
	mu.Lock()
	defer mu.Unlock()

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. Only one caller is told that it
	// deleted the entry.
	if _, found = entries[key]; found {
		delete(entries, key)
	}

	return found
}

// CreateAuthorizeCodeSession stores the request against the authorization code as an active code.
func (s *MemoryStore) CreateAuthorizeCodeSession(_ context.Context, signature string, req oauth2.Requester) error {
	s.authorizeCodesMutex.Lock()
	defer s.authorizeCodesMutex.Unlock()

	s.AuthorizeCodes[signature] = StoreAuthorizeCode{active: true, Requester: req}

	return nil
}

// GetAuthorizeCodeSession returns the request stored against the authorization code, or oauth2.ErrNotFound when no
// session exists for it. When the code has been invalidated it returns the request alongside
// oauth2.ErrInvalidatedAuthorizeCode.
func (s *MemoryStore) GetAuthorizeCodeSession(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	s.authorizeCodesMutex.RLock()
	defer s.authorizeCodesMutex.RUnlock()

	rel, ok := s.AuthorizeCodes[signature]
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	// ASVS v5.0.0-10.4.2: An authorization code is used once. The request is returned with the error so that the tokens
	// issued for it can be revoked.
	if !rel.active {
		return rel, oauth2.ErrInvalidatedAuthorizeCode
	}

	return rel.Requester, nil
}

// InvalidateAuthorizeCodeSession marks the authorization code as invalidated. It returns oauth2.ErrNotFound when no
// session exists for the code, and oauth2.ErrInvalidatedAuthorizeCode when the code is already invalidated.
func (s *MemoryStore) InvalidateAuthorizeCodeSession(ctx context.Context, signature string) error {
	s.authorizeCodesMutex.Lock()
	defer s.authorizeCodesMutex.Unlock()

	rel, ok := s.AuthorizeCodes[signature]
	if !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-10.4.2, v5.0.0-15.4.2: An authorization code is used once. It is checked and made inactive in one
	// locked step.
	if !rel.active {
		return oauth2.ErrInvalidatedAuthorizeCode
	}

	rel.active = false

	s.AuthorizeCodes[signature] = rel

	return nil
}

// CreatePKCERequestSession stores the PKCE request against the authorization code.
func (s *MemoryStore) CreatePKCERequestSession(_ context.Context, code string, req oauth2.Requester) error {
	lockedSet(&s.pkcesMutex, s.PKCES, code, req)

	return nil
}

// GetPKCERequestSession returns the PKCE request stored against the authorization code, or oauth2.ErrNotFound when no
// session exists for it.
func (s *MemoryStore) GetPKCERequestSession(_ context.Context, code string, _ oauth2.Session) (oauth2.Requester, error) {
	return lockedGet(&s.pkcesMutex, s.PKCES, code)
}

// SetPKCEChallengeUsed records the code challenge as used by the client until expiresAt, returning
// oauth2.ErrPKCEChallengeReused when the client already used it and the record has not expired.
func (s *MemoryStore) SetPKCEChallengeUsed(_ context.Context, clientID, challenge string, expiresAt time.Time) error {
	s.pkcesMutex.Lock()
	defer s.pkcesMutex.Unlock()

	if s.PKCEChallenges == nil {
		s.PKCEChallenges = make(map[ClientValueMarker]time.Time)
	}

	// ASVS v5.0.0-10.4.6, v5.0.0-15.4.2: Interception of a code is mitigated with PKCE. A challenge used before by the
	// client is found and stored in one locked step.
	if !setUnexpired(s.PKCEChallenges, &s.pkceChallengesPruneAt, ClientValueMarker{ClientID: clientID, Value: challenge}, expiresAt, s.now()) {
		return oauth2.ErrPKCEChallengeReused
	}

	return nil
}

// DeletePKCERequestSession removes the PKCE request stored against the authorization code. Deleting a code that has no
// session is not an error.
func (s *MemoryStore) DeletePKCERequestSession(_ context.Context, code string) error {
	lockedDelete(&s.pkcesMutex, s.PKCES, code)

	return nil
}

// CreateAccessTokenSession stores the request against the access token signature and adds the signature to those
// recorded against the request ID so RevokeAccessToken can find every access token issued for the request.
func (s *MemoryStore) CreateAccessTokenSession(_ context.Context, signature string, req oauth2.Requester) error {
	// We first lock accessTokenRequestIDsMutex and then accessTokensMutex because this is the same order
	// locking happens in RevokeAccessToken and using the same order prevents deadlocks.
	// ASVS v5.0.0-15.4.3: Locks are used consistently. The two mutexes are always taken in this order, so there is no
	// deadlock.
	s.accessTokenRequestIDsMutex.Lock()
	defer s.accessTokenRequestIDsMutex.Unlock()

	s.accessTokensMutex.Lock()
	defer s.accessTokensMutex.Unlock()

	s.AccessTokens[signature] = req

	signatures, ok := s.AccessTokenRequestIDs[req.GetID()]
	if !ok {
		signatures = make(map[string]struct{})
		s.AccessTokenRequestIDs[req.GetID()] = signatures
	}

	// ASVS v5.0.0-10.4.2, v5.0.0-10.4.5: Tokens can be revoked after a replay. Every access token of a request is
	// indexed.
	signatures[signature] = struct{}{}

	return nil
}

// GetAccessTokenSession returns the request stored against the access token signature, or oauth2.ErrNotFound when no
// session exists for it.
func (s *MemoryStore) GetAccessTokenSession(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	return lockedGet(&s.accessTokensMutex, s.AccessTokens, signature)
}

// DeleteAccessTokenSession removes the session stored against the access token signature. Deleting a signature that
// has no session is not an error.
func (s *MemoryStore) DeleteAccessTokenSession(_ context.Context, signature string) error {
	s.accessTokenRequestIDsMutex.Lock()
	defer s.accessTokenRequestIDsMutex.Unlock()

	s.accessTokensMutex.Lock()
	defer s.accessTokensMutex.Unlock()

	if req, ok := s.AccessTokens[signature]; ok {
		if signatures, ok := s.AccessTokenRequestIDs[req.GetID()]; ok {
			delete(signatures, signature)

			if len(signatures) == 0 {
				delete(s.AccessTokenRequestIDs, req.GetID())
			}
		}
	}

	delete(s.AccessTokens, signature)

	return nil
}

// CreateClientRegistrationTokenSession stores the request against the client registration token signature, in a
// namespace separate from access tokens.
func (s *MemoryStore) CreateClientRegistrationTokenSession(_ context.Context, signature string, req oauth2.Requester) error {
	lockedSet(&s.clientRegistrationTokensMutex, s.ClientRegistrationTokens, signature, req)

	return nil
}

// GetClientRegistrationTokenSession returns the request stored against the client registration token signature.
func (s *MemoryStore) GetClientRegistrationTokenSession(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	return lockedGet(&s.clientRegistrationTokensMutex, s.ClientRegistrationTokens, signature)
}

// DeleteClientRegistrationTokenSession removes the session stored against the client registration token signature.
func (s *MemoryStore) DeleteClientRegistrationTokenSession(_ context.Context, signature string) error {
	lockedDelete(&s.clientRegistrationTokensMutex, s.ClientRegistrationTokens, signature)

	return nil
}

// CreateRefreshTokenSession stores the request against the refresh token signature as an active token, retaining the
// signature of the access token issued alongside it, and records the signature against the request ID so
// RevokeRefreshToken and RotateRefreshToken can find it later.
func (s *MemoryStore) CreateRefreshTokenSession(_ context.Context, signature, accessTokenSignature string, req oauth2.Requester) error {
	// We first lock refreshTokenRequestIDsMutex and then refreshTokensMutex because this is the same order
	// locking happens in RevokeRefreshToken and using the same order prevents deadlocks.
	// ASVS v5.0.0-15.4.3: Locks are used consistently. The two mutexes are always taken in this order, so there is no
	// deadlock.
	s.refreshTokenRequestIDsMutex.Lock()
	defer s.refreshTokenRequestIDsMutex.Unlock()

	s.refreshTokensMutex.Lock()
	defer s.refreshTokensMutex.Unlock()

	s.RefreshTokens[signature] = StoreRefreshToken{active: true, accessTokenSignature: accessTokenSignature, Requester: req}
	s.RefreshTokenRequestIDs[req.GetID()] = signature

	if s.refreshTokenFamilies == nil {
		s.refreshTokenFamilies = make(map[string]map[string]struct{})
	}

	signatures, ok := s.refreshTokenFamilies[req.GetID()]
	if !ok {
		signatures = make(map[string]struct{})
		s.refreshTokenFamilies[req.GetID()] = signatures
	}

	// ASVS v5.0.0-10.4.5: Tokens can be revoked after a replay. Every refresh token of a request is kept as a family.
	signatures[signature] = struct{}{}

	return nil
}

// GetRefreshTokenSession returns the request stored against the refresh token signature, or oauth2.ErrNotFound when no
// session exists for it. When the refresh token has been deactivated, or the grace period it was rotated with has
// ended, it returns the request alongside oauth2.ErrInactiveToken so the refresh token grant handler can revoke the
// rest of the authorization grant.
func (s *MemoryStore) GetRefreshTokenSession(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	s.refreshTokensMutex.RLock()
	defer s.refreshTokensMutex.RUnlock()

	rel, ok := s.RefreshTokens[signature]
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	// ASVS v5.0.0-10.4.5: A refresh token which was rotated is refused. The request is returned with the error so that
	// its family can be revoked.
	if !rel.isActive(s.now()) {
		return rel, oauth2.ErrInactiveToken
	}

	return rel, nil
}

// UpdateRefreshTokenSession replaces the request stored against the refresh token signature, keeping its active state
// and the signature of the access token issued alongside it. It returns oauth2.ErrNotFound when no session exists for
// the signature.
func (s *MemoryStore) UpdateRefreshTokenSession(_ context.Context, signature string, req oauth2.Requester) error {
	s.refreshTokensMutex.Lock()
	defer s.refreshTokensMutex.Unlock()

	rel, ok := s.RefreshTokens[signature]
	if !ok {
		return oauth2.ErrNotFound
	}

	rel.Requester = req
	s.RefreshTokens[signature] = rel

	return nil
}

// DeleteRefreshTokenSession removes the session stored against the refresh token signature. Deleting a signature that
// has no session is not an error.
func (s *MemoryStore) DeleteRefreshTokenSession(_ context.Context, signature string) error {
	lockedDelete(&s.refreshTokensMutex, s.RefreshTokens, signature)

	return nil
}

// Authenticate compares the secret to the password stored for the user and returns a new random identifier when they
// match. It returns oauth2.ErrNotFound when the user does not exist or the secret does not match.
func (s *MemoryStore) Authenticate(ctx context.Context, name string, secret string) (string, error) {
	s.usersMutex.RLock()
	defer s.usersMutex.RUnlock()

	rel, ok := s.Users[name]
	// MISS ASVS v5.0.0-6.3.8: Valid users can not be found from a failed login. An unknown user returns without the
	// debug text of a wrong password. This store is only a reference.
	if !ok {
		return "", oauth2.ErrNotFound
	}

	// MISS ASVS v5.0.0-11.2.4, v5.0.0-11.4.2: Passwords are hashed and compared in constant time. This compares
	// plaintext and stops at the first difference. This store is only a reference.
	if rel.Password != secret {
		return "", oauth2.ErrNotFound.WithDebug("Invalid credentials.")
	}

	return uuid.New().String(), nil
}

// RevokeRefreshToken deactivates every refresh token recorded against the request ID, including one which is within
// the grace period it was rotated with. A request ID with no recorded refresh token is not an error. It returns
// oauth2.ErrNotFound when the session of the most recent refresh token has been deleted, having deactivated the rest.
func (s *MemoryStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	s.refreshTokenRequestIDsMutex.Lock()
	defer s.refreshTokenRequestIDsMutex.Unlock()

	s.refreshTokensMutex.Lock()
	defer s.refreshTokensMutex.Unlock()

	return s.deactivateRefreshTokens(requestID)
}

func (s *MemoryStore) deactivateRefreshTokens(requestID string) error {
	// ASVS v5.0.0-10.4.5: A replay revokes the authorization. Every refresh token of the request is made inactive.
	for signature := range s.refreshTokenFamilies[requestID] {
		s.deactivateRefreshToken(signature)
	}

	if signature, exists := s.RefreshTokenRequestIDs[requestID]; exists {
		if _, ok := s.RefreshTokens[signature]; !ok {
			return oauth2.ErrNotFound
		}

		s.deactivateRefreshToken(signature)
	}

	return nil
}

func (s *MemoryStore) deactivateRefreshToken(signature string) {
	if rel, ok := s.RefreshTokens[signature]; ok {
		rel.active = false
		s.RefreshTokens[signature] = rel
	}
}

// RotateRefreshToken deactivates the refresh token and revokes the access tokens issued for the same request, which
// the request ID locates. It returns oauth2.ErrInactiveToken when the refresh token with the given signature is
// already inactive, as it is when a concurrent request rotated it first, and oauth2.ErrNotFound when it does not exist.
func (s *MemoryStore) RotateRefreshToken(ctx context.Context, requestID string, signature string) error {
	if _, err := s.rotateRefreshToken(signature, time.Time{}); err != nil {
		return err
	}

	return s.RevokeAccessToken(ctx, requestID)
}

// RotateRefreshTokenWithGracePeriod records the deadline after which the refresh token is inactive, unless an earlier
// rotation already recorded one, and revokes only the access token issued alongside the refresh token. It returns
// oauth2.ErrInactiveToken when the refresh token with the given signature is already inactive, as it is once its
// deadline has passed, and oauth2.ErrNotFound when it does not exist.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func (s *MemoryStore) RotateRefreshTokenWithGracePeriod(ctx context.Context, _ string, signature string, deadline time.Time) error {
	accessTokenSignature, err := s.rotateRefreshToken(signature, deadline)
	if err != nil {
		return err
	}

	if accessTokenSignature == "" {
		return nil
	}

	return s.DeleteAccessTokenSession(ctx, accessTokenSignature)
}

func (s *MemoryStore) rotateRefreshToken(signature string, deadline time.Time) (accessTokenSignature string, err error) {
	s.refreshTokenRequestIDsMutex.Lock()
	defer s.refreshTokenRequestIDsMutex.Unlock()

	s.refreshTokensMutex.Lock()
	defer s.refreshTokensMutex.Unlock()

	rel, exists := s.RefreshTokens[signature]

	switch {
	case !exists:
		return "", oauth2.ErrNotFound
	// ASVS v5.0.0-10.4.5, v5.0.0-15.4.2: A refresh token is rotated once. It is checked and changed in one locked step.
	case !rel.isActive(s.now()):
		return "", oauth2.ErrInactiveToken
	case deadline.IsZero():
		rel.active = false
	// ASVS v5.0.0-10.4.5: Replay of a refresh token is limited. The deadline of the grace period is set once and a
	// reuse does not extend it.
	case rel.graceDeadline.IsZero():
		rel.graceDeadline = deadline
	}

	s.RefreshTokens[signature] = rel

	return rel.accessTokenSignature, nil
}

// RevokeAccessToken removes every access token issued for the request ID. RFC 7009 Section 2.1 states revoking a
// refresh token SHOULD invalidate all access tokens based on the same authorization grant, and one request ID may own
// several of them.
func (s *MemoryStore) RevokeAccessToken(_ context.Context, requestID string) error {
	s.accessTokenRequestIDsMutex.Lock()
	defer s.accessTokenRequestIDsMutex.Unlock()

	s.accessTokensMutex.Lock()
	defer s.accessTokensMutex.Unlock()

	// ASVS v5.0.0-7.4.1, v5.0.0-10.4.2, v5.0.0-10.4.5: Terminated sessions can not be used. Every access token of the
	// request is deleted.
	for signature := range s.AccessTokenRequestIDs[requestID] {
		delete(s.AccessTokens, signature)
	}

	delete(s.AccessTokenRequestIDs, requestID)

	return nil
}

// GetRFC7523TrustedIssuer returns a copy of the trust configuration registered for the issuer, or oauth2.ErrNotFound
// when none is registered.
func (s *MemoryStore) GetRFC7523TrustedIssuer(_ context.Context, issuer string) (*oauth2.RFC7523TrustedIssuer, error) {
	s.rfc7523Mutex.RLock()
	defer s.rfc7523Mutex.RUnlock()

	trusted, ok := s.RFC7523TrustedIssuers[issuer]
	// ASVS v5.0.0-9.1.3: Keys come only from a trusted source for the issuer. An issuer which is not configured is
	// refused.
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	trusted.SigningAlgs = slices.Clone(trusted.SigningAlgs)
	trusted.Subjects = slices.Clone(trusted.Subjects)
	trusted.Scopes = slices.Clone(trusted.Scopes)
	trusted.Audience = slices.Clone(trusted.Audience)
	trusted.Clients = slices.Clone(trusted.Clients)
	trusted.JSONWebKeys = cloneJSONWebKeySet(trusted.JSONWebKeys)

	return &trusted, nil
}

// ResolveRFC7523Subject returns the subject registered for the grant's issuer and 'sub' claim, or oauth2.ErrNotFound
// when none is registered.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-2.4.2
func (s *MemoryStore) ResolveRFC7523Subject(_ context.Context, _ oauth2.Client, trusted *oauth2.RFC7523TrustedIssuer, _ string, claims map[string]any) (string, error) {
	subject, ok := claims[consts.ClaimSubject].(string)
	if !ok || trusted == nil {
		return "", oauth2.ErrNotFound
	}

	s.rfc7523Mutex.RLock()
	defer s.rfc7523Mutex.RUnlock()

	// ASVS v5.0.0-6.8.1, v5.0.0-10.3.3: A user can not be spoofed by another issuer. The subject is looked up together
	// with its issuer.
	if resolved, ok := s.RFC7523Subjects[RFC7523SubjectKey{Issuer: trusted.Issuer, Subject: subject}]; ok {
		return resolved, nil
	}

	return "", oauth2.ErrNotFound
}

// IsRFC7523JWTUsed reports whether the issuer has already used the 'jti' in an unexpired RFC 7523 authorization grant.
// The 'jti' is scoped to the issuer per RFC 7519 Section 4.1.7, see JTIMarker.
func (s *MemoryStore) IsRFC7523JWTUsed(_ context.Context, issuer, jti string) (bool, error) {
	return s.isJTIKnown(s.RFC7523JTIs, JTIMarker{Issuer: issuer, JTI: jti}) != nil, nil
}

// MarkRFC7523JWTUsedForTime marks the issuer's 'jti' as used until exp, returning oauth2.ErrJTIKnown when it is
// already marked. The 'jti' is scoped to the issuer per RFC 7519 Section 4.1.7, see JTIMarker.
func (s *MemoryStore) MarkRFC7523JWTUsedForTime(_ context.Context, issuer, jti string, exp time.Time) error {
	return s.setJTI(s.RFC7523JTIs, &s.rfc7523JTIsPruneAt, JTIMarker{Issuer: issuer, JTI: jti}, exp)
}

// GetIDJAGRelationship returns a copy of the relationship registered for the client and audience, or of the client's
// relationship whose issuer is the audience, oauth2.ErrAccessDenied when the audience is only registered for another
// client, and oauth2.ErrNotFound when it is not registered at all.
func (s *MemoryStore) GetIDJAGRelationship(_ context.Context, request oauth2.AccessRequester, audience string) (*oauth2.IDJAGRelationship, error) {
	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	clientID := request.GetClient().GetID()

	relationship, ok := s.IDJAGRelationships[IDJAGRelationshipKey{ClientID: clientID, Audience: audience}]
	if !ok {
		for key, other := range s.IDJAGRelationships {
			if key.ClientID == clientID && other.Issuer == audience {
				relationship, ok = other, true

				break
			}
		}
	}

	if !ok {
		for key, other := range s.IDJAGRelationships {
			if key.Audience == audience || other.Issuer == audience {
				// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client without a relationship to the
				// audience is refused.
				return nil, oauth2.ErrAccessDenied.WithHintf("The OAuth 2.0 Client is not authorized for the audience '%s'.", audience)
			}
		}

		return nil, oauth2.ErrNotFound
	}

	relationship.Scopes = slices.Clone(relationship.Scopes)
	relationship.Resources = slices.Clone(relationship.Resources)
	relationship.AuthorizationDetailsTypes = slices.Clone(relationship.AuthorizationDetailsTypes)
	relationship.ACRValues = slices.Clone(relationship.ACRValues)

	return &relationship, nil
}

// GetIDJAGSubject returns the subject identifier registered for the session subject at the Resource Authorization
// Server of the relationship, or oauth2.ErrNotFound when none is registered.
func (s *MemoryStore) GetIDJAGSubject(_ context.Context, request oauth2.AccessRequester, relationship *oauth2.IDJAGRelationship) (string, error) {
	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	if subject, ok := s.IDJAGAudienceSubjects[IDJAGAudienceSubjectKey{Issuer: relationship.Issuer, Subject: request.GetSession().GetSubject()}]; ok {
		return subject, nil
	}

	return "", oauth2.ErrNotFound
}

// GetIDJAGClaims returns a deep copy of the claims registered for the session subject at the Resource Authorization
// Server of the relationship, or nil when none are registered.
func (s *MemoryStore) GetIDJAGClaims(_ context.Context, request oauth2.AccessRequester, relationship *oauth2.IDJAGRelationship) (map[string]any, error) {
	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	return clone.Map(s.IDJAGAudienceClaims[IDJAGAudienceSubjectKey{Issuer: relationship.Issuer, Subject: request.GetSession().GetSubject()}]), nil
}

// GetIDJAGTrustedIssuer returns a copy of the trust configuration registered for the issuer.
func (s *MemoryStore) GetIDJAGTrustedIssuer(_ context.Context, issuer string) (*oauth2.IDJAGTrustedIssuer, error) {
	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	trusted, ok := s.IDJAGTrustedIssuers[issuer]
	// ASVS v5.0.0-9.1.3: Keys come only from a trusted source for the issuer. An issuer which is not configured is
	// refused.
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	trusted.SigningAlgs = slices.Clone(trusted.SigningAlgs)
	trusted.Clients = slices.Clone(trusted.Clients)
	trusted.JSONWebKeys = cloneJSONWebKeySet(trusted.JSONWebKeys)

	return &trusted, nil
}

// IsIDJAGTenantTrusted reports whether the grant's issuer and tenant are registered for its recipient tenant. A
// 'aud_tenant' claim that is present but empty or not a string is not trusted.
func (s *MemoryStore) IsIDJAGTenantTrusted(_ context.Context, claims map[string]any) (bool, error) {
	issuer, _ := claims[consts.ClaimIssuer].(string)
	tenant, _ := claims[consts.ClaimTenant].(string)

	audienceTenant, ok := idjagAudienceTenant(claims)
	if !ok {
		return false, nil
	}

	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	// ASVS v5.0.0-8.4.1: One tenant can not affect another. The issuer, its tenant and the tenant of the audience must
	// be trusted together.
	_, trusted := s.IDJAGTenants[IDJAGTenantKey{Issuer: issuer, Tenant: tenant, AudienceTenant: audienceTenant}]

	return trusted, nil
}

// IsIDJAGResourceGoverned reports whether the resource is registered for the grant's issuer and 'aud_tenant' claim. A
// 'aud_tenant' claim that is present but empty or not a string governs nothing.
func (s *MemoryStore) IsIDJAGResourceGoverned(_ context.Context, claims map[string]any, resource string) (bool, error) {
	issuer, _ := claims[consts.ClaimIssuer].(string)

	audienceTenant, ok := idjagAudienceTenant(claims)
	if !ok {
		return false, nil
	}

	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	// ASVS v5.0.0-8.2.2, v5.0.0-8.4.1: Data is limited to permitted consumers. A resource is governed per issuer and
	// tenant.
	_, governed := s.IDJAGResources[IDJAGResourceKey{Issuer: issuer, AudienceTenant: audienceTenant, Resource: resource}]

	return governed, nil
}

func cloneJSONWebKeySet(jwks *jose.JSONWebKeySet) *jose.JSONWebKeySet {
	if jwks == nil {
		return nil
	}

	return &jose.JSONWebKeySet{Keys: slices.Clone(jwks.Keys)}
}

func idjagAudienceTenant(claims map[string]any) (tenant string, ok bool) {
	value, present := claims[consts.ClaimAudienceTenant]
	if !present {
		return "", true
	}

	// ASVS v5.0.0-15.3.5: Values must have the correct type. A tenant which is not a string or is empty is refused.
	tenant, ok = value.(string)

	return tenant, ok && tenant != ""
}

// ResolveIDJAGSubject returns the subject registered for the grant's issuer, tenant and subject, or oauth2.ErrNotFound
// when none is registered.
func (s *MemoryStore) ResolveIDJAGSubject(_ context.Context, _ oauth2.Client, claims map[string]any) (string, error) {
	issuer, _ := claims[consts.ClaimIssuer].(string)
	subject, _ := claims[consts.ClaimSubject].(string)

	if subject == "" {
		return "", oauth2.ErrNotFound
	}

	var tenant string

	if value, ok := claims[consts.ClaimTenant]; ok {
		// ASVS v5.0.0-15.3.5: Values must have the correct type. A tenant which is not a string or is empty is refused.
		if tenant, ok = value.(string); !ok || tenant == "" {
			return "", oauth2.ErrNotFound
		}
	}

	s.idjagMutex.RLock()
	defer s.idjagMutex.RUnlock()

	// ASVS v5.0.0-6.8.1, v5.0.0-8.4.1, v5.0.0-10.3.3: A user can not be spoofed by another issuer or tenant. The
	// subject is looked up together with both.
	if resolved, ok := s.IDJAGSubjects[IDJAGSubjectKey{Issuer: issuer, Tenant: tenant, Subject: subject}]; ok {
		return resolved, nil
	}

	return "", oauth2.ErrNotFound
}

// IsIDJAGUsed reports whether the issuer's 'jti' was already redeemed and is unexpired.
func (s *MemoryStore) IsIDJAGUsed(_ context.Context, issuer, jti string) (bool, error) {
	return s.isJTIKnown(s.IDJAGJTIs, JTIMarker{Issuer: issuer, JTI: jti}) != nil, nil
}

// MarkIDJAGUsed marks the issuer's 'jti' as redeemed until exp, returning oauth2.ErrJTIKnown when it is already marked.
func (s *MemoryStore) MarkIDJAGUsed(_ context.Context, issuer, jti string, exp time.Time) error {
	return s.setJTI(s.IDJAGJTIs, &s.idjagJTIsPruneAt, JTIMarker{Issuer: issuer, JTI: jti}, exp)
}

// CreatePARSession stores the pushed authorization request context. The requestURI is used to derive the key.
func (s *MemoryStore) CreatePARSession(ctx context.Context, requestURI string, request oauth2.AuthorizeRequester) error {
	lockedSet(&s.parSessionsMutex, s.PARSessions, requestURI, request)

	return nil
}

// GetPARSession gets the push authorization request context. If the request is nil, a new request object
// is created. Otherwise, the same object is updated.
func (s *MemoryStore) GetPARSession(ctx context.Context, requestURI string) (oauth2.AuthorizeRequester, error) {
	return lockedGet(&s.parSessionsMutex, s.PARSessions, requestURI)
}

// DeletePARSession deletes the context. It returns oauth2.ErrNotFound if the context does not exist, so a request_uri
// is only consumed once per RFC 9126 Section 4.
//
// See: https://datatracker.ietf.org/doc/html/rfc9126#section-4
func (s *MemoryStore) DeletePARSession(ctx context.Context, requestURI string) (err error) {
	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A 'request_uri' is used once. Only the caller which deletes it succeeds.
	if !lockedDelete(&s.parSessionsMutex, s.PARSessions, requestURI) {
		return oauth2.ErrNotFound
	}

	return nil
}

// SetTokenExchangeCustomJWTs marks the 'jti' of every token as used until its expiry, or marks none and returns
// oauth2.ErrJTIKnown when any is already marked or is given twice. The 'jti' is scoped to the issuer per RFC 7519
// Section 4.1.7, see JTIMarker.
func (s *MemoryStore) SetTokenExchangeCustomJWTs(_ context.Context, tokens []oauth2.TokenExchangeCustomJWT) error {
	s.jtisMutex.Lock()
	defer s.jtisMutex.Unlock()

	now := s.now()

	pruneExpired(s.TokenExchangeJTIs, &s.tokenExchangeJTIsPruneAt, now)

	markers := make(map[JTIMarker]time.Time, len(tokens))

	for _, token := range tokens {
		marker := JTIMarker{Issuer: token.Issuer, JTI: token.JTI}

		if _, exists := markers[marker]; exists {
			return oauth2.ErrJTIKnown
		}

		// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A 'jti' is used once. All are checked before any is stored, in one locked
		// step.
		if exp, exists := s.TokenExchangeJTIs[marker]; exists && !exp.Before(now) {
			return oauth2.ErrJTIKnown
		}

		markers[marker] = token.ExpiresAt
	}

	// ASVS v5.0.0-2.3.3: An operation succeeds as a whole. All of the 'jti' values are stored or none.
	maps.Copy(s.TokenExchangeJTIs, markers)

	return nil
}

// GetSubjectForTokenExchange computes the session subject from the 'sub' claim and is used for token types where there
// is no way to know the subject value. For some token types, such as access and refresh tokens, the subject is
// well-defined and this function is not called.
func (s *MemoryStore) GetSubjectForTokenExchange(ctx context.Context, request oauth2.Requester, subjectToken map[string]any) (string, error) {
	sub, _ := subjectToken[consts.ClaimSubject].(string)
	if sub == "" {
		return "", oauth2.ErrInvalidRequest.WithHint("No subject found.")
	}

	return sub, nil
}

// CreateDeviceCodeSession stores the request against its device code signature and its user code signature. It returns
// oauth2.ErrDuplicateUserCode when the user code signature is already in use.
func (s *MemoryStore) CreateDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	// ASVS v5.0.0-6.6.2, v5.0.0-15.4.2: A code is bound to one request. A user code which is in use is not given to
	// another one.
	if _, exists := s.UserCodes[request.GetUserCodeSignature()]; exists {
		return oauth2.ErrDuplicateUserCode
	}

	s.DeviceCodes[request.GetDeviceCodeSignature()] = request
	s.UserCodes[request.GetUserCodeSignature()] = request

	return nil
}

// UpdateDeviceCodeSession replaces the request stored against the device code signature, and against the user code
// signature of the request. It does nothing when no session exists for the device code signature.
func (s *MemoryStore) UpdateDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	// Only update if exist.
	if _, exists := s.DeviceCodes[signature]; exists {
		s.DeviceCodes[signature] = request
		s.UserCodes[request.GetUserCodeSignature()] = request
	}

	return nil
}

// DecideDeviceCodeSession implements rfc8628.DecisionStorage.
func (s *MemoryStore) DecideDeviceCodeSession(_ context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	stored, ok := s.DeviceCodes[signature].(oauth2.DeviceAuthorizeRequester)
	if !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: A user code is used once. The first decision is final and is checked and stored
	// in one locked step.
	if !isDeviceCodeUndecided(stored) {
		return oauth2.ErrDeviceAuthorizeDecided
	}

	decided := copyDeviceCodeSession(request)

	copyDeviceCodePolling(decided, stored)

	s.DeviceCodes[signature] = decided
	s.UserCodes[decided.GetUserCodeSignature()] = decided

	return nil
}

// UpdateDeviceCodeSessionPolling implements rfc8628.PollStorage.
func (s *MemoryStore) UpdateDeviceCodeSessionPolling(_ context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	stored, ok := s.DeviceCodes[signature].(oauth2.DeviceAuthorizeRequester)
	if !ok {
		return nil
	}

	polled := copyDeviceCodeSession(stored)

	copyDeviceCodePolling(polled, request)

	s.DeviceCodes[signature] = polled
	s.UserCodes[polled.GetUserCodeSignature()] = polled

	return nil
}

// ClaimDeviceCodeSession implements rfc8628.ClaimStorage. An invalidated session is decided.
func (s *MemoryStore) ClaimDeviceCodeSession(_ context.Context, signature string, subject string) error {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	stored, ok := s.DeviceCodes[signature].(oauth2.DeviceAuthorizeRequester)
	if !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: A user code is used once. A decided or invalidated session can not be claimed.
	if s.InvalidatedDeviceCodes[signature] || !isDeviceCodeUndecided(stored) {
		return oauth2.ErrDeviceAuthorizeDecided
	}

	claimant, ok := copyDeviceCodeSession(stored).(oauth2.DeviceAuthorizeClaimRequester)
	if !ok {
		return errors.New("MemoryStore can only claim an oauth2.DeviceAuthorizeClaimRequester")
	}

	switch claimed := claimant.GetClaimSubject(); {
	case claimed == subject:
		return nil
	// ASVS v5.0.0-6.6.2: A code is bound to one authentication. Another user can not claim a session which is already
	// claimed.
	case claimed != "":
		return oauth2.ErrUserCodeClaimed
	}

	claimant.SetStatus(oauth2.DeviceAuthorizeStatusClaimed)
	claimant.SetClaimSubject(subject)

	s.DeviceCodes[signature] = claimant
	s.UserCodes[claimant.GetUserCodeSignature()] = claimant

	return nil
}

// copyDeviceCodeSession returns a shallow copy of a *oauth2.DeviceAuthorizeRequest, so a write replaces the stored
// request rather than mutating one a caller holds. Any other implementation is returned as is.
func copyDeviceCodeSession(request oauth2.DeviceAuthorizeRequester) oauth2.DeviceAuthorizeRequester {
	if req, ok := request.(*oauth2.DeviceAuthorizeRequest); ok {
		clone := *req

		return &clone
	}

	return request
}

func isDeviceCodeUndecided(request oauth2.DeviceAuthorizeRequester) bool {
	status := request.GetStatus()

	return status == oauth2.DeviceAuthorizeStatusNew || status == oauth2.DeviceAuthorizeStatusClaimed
}

func copyDeviceCodePolling(to, from oauth2.DeviceAuthorizeRequester) {
	to.SetLastChecked(from.GetLastChecked())

	if src, ok := from.(oauth2.DeviceAuthorizePollingRequester); ok {
		if dst, ok := to.(oauth2.DeviceAuthorizePollingRequester); ok {
			dst.SetPollingInterval(src.GetPollingInterval())
			dst.SetSlowDownCount(src.GetSlowDownCount())
		}
	}
}

// GetDeviceCodeSession returns the request stored against the device code signature, or oauth2.ErrNotFound when no
// session exists for it. When the device code has been invalidated it returns the request alongside
// oauth2.ErrInvalidatedDeviceCode.
func (s *MemoryStore) GetDeviceCodeSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.DeviceAuthorizeRequester, error) {
	s.deviceCodesMutex.RLock()
	defer s.deviceCodesMutex.RUnlock()

	rel, ok := s.DeviceCodes[signature].(oauth2.DeviceAuthorizeRequester)
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1: A code is used once. An invalidated device code is refused.
	if s.InvalidatedDeviceCodes[signature] {
		return copyDeviceCodeSession(rel), oauth2.ErrInvalidatedDeviceCode
	}

	return copyDeviceCodeSession(rel), nil
}

// GetDeviceCodeSessionByUserCode returns the request stored against the user code signature, or oauth2.ErrNotFound when
// no session exists for it. When the device code of the request has been invalidated it returns the request alongside
// oauth2.ErrInvalidatedDeviceCode.
func (s *MemoryStore) GetDeviceCodeSessionByUserCode(ctx context.Context, signature string, session oauth2.Session) (request oauth2.DeviceAuthorizeRequester, err error) {
	s.deviceCodesMutex.RLock()
	defer s.deviceCodesMutex.RUnlock()

	rel, ok := s.UserCodes[signature].(oauth2.DeviceAuthorizeRequester)
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1: A code is used once. The user code of an invalidated session is refused.
	if s.InvalidatedDeviceCodes[rel.GetDeviceCodeSignature()] {
		return copyDeviceCodeSession(rel), oauth2.ErrInvalidatedDeviceCode
	}

	return copyDeviceCodeSession(rel), nil
}

// InvalidateDeviceCodeSession marks the device code signature as invalidated. It returns oauth2.ErrNotFound when no
// session exists for the signature, and oauth2.ErrInvalidatedDeviceCode when it is already invalidated.
func (s *MemoryStore) InvalidateDeviceCodeSession(_ context.Context, signature string) (err error) {
	s.deviceCodesMutex.Lock()
	defer s.deviceCodesMutex.Unlock()

	if _, ok := s.DeviceCodes[signature]; !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: A code is used once. The device code is checked and invalidated in one locked
	// step.
	if s.InvalidatedDeviceCodes[signature] {
		return oauth2.ErrInvalidatedDeviceCode
	}

	if s.InvalidatedDeviceCodes == nil {
		s.InvalidatedDeviceCodes = make(map[string]bool)
	}

	s.InvalidatedDeviceCodes[signature] = true

	return nil
}

// cloneCIBARequest returns a copy of the request which shares no CIBA state with it, so that neither the caller nor a
// reader can alter the stored request by mutating its own. The session is shared, as for every other session type;
// see HydratingMemoryStore for a store which decouples it. A requester which is not a
// *oauth2.BackChannelAuthenticationRequest is returned as is.
func cloneCIBARequest(request oauth2.BackChannelAuthenticationRequester) oauth2.BackChannelAuthenticationRequester {
	req, ok := request.(*oauth2.BackChannelAuthenticationRequest)
	if !ok {
		return request
	}

	// ASVS v5.0.0-15.4.1: Data shared between goroutines is not raced on. Callers have a copy of the request, which
	// shares only its session.
	clone := *req
	clone.IDTokenHintClaims = maps.Clone(req.IDTokenHintClaims)
	clone.RequestContext = slices.Clone(req.RequestContext)

	return &clone
}

func copyCIBAPolling(to, from oauth2.BackChannelAuthenticationRequester) {
	to.SetLastPolled(from.GetLastPolled())
	to.SetPollID(from.GetPollID())
	to.SetPollingInterval(from.GetPollingInterval())
	to.SetSlowDownCount(from.GetSlowDownCount())
}

// CreateCIBASession stores a copy of the request against the 'auth_req_id' signature and indexes it by request ID.
func (s *MemoryStore) CreateCIBASession(_ context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) error {
	s.cibaSessionsMutex.Lock()
	defer s.cibaSessionsMutex.Unlock()

	if s.CIBASessions == nil {
		s.CIBASessions = make(map[string]oauth2.BackChannelAuthenticationRequester)
	}

	if s.CIBARequestIDs == nil {
		s.CIBARequestIDs = make(map[string]string)
	}

	id := request.GetID()

	s.CIBASessions[signature] = cloneCIBARequest(request)
	s.CIBARequestIDs[id] = signature

	return nil
}

// GetCIBASession returns a copy of the request stored against the 'auth_req_id' signature, or oauth2.ErrNotFound when
// no request is stored. When the signature has been invalidated it returns the request alongside
// oauth2.ErrInvalidatedCIBASession.
func (s *MemoryStore) GetCIBASession(_ context.Context, signature string, _ oauth2.Session) (oauth2.BackChannelAuthenticationRequester, error) {
	s.cibaSessionsMutex.RLock()
	defer s.cibaSessionsMutex.RUnlock()

	return s.getCIBASession(signature)
}

// GetCIBASessionByRequestID returns the request with the given request ID, with the same errors as GetCIBASession.
func (s *MemoryStore) GetCIBASessionByRequestID(_ context.Context, requestID string, _ oauth2.Session) (oauth2.BackChannelAuthenticationRequester, error) {
	s.cibaSessionsMutex.RLock()
	defer s.cibaSessionsMutex.RUnlock()

	signature, ok := s.CIBARequestIDs[requestID]
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	return s.getCIBASession(signature)
}

func (s *MemoryStore) getCIBASession(signature string) (oauth2.BackChannelAuthenticationRequester, error) {
	rel, ok := s.CIBASessions[signature]
	if !ok {
		return nil, oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1: A request is used once. An invalidated 'auth_req_id' is refused.
	if s.InvalidatedCIBASessions[signature] {
		return cloneCIBARequest(rel), oauth2.ErrInvalidatedCIBASession
	}

	return cloneCIBARequest(rel), nil
}

// UpdateCIBASession writes the polling state of the request, its last poll time, poll ID, polling interval and slow
// down count, onto the request stored against the 'auth_req_id' signature. It never alters the stored status, failure cause or
// session. It does nothing when no request is stored, or when the last poll time of the request is earlier than the
// stored one.
func (s *MemoryStore) UpdateCIBASession(_ context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) error {
	s.cibaSessionsMutex.Lock()
	defer s.cibaSessionsMutex.Unlock()

	stored, exists := s.CIBASessions[signature]
	if !exists {
		return nil
	}

	if request.GetLastPolled().Before(stored.GetLastPolled()) {
		return nil
	}

	updated := cloneCIBARequest(stored)

	copyCIBAPolling(updated, request)

	s.CIBASessions[signature] = updated

	return nil
}

// DecideCIBASession implements ciba.Storage. An invalidated request is decided. The stored polling state is kept.
func (s *MemoryStore) DecideCIBASession(_ context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) error {
	s.cibaSessionsMutex.Lock()
	defer s.cibaSessionsMutex.Unlock()

	stored, ok := s.CIBASessions[signature]
	if !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: A request is used once. The first decision is final and is checked and stored
	// in one locked step.
	if stored.GetStatus() != oauth2.CIBAStatusPending || s.InvalidatedCIBASessions[signature] {
		return oauth2.ErrCIBADecided
	}

	id := request.GetID()

	decided := cloneCIBARequest(request)

	copyCIBAPolling(decided, stored)

	s.CIBASessions[signature] = decided
	s.CIBARequestIDs[id] = signature

	return nil
}

// InvalidateCIBASession marks the 'auth_req_id' signature as invalidated. It returns oauth2.ErrNotFound when no request
// is stored for the signature, and oauth2.ErrInvalidatedCIBASession when it is already invalidated.
func (s *MemoryStore) InvalidateCIBASession(_ context.Context, signature string) error {
	s.cibaSessionsMutex.Lock()
	defer s.cibaSessionsMutex.Unlock()

	if _, ok := s.CIBASessions[signature]; !ok {
		return oauth2.ErrNotFound
	}

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: A request is used once. The 'auth_req_id' is checked and invalidated in one
	// locked step.
	if s.InvalidatedCIBASessions[signature] {
		return oauth2.ErrInvalidatedCIBASession
	}

	if s.InvalidatedCIBASessions == nil {
		s.InvalidatedCIBASessions = make(map[string]bool)
	}

	s.InvalidatedCIBASessions[signature] = true

	return nil
}

// CheckAndSetDPoPProofUsed implements rfc9449.DPoPReplayStorage. The jkt and nonce arguments are deliberately unused:
// this store keys on the endpoint the proof is bound to. See DPoPProofMarker for the trade-off that implies.
func (s *MemoryStore) CheckAndSetDPoPProofUsed(_ context.Context, jti, _, _, htm, htu string, exp time.Time) (bool, error) {
	s.dpopProofJTIsMutex.Lock()
	defer s.dpopProofJTIsMutex.Unlock()

	marker := DPoPProofMarker{JTI: jti, Method: htm, URL: htu}

	// ASVS v5.0.0-10.3.5, v5.0.0-15.4.2: Replay of a token is prevented. A DPoP proof is checked and stored in one
	// locked step, so only one use succeeds.
	if existing, ok := s.DPoPProofJTIs[marker]; ok && existing.After(s.now()) {
		return true, nil
	}

	pruneExpired(s.DPoPProofJTIs, &s.dpopProofJTIsPruneAt, s.now())

	s.DPoPProofJTIs[marker] = exp

	return false, nil
}

// CreateDPoPNonce stores the DPoP nonce until exp.
func (s *MemoryStore) CreateDPoPNonce(_ context.Context, nonce string, exp time.Time) error {
	s.dpopNoncesMutex.Lock()
	defer s.dpopNoncesMutex.Unlock()

	pruneExpired(s.DPoPNonces, &s.dpopNoncesPruneAt, s.now())

	s.DPoPNonces[nonce] = exp

	return nil
}

// IsDPoPNonceValid reports whether the DPoP nonce is known and has not expired.
func (s *MemoryStore) IsDPoPNonceValid(_ context.Context, nonce string) (bool, error) {
	s.dpopNoncesMutex.RLock()
	defer s.dpopNoncesMutex.RUnlock()

	exp, ok := s.DPoPNonces[nonce]
	if !ok {
		return false, nil
	}

	// ASVS v5.0.0-10.3.5: Replay of a token is prevented. A DPoP nonce is refused once it expires.
	return exp.After(s.now()), nil
}

// GetDPoPNonceExpiry implements rfc9449.DPoPNonceExpiryStorage. It returns the time the DPoP nonce is stored until, or
// oauth2.ErrNotFound when it is not known.
func (s *MemoryStore) GetDPoPNonceExpiry(_ context.Context, nonce string) (time.Time, error) {
	return lockedGet(&s.dpopNoncesMutex, s.DPoPNonces, nonce)
}

// ReserveClientRegistration implements oauth2.ClientRegistrationCounterStorage.
func (s *MemoryStore) ReserveClientRegistration(_ context.Context, key string, max int64) (err error) {
	s.clientRegistrationCountsMutex.Lock()
	defer s.clientRegistrationCountsMutex.Unlock()

	// ASVS v5.0.0-2.4.1, v5.0.0-15.4.2: Excessive calls are prevented. The registration limit is checked and counted in
	// one locked step.
	if s.ClientRegistrationCounts[key] >= max {
		return oauth2.ErrClientRegistrationLimitReached
	}

	s.ClientRegistrationCounts[key]++

	return nil
}

// ReleaseClientRegistration implements oauth2.ClientRegistrationCounterStorage.
func (s *MemoryStore) ReleaseClientRegistration(_ context.Context, key string) (err error) {
	s.clientRegistrationCountsMutex.Lock()
	defer s.clientRegistrationCountsMutex.Unlock()

	if s.ClientRegistrationCounts[key] > 0 {
		s.ClientRegistrationCounts[key]--
	}

	return nil
}

// CreateSSFStream implements oauth2.SSFStreamStorage.
func (s *MemoryStore) CreateSSFStream(ctx context.Context, stream *oauth2.SSFStream) (err error) {
	if stream == nil || stream.StreamID == "" || stream.ClientID == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The stream, its ID and its client ID are required."))
	}

	s.ssfStreamsMutex.Lock()
	defer s.ssfStreamsMutex.Unlock()

	if s.SSFStreams == nil {
		s.SSFStreams = make(map[string]*oauth2.SSFStream)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing stream is not
	// overwritten.
	if _, ok := s.SSFStreams[stream.StreamID]; ok {
		return errorsx.WithStack(oauth2.ErrSSFStreamConflict)
	}

	for _, existing := range s.SSFStreams {
		// ASVS v5.0.0-2.4.1, v5.0.0-15.4.2: Quotas can not be exhausted. A client has at most one stream.
		if existing.ClientID == stream.ClientID {
			return errorsx.WithStack(oauth2.ErrSSFStreamConflict)
		}
	}

	s.SSFStreams[stream.StreamID] = stream.Clone()

	return nil
}

// GetSSFStream implements oauth2.SSFStreamStorage.
func (s *MemoryStore) GetSSFStream(ctx context.Context, clientID, streamID string) (stream *oauth2.SSFStream, err error) {
	s.ssfStreamsMutex.RLock()
	defer s.ssfStreamsMutex.RUnlock()

	// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client reads only its own stream.
	if stored, ok := s.SSFStreams[streamID]; ok && stored.ClientID == clientID {
		return stored.Clone(), nil
	}

	return nil, errorsx.WithStack(oauth2.ErrNotFound)
}

// ListSSFStreams implements oauth2.SSFStreamStorage.
func (s *MemoryStore) ListSSFStreams(ctx context.Context, clientID string) (streams []*oauth2.SSFStream, err error) {
	s.ssfStreamsMutex.RLock()
	defer s.ssfStreamsMutex.RUnlock()

	for _, stored := range s.SSFStreams {
		// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client lists only its own streams.
		if stored.ClientID == clientID {
			streams = append(streams, stored.Clone())
		}
	}

	slices.SortFunc(streams, func(a, b *oauth2.SSFStream) int { return strings.Compare(a.StreamID, b.StreamID) })

	return streams, nil
}

// UpdateSSFStream implements oauth2.SSFStreamStorage.
func (s *MemoryStore) UpdateSSFStream(ctx context.Context, stream *oauth2.SSFStream) (err error) {
	if stream == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The stream is required."))
	}

	s.ssfStreamsMutex.Lock()
	defer s.ssfStreamsMutex.Unlock()

	stored, ok := s.SSFStreams[stream.StreamID]
	// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client changes only its own stream.
	if !ok || stored.ClientID != stream.ClientID {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	updated := stream.Clone()

	// ASVS v5.0.0-8.2.3, v5.0.0-15.3.3: Fields are limited to permitted changes. An update can not change the status or
	// the last verification.
	updated.Status, updated.StatusReason, updated.LastVerificationAt = stored.Status, stored.StatusReason, stored.LastVerificationAt

	s.SSFStreams[stream.StreamID] = updated

	return nil
}

// UpdateSSFStreamStatus implements oauth2.SSFStreamStorage.
func (s *MemoryStore) UpdateSSFStreamStatus(ctx context.Context, clientID, streamID, status, reason string) (err error) {
	return s.updateSSFStream(clientID, streamID, func(stored *oauth2.SSFStream) {
		stored.Status, stored.StatusReason = status, reason
	})
}

// UpdateSSFStreamLastVerification implements oauth2.SSFStreamStorage.
func (s *MemoryStore) UpdateSSFStreamLastVerification(ctx context.Context, clientID, streamID string, at time.Time) (err error) {
	return s.updateSSFStream(clientID, streamID, func(stored *oauth2.SSFStream) {
		stored.LastVerificationAt = at
	})
}

func (s *MemoryStore) updateSSFStream(clientID, streamID string, update func(stored *oauth2.SSFStream)) (err error) {
	s.ssfStreamsMutex.Lock()
	defer s.ssfStreamsMutex.Unlock()

	stored, ok := s.SSFStreams[streamID]
	// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client changes only its own stream.
	if !ok || stored.ClientID != clientID {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	update(stored)

	return nil
}

// DeleteSSFStream implements oauth2.SSFStreamStorage.
func (s *MemoryStore) DeleteSSFStream(ctx context.Context, clientID, streamID string) (err error) {
	s.ssfStreamsMutex.Lock()
	defer s.ssfStreamsMutex.Unlock()

	// ASVS v5.0.0-8.2.2: Data is limited to permitted consumers. A client deletes only its own stream.
	if stored, ok := s.SSFStreams[streamID]; !ok || stored.ClientID != clientID {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	delete(s.SSFStreams, streamID)

	return nil
}

// CreateGrant implements oauth2.GrantManagementStorage.
func (s *MemoryStore) CreateGrant(_ context.Context, grant *oauth2.Grant) (err error) {
	if grant == nil || grant.ID == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The grant and its ID are required."))
	}

	s.grantsMutex.Lock()
	defer s.grantsMutex.Unlock()

	if s.Grants == nil {
		s.Grants = make(map[string]oauth2.Grant)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing grant is not
	// overwritten.
	if _, ok := s.Grants[grant.ID]; ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The grant already exists."))
	}

	s.Grants[grant.ID] = *grant.Clone()

	return nil
}

// GetGrant implements oauth2.GrantManagementStorage.
func (s *MemoryStore) GetGrant(_ context.Context, id string) (grant *oauth2.Grant, err error) {
	s.grantsMutex.RLock()
	defer s.grantsMutex.RUnlock()

	stored, ok := s.Grants[id]
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	return stored.Clone(), nil
}

// UpdateGrant implements oauth2.GrantManagementStorage.
func (s *MemoryStore) UpdateGrant(_ context.Context, grant *oauth2.Grant) (err error) {
	if grant == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The grant is required."))
	}

	s.grantsMutex.Lock()
	defer s.grantsMutex.Unlock()

	stored, ok := s.Grants[grant.ID]
	if !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. A grant changed since it was read
	// is not overwritten.
	if stored.Version != grant.Version {
		return errorsx.WithStack(oauth2.ErrSerializationFailure)
	}

	updated := *grant.Clone()
	updated.Version++

	s.Grants[grant.ID] = updated

	return nil
}

// DeleteGrant implements oauth2.GrantManagementStorage.
func (s *MemoryStore) DeleteGrant(_ context.Context, id string) (err error) {
	if !lockedDelete(&s.grantsMutex, s.Grants, id) {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	return nil
}

func validateSSFReceiverStream(record *ssfreceiver.StreamRecord) (err error) {
	// ASVS v5.0.0-2.2.1: Input is checked against what is expected. A record needs an issuer, a known state and, once
	// active, a stream id.
	switch {
	case record == nil:
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The stream record is required."))
	case record.Issuer == "":
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The issuer of the stream record is required."))
	case record.State != ssfreceiver.StreamRecordPending && record.State != ssfreceiver.StreamRecordActive:
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The state of the stream record must be pending or active."))
	case record.StreamID == "" && record.State != ssfreceiver.StreamRecordPending:
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The stream ID of an active stream record is required."))
	default:
		return nil
	}
}

// ssfReceiverPushEndpoint returns the push endpoint URL of the record, or an empty string for a poll stream, where
// the endpoint URL is the one of the Transmitter.
func ssfReceiverPushEndpoint(record *ssfreceiver.StreamRecord) (endpointURL string) {
	switch record.Delivery.Method {
	case "", oauth2.SSFDeliveryMethodPush:
		return record.Delivery.EndpointURL
	default:
		return ""
	}
}

// ssfReceiverStreamConflicts returns true when a record other than the one stored under skip has the key or the
// push endpoint URL of the record. The caller holds the lock.
func (s *MemoryStore) ssfReceiverStreamConflicts(record *ssfreceiver.StreamRecord, skip *SSFReceiverStreamKey) bool {
	key := SSFReceiverStreamKey{Issuer: record.Issuer, StreamID: record.StreamID}

	if _, ok := s.SSFReceiverStreams[key]; ok && (skip == nil || *skip != key) {
		return true
	}

	endpointURL := ssfReceiverPushEndpoint(record)
	if endpointURL == "" {
		return false
	}

	for k, stored := range s.SSFReceiverStreams {
		if (skip == nil || *skip != k) && ssfReceiverPushEndpoint(stored) == endpointURL {
			return true
		}
	}

	return false
}

// CreateSSFReceiverStream implements ssfreceiver.StreamStorage.
func (s *MemoryStore) CreateSSFReceiverStream(_ context.Context, record *ssfreceiver.StreamRecord) (err error) {
	if err = validateSSFReceiverStream(record); err != nil {
		return err
	}

	s.ssfReceiverStreamsMutex.Lock()
	defer s.ssfReceiverStreamsMutex.Unlock()

	if s.SSFReceiverStreams == nil {
		s.SSFReceiverStreams = make(map[SSFReceiverStreamKey]*ssfreceiver.StreamRecord)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing stream or push
	// endpoint is not overwritten.
	if s.ssfReceiverStreamConflicts(record, nil) {
		return errorsx.WithStack(ssfreceiver.ErrStreamRecordConflict)
	}

	// MISS ASVS v5.0.0-13.3.1: Secrets are kept in a secret store. The push secret is kept in plaintext in memory. A
	// production store must protect it at rest.
	s.SSFReceiverStreams[SSFReceiverStreamKey{Issuer: record.Issuer, StreamID: record.StreamID}] = record.Clone()

	return nil
}

// GetSSFReceiverStream implements ssfreceiver.StreamStorage.
func (s *MemoryStore) GetSSFReceiverStream(_ context.Context, issuer, streamID string) (record *ssfreceiver.StreamRecord, err error) {
	s.ssfReceiverStreamsMutex.RLock()
	defer s.ssfReceiverStreamsMutex.RUnlock()

	if stored, ok := s.SSFReceiverStreams[SSFReceiverStreamKey{Issuer: issuer, StreamID: streamID}]; ok {
		return stored.Clone(), nil
	}

	return nil, errorsx.WithStack(oauth2.ErrNotFound)
}

// GetSSFReceiverStreamByPushEndpoint implements ssfreceiver.StreamStorage.
func (s *MemoryStore) GetSSFReceiverStreamByPushEndpoint(_ context.Context, endpointURL string) (record *ssfreceiver.StreamRecord, err error) {
	if endpointURL == "" {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	s.ssfReceiverStreamsMutex.RLock()
	defer s.ssfReceiverStreamsMutex.RUnlock()

	for _, stored := range s.SSFReceiverStreams {
		if ssfReceiverPushEndpoint(stored) == endpointURL {
			return stored.Clone(), nil
		}
	}

	return nil, errorsx.WithStack(oauth2.ErrNotFound)
}

// ListSSFReceiverStreams implements ssfreceiver.StreamStorage.
func (s *MemoryStore) ListSSFReceiverStreams(_ context.Context, issuer string) (records []*ssfreceiver.StreamRecord, err error) {
	s.ssfReceiverStreamsMutex.RLock()
	defer s.ssfReceiverStreamsMutex.RUnlock()

	for key, stored := range s.SSFReceiverStreams {
		if key.Issuer == issuer {
			records = append(records, stored.Clone())
		}
	}

	slices.SortFunc(records, func(a, b *ssfreceiver.StreamRecord) int { return strings.Compare(a.StreamID, b.StreamID) })

	return records, nil
}

// UpdateSSFReceiverStream implements ssfreceiver.StreamStorage.
func (s *MemoryStore) UpdateSSFReceiverStream(_ context.Context, issuer, streamID string, record *ssfreceiver.StreamRecord) (err error) {
	if err = validateSSFReceiverStream(record); err != nil {
		return err
	}

	// ASVS v5.0.0-2.2.3: Related values must be consistent. A record can not move to another issuer.
	if record.Issuer != issuer {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The issuer of a stream record can not change."))
	}

	s.ssfReceiverStreamsMutex.Lock()
	defer s.ssfReceiverStreamsMutex.Unlock()

	key := SSFReceiverStreamKey{Issuer: issuer, StreamID: streamID}

	stored, ok := s.SSFReceiverStreams[key]
	if !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. An existing stream or push
	// endpoint is not overwritten.
	if s.ssfReceiverStreamConflicts(record, &key) {
		return errorsx.WithStack(ssfreceiver.ErrStreamRecordConflict)
	}

	updated := record.Clone()

	// ASVS v5.0.0-15.3.3: Fields are limited to permitted changes. An update can not change the status, the
	// verification or the pending secret.
	updated.Status, updated.StatusReason = stored.Status, stored.StatusReason
	updated.VerificationState, updated.VerificationRequestedAt = stored.VerificationState, stored.VerificationRequestedAt
	updated.VerifiedAt = stored.VerifiedAt
	updated.PendingAuthorizationHeader = stored.PendingAuthorizationHeader

	delete(s.SSFReceiverStreams, key)

	s.SSFReceiverStreams[SSFReceiverStreamKey{Issuer: updated.Issuer, StreamID: updated.StreamID}] = updated

	return nil
}

// UpdateSSFReceiverStreamStatus implements ssfreceiver.StreamStorage.
func (s *MemoryStore) UpdateSSFReceiverStreamStatus(_ context.Context, issuer, streamID, status, reason string) (err error) {
	return s.updateSSFReceiverStream(issuer, streamID, func(stored *ssfreceiver.StreamRecord) error {
		stored.Status, stored.StatusReason = status, reason

		return nil
	})
}

// SetSSFReceiverStreamPendingAuthorizationHeader implements ssfreceiver.StreamStorage.
func (s *MemoryStore) SetSSFReceiverStreamPendingAuthorizationHeader(_ context.Context, issuer, streamID, header string) (err error) {
	return s.updateSSFReceiverStream(issuer, streamID, func(stored *ssfreceiver.StreamRecord) error {
		stored.PendingAuthorizationHeader = header

		return nil
	})
}

// SetSSFReceiverStreamVerificationState implements ssfreceiver.StreamStorage.
func (s *MemoryStore) SetSSFReceiverStreamVerificationState(_ context.Context, issuer, streamID, state string, requestedAt time.Time) (err error) {
	if requestedAt.IsZero() {
		state = ""
	}

	return s.updateSSFReceiverStream(issuer, streamID, func(stored *ssfreceiver.StreamRecord) error {
		stored.VerificationState, stored.VerificationRequestedAt = state, requestedAt

		return nil
	})
}

// ConsumeSSFReceiverStreamVerificationState implements ssfreceiver.StreamStorage.
func (s *MemoryStore) ConsumeSSFReceiverStreamVerificationState(_ context.Context, issuer, streamID, state string, verifiedAt time.Time) (err error) {
	return s.updateSSFReceiverStream(issuer, streamID, func(stored *ssfreceiver.StreamRecord) error {
		// ASVS v5.0.0-11.2.4, v5.0.0-15.4.2: Secrets are compared in constant time. The 'state' is checked and cleared
		// in one locked step, so it is used once.
		if stored.VerificationRequestedAt.IsZero() || subtle.ConstantTimeCompare([]byte(stored.VerificationState), []byte(state)) != 1 {
			return errorsx.WithStack(ssfreceiver.ErrVerificationStateMismatch)
		}

		stored.VerificationState, stored.VerificationRequestedAt, stored.VerifiedAt = "", time.Time{}, verifiedAt

		return nil
	})
}

// SetSSFReceiverStreamVerifiedAt implements ssfreceiver.StreamStorage.
func (s *MemoryStore) SetSSFReceiverStreamVerifiedAt(_ context.Context, issuer, streamID string, verifiedAt time.Time) (err error) {
	return s.updateSSFReceiverStream(issuer, streamID, func(stored *ssfreceiver.StreamRecord) error {
		stored.VerifiedAt = verifiedAt

		return nil
	})
}

func (s *MemoryStore) updateSSFReceiverStream(issuer, streamID string, update func(stored *ssfreceiver.StreamRecord) error) (err error) {
	s.ssfReceiverStreamsMutex.Lock()
	defer s.ssfReceiverStreamsMutex.Unlock()

	stored, ok := s.SSFReceiverStreams[SSFReceiverStreamKey{Issuer: issuer, StreamID: streamID}]
	if !ok {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	return update(stored)
}

// DeleteSSFReceiverStream implements ssfreceiver.StreamStorage.
func (s *MemoryStore) DeleteSSFReceiverStream(_ context.Context, issuer, streamID string) (err error) {
	if !lockedDelete(&s.ssfReceiverStreamsMutex, s.SSFReceiverStreams, SSFReceiverStreamKey{Issuer: issuer, StreamID: streamID}) {
		return errorsx.WithStack(oauth2.ErrNotFound)
	}

	return nil
}

// IsSSFReceiverTokenKnown implements ssfreceiver.TokenStorage. The 'jti' is scoped to the issuer and the stream,
// see SSFReceiverTokenMarker.
func (s *MemoryStore) IsSSFReceiverTokenKnown(_ context.Context, issuer, streamID, jti string) (known bool, err error) {
	s.ssfReceiverTokensMutex.RLock()
	defer s.ssfReceiverTokensMutex.RUnlock()

	exp, ok := s.SSFReceiverTokens[SSFReceiverTokenMarker{Issuer: issuer, StreamID: streamID, JTI: jti}]

	// ASVS v5.0.0-2.3.4: A SET is not handled again. Its 'jti' is known per issuer and stream until it expires.
	return ok && !exp.Before(s.now()), nil
}

// MarkSSFReceiverTokenReceived implements ssfreceiver.TokenStorage. The 'jti' is scoped to the issuer and the
// stream, see SSFReceiverTokenMarker.
func (s *MemoryStore) MarkSSFReceiverTokenReceived(_ context.Context, issuer, streamID, jti string, expiresAt time.Time) (err error) {
	s.ssfReceiverTokensMutex.Lock()
	defer s.ssfReceiverTokensMutex.Unlock()

	if s.SSFReceiverTokens == nil {
		s.SSFReceiverTokens = make(map[SSFReceiverTokenMarker]time.Time)
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A SET is not handled again. Its 'jti' is checked and stored in one locked step.
	if !setUnexpired(s.SSFReceiverTokens, &s.ssfReceiverTokensPruneAt, SSFReceiverTokenMarker{Issuer: issuer, StreamID: streamID, JTI: jti}, expiresAt, s.now()) {
		return errorsx.WithStack(oauth2.ErrJTIKnown)
	}

	return nil
}

// MarkSSFRelayedEvent implements ssfreceiver.RelayStorage. A mark of the same origin is kept with the later expiry,
// and a mark of another origin gives ssfreceiver.ErrRelayKnown.
func (s *MemoryStore) MarkSSFRelayedEvent(_ context.Context, txn string, eventTypes []string, principalKey, origin string, expiry time.Time) (err error) {
	s.ssfRelayMarkersMutex.Lock()
	defer s.ssfRelayMarkersMutex.Unlock()

	if s.SSFRelayMarkers == nil {
		s.SSFRelayMarkers = make(map[SSFRelayMarker]SSFRelayMark)
	}

	now := s.now()

	pruneExpiredFunc(s.SSFRelayMarkers, &s.ssfRelayMarkersPruneAt, now, func(mark SSFRelayMark) time.Time { return mark.ExpiresAt })

	for _, eventType := range eventTypes {
		marker := SSFRelayMarker{Transaction: txn, EventType: eventType, PrincipalKey: principalKey}

		// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: An event is not relayed twice. All markers are checked before any is
		// stored, in one locked step.
		if mark, ok := s.SSFRelayMarkers[marker]; ok && !mark.ExpiresAt.Before(now) && mark.Origin != origin {
			return errorsx.WithStack(ssfreceiver.ErrRelayKnown)
		}
	}

	for _, eventType := range eventTypes {
		marker := SSFRelayMarker{Transaction: txn, EventType: eventType, PrincipalKey: principalKey}

		if mark, ok := s.SSFRelayMarkers[marker]; ok && !mark.ExpiresAt.Before(now) && !expiry.After(mark.ExpiresAt) {
			continue
		}

		s.SSFRelayMarkers[marker] = SSFRelayMark{Origin: origin, ExpiresAt: expiry}
	}

	return nil
}

// CreateVPTransaction implements openid4vp.Storage.
func (s *MemoryStore) CreateVPTransaction(_ context.Context, record *openid4vp.Transaction) (err error) {
	return s.vpTransactions().create(record)
}

// GetVPTransaction implements openid4vp.Storage.
func (s *MemoryStore) GetVPTransaction(_ context.Context, idSignature string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactions().get(idSignature)
}

// GetVPTransactionByRequestHandle implements openid4vp.Storage.
func (s *MemoryStore) GetVPTransactionByRequestHandle(_ context.Context, handle string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactions().getBy(func(stored *openid4vp.Transaction) bool { return stored.RequestHandle == handle }, handle)
}

// GetVPTransactionByState implements openid4vp.Storage.
func (s *MemoryStore) GetVPTransactionByState(_ context.Context, state string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactions().getBy(func(stored *openid4vp.Transaction) bool { return stored.State == state }, state)
}

// SetVPTransactionRequested implements openid4vp.Storage.
func (s *MemoryStore) SetVPTransactionRequested(_ context.Context, idSignature, walletNonce string, at time.Time) (err error) {
	return s.vpTransactions().setRequested(idSignature, walletNonce, at)
}

// SetVPTransactionOutcome implements openid4vp.Storage.
func (s *MemoryStore) SetVPTransactionOutcome(_ context.Context, idSignature string, outcome *openid4vp.Outcome, responseCodeSignature string, at time.Time) (err error) {
	return s.vpTransactions().setOutcome(idSignature, outcome, responseCodeSignature, at)
}

// ConsumeVPTransaction implements openid4vp.Storage.
func (s *MemoryStore) ConsumeVPTransaction(_ context.Context, idSignature, responseCodeSignature string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactions().consume(idSignature, responseCodeSignature)
}

// DeleteVPTransaction implements openid4vp.Storage.
func (s *MemoryStore) DeleteVPTransaction(_ context.Context, idSignature string) (err error) {
	return s.vpTransactions().delete(idSignature)
}

func (s *MemoryStore) vpTransactions() *vpTransactionTable[*openid4vp.Transaction] {
	return &vpTransactionTable[*openid4vp.Transaction]{
		mutex:   &s.vpTransactionsMutex,
		records: &s.VPTransactions,
		now:     s.now,
		encode:  cloneVPTransaction,
		decode:  cloneVPTransaction,
		view:    func(stored *openid4vp.Transaction) (*openid4vp.Transaction, error) { return stored, nil },
	}
}

// vpTransactionTable holds the presentation transactions of a store. Every record passes through encode on write and
// decode on read, and view reads a stored record without copying while the lock is held.
type vpTransactionTable[T any] struct {
	mutex   *sync.Mutex
	records *map[string]T
	now     func() time.Time
	encode  func(record *openid4vp.Transaction) (T, error)
	decode  func(stored T) (*openid4vp.Transaction, error)
	view    func(stored T) (*openid4vp.Transaction, error)
}

func (t *vpTransactionTable[T]) create(record *openid4vp.Transaction) (err error) {
	if record == nil || record.IDSignature == "" || record.State == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The transaction record, its ID signature and its state are required."))
	}

	encoded, err := t.encode(record)
	if err != nil {
		return errorsx.WithStack(err)
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	if *t.records == nil {
		*t.records = make(map[string]T)
	}

	now := t.now()

	for key, stored := range *t.records {
		var viewed *openid4vp.Transaction

		if viewed, err = t.view(stored); err != nil {
			return errorsx.WithStack(err)
		}

		// ASVS v5.0.0-14.2.7: Outdated data is deleted. Expired transactions are removed when one is created.
		if !now.Before(viewed.ExpiresAt) {
			delete(*t.records, key)

			continue
		}

		// A transaction for an unsigned request has no request handle.
		// ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. A transaction with an id,
		// state or handle in use is refused.
		if key == record.IDSignature || viewed.State == record.State || (record.RequestHandle != "" && viewed.RequestHandle == record.RequestHandle) {
			return errorsx.WithStack(openid4vp.ErrTransactionConflict)
		}
	}

	(*t.records)[record.IDSignature] = encoded

	return nil
}

func (t *vpTransactionTable[T]) get(idSignature string) (record *openid4vp.Transaction, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.load(idSignature)
}

func (t *vpTransactionTable[T]) getBy(match func(stored *openid4vp.Transaction) bool, value string) (record *openid4vp.Transaction, err error) {
	if value == "" {
		return nil, errorsx.WithStack(openid4vp.ErrTransactionNotFound)
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	for key, stored := range *t.records {
		var viewed *openid4vp.Transaction

		if viewed, err = t.view(stored); err != nil {
			return nil, errorsx.WithStack(err)
		}

		if match(viewed) {
			return t.load(key)
		}
	}

	return nil, errorsx.WithStack(openid4vp.ErrTransactionNotFound)
}

func (t *vpTransactionTable[T]) setRequested(idSignature, walletNonce string, at time.Time) (err error) {
	return t.update(idSignature, func(record *openid4vp.Transaction) error {
		// ASVS v5.0.0-2.3.1: Steps are taken in order. The request is fetched once and only from a new transaction.
		if record.Status != openid4vp.StatusCreated {
			return errorsx.WithStack(openid4vp.ErrTransactionState)
		}

		record.Status, record.WalletNonce, record.RequestedAt = openid4vp.StatusRequested, walletNonce, at

		return nil
	})
}

func (t *vpTransactionTable[T]) setOutcome(idSignature string, outcome *openid4vp.Outcome, responseCodeSignature string, at time.Time) (err error) {
	return t.update(idSignature, func(record *openid4vp.Transaction) error {
		// ASVS v5.0.0-2.3.1: Steps are taken in order. Only a transaction which was requested has an outcome, and only
		// one.
		if record.Status != openid4vp.StatusRequested {
			return errorsx.WithStack(openid4vp.ErrTransactionState)
		}

		record.Status, record.Outcome, record.ResponseCodeSignature, record.RespondedAt = openid4vp.StatusResponded, outcome, responseCodeSignature, at
		// ASVS v5.0.0-11.7.2, v5.0.0-14.2.7: Data is exposed no longer than needed. The decryption key is removed once
		// the response is decrypted.
		record.DecryptionKey = nil

		return nil
	})
}

func (t *vpTransactionTable[T]) consume(idSignature, responseCodeSignature string) (record *openid4vp.Transaction, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if record, err = t.load(idSignature); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-2.3.1: Steps are taken in order. Only a transaction with an outcome is consumed.
	if record.Status != openid4vp.StatusResponded {
		return nil, errorsx.WithStack(openid4vp.ErrTransactionState)
	}

	// ASVS v5.0.0-11.2.4: Secrets are compared in constant time.
	if record.ResponseCodeSignature != "" && subtle.ConstantTimeCompare([]byte(record.ResponseCodeSignature), []byte(responseCodeSignature)) != 1 {
		return nil, errorsx.WithStack(openid4vp.ErrResponseCode)
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: A transaction is used once. It is checked and deleted in one locked step.
	delete(*t.records, idSignature)

	return record, nil
}

func (t *vpTransactionTable[T]) delete(idSignature string) (err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if _, err = t.load(idSignature); err != nil {
		return err
	}

	delete(*t.records, idSignature)

	return nil
}

// update applies fn to a copy of the record and stores the result, under the lock. A failing fn stores nothing.
func (t *vpTransactionTable[T]) update(idSignature string, fn func(record *openid4vp.Transaction) error) (err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	record, err := t.load(idSignature)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-2.3.3, v5.0.0-15.4.2: An operation succeeds as a whole. The change is made on a copy, which is stored
	// only if it succeeds, in one locked step.
	if err = fn(record); err != nil {
		return err
	}

	encoded, err := t.encode(record)
	if err != nil {
		return errorsx.WithStack(err)
	}

	(*t.records)[idSignature] = encoded

	return nil
}

// load returns a copy of an unexpired record and deletes an expired one. The caller holds the lock.
func (t *vpTransactionTable[T]) load(idSignature string) (record *openid4vp.Transaction, err error) {
	stored, ok := (*t.records)[idSignature]
	if !ok {
		return nil, errorsx.WithStack(openid4vp.ErrTransactionNotFound)
	}

	if record, err = t.decode(stored); err != nil {
		return nil, errorsx.WithStack(err)
	}

	// ASVS v5.0.0-14.2.7, v5.0.0-16.5.3: Outdated data is deleted. An expired transaction is removed and refused as not
	// found.
	if !t.now().Before(record.ExpiresAt) {
		delete(*t.records, idSignature)

		return nil, errorsx.WithStack(openid4vp.ErrTransactionNotFound)
	}

	return record, nil
}

// cloneVPTransaction copies a record through JSON, so that a field which would not survive persistence fails a test.
func cloneVPTransaction(record *openid4vp.Transaction) (clone *openid4vp.Transaction, err error) {
	data, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}

	return decodeVPTransaction(data)
}

// decodeVPTransaction decodes a record keeping numbers as [json.Number], as claims and DCQL values require.
func decodeVPTransaction(data []byte) (record *openid4vp.Transaction, err error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	if err = decoder.Decode(&record); err != nil {
		return nil, err
	}

	return record, nil
}

var (
	_ openid4vp.Storage = (*MemoryStore)(nil)
	_ openid4vp.Storage = (*HydratingMemoryStore)(nil)

	_ oauth2.ClientRegistrationCounterStorage = (*MemoryStore)(nil)
	_ oauth2.SSFStreamStorage                 = (*MemoryStore)(nil)
	_ oauth2.GrantManagementStorage           = (*MemoryStore)(nil)
	_ oauth2.CredentialOfferStorage           = (*MemoryStore)(nil)
	_ oauth2.DeferredCredentialStorage        = (*MemoryStore)(nil)
	_ oauth2.DeferredCredentialStorage        = (*HydratingMemoryStore)(nil)
	_ oauth2.CredentialNotificationStorage    = (*MemoryStore)(nil)
	_ oauth2.CredentialNotificationStorage    = (*HydratingMemoryStore)(nil)
	_ oauth2.CredentialStatusStorage          = (*MemoryStore)(nil)
	_ oauth2.CredentialStatusStorage          = (*HydratingMemoryStore)(nil)
	_ ssfreceiver.StreamStorage               = (*MemoryStore)(nil)
	_ ssfreceiver.TokenStorage                = (*MemoryStore)(nil)
	_ ssfreceiver.RelayStorage                = (*MemoryStore)(nil)
)
