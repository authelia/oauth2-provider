// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/x/errorsx"
)

// HydratingMemoryStore is a MemoryStore which honors the documented session hydration contract: it marshals a
// request's session on write and unmarshals it into the caller-supplied session on read, returning a requester
// carrying that caller-supplied value. MemoryStore does neither, so use this store for any test whose subject is the
// session a Get*Session call returns.
//
// Hydration clones the stored request and swaps in the caller-supplied session. Only a *oauth2.Request, a
// *oauth2.AccessRequest or a *oauth2.AuthorizeRequest can be cloned, or for the device code and CIBA sessions a *oauth2.DeviceAuthorizeRequest and a
// *oauth2.BackChannelAuthenticationRequest; a Get*Session call for any other oauth2.Requester implementation returns
// an error. The clone is shallow: fields such as Form and Client are shared with the stored request, and only Session
// is decoupled.
type HydratingMemoryStore struct {
	*MemoryStore

	sessionsMutex sync.RWMutex
	sessions      map[string][]byte

	vpTransactionsMutex sync.Mutex
	vpTransactions      map[string][]byte

	credentialStatusMutex   sync.Mutex
	credentialStatusLists   map[string][]byte
	credentialStatusEntries map[string][]byte
}

// NewHydratingMemoryStore returns a new *HydratingMemoryStore.
func NewHydratingMemoryStore() *HydratingMemoryStore {
	return &HydratingMemoryStore{
		MemoryStore: NewMemoryStore(),
		sessions:    map[string][]byte{},
	}
}

func (s *HydratingMemoryStore) marshal(key string, request oauth2.Requester) (err error) {
	if request.GetSession() == nil {
		s.sessionsMutex.Lock()
		defer s.sessionsMutex.Unlock()

		delete(s.sessions, key)

		return nil
	}

	var data []byte

	if data, err = json.Marshal(request.GetSession()); err != nil {
		return err
	}

	s.sessionsMutex.Lock()
	defer s.sessionsMutex.Unlock()

	s.sessions[key] = data

	return nil
}

// hydrate unmarshals the stored session blob into session and returns a shallow copy of request carrying it. When no
// blob was stored, or the caller supplied no session, request is returned untouched.
//
// request must be a *oauth2.Request, a *oauth2.AccessRequest or a *oauth2.AuthorizeRequest - the only types this
// method knows how to clone. It is
// checked before any unmarshalling happens, so a caller-supplied session is never mutated on a path that then fails to
// return it.
func (s *HydratingMemoryStore) hydrate(key string, request oauth2.Requester, session oauth2.Session) (out oauth2.Requester, err error) {
	if session == nil {
		return request, nil
	}

	switch request.(type) {
	case *oauth2.Request, *oauth2.AccessRequest, *oauth2.AuthorizeRequest:
	default:
		return nil, fmt.Errorf("HydratingMemoryStore cannot hydrate a %T; it can only clone *oauth2.Request, *oauth2.AccessRequest or *oauth2.AuthorizeRequest", request)
	}

	s.sessionsMutex.RLock()
	data, ok := s.sessions[key]
	s.sessionsMutex.RUnlock()

	if !ok {
		return request, nil
	}

	if err = json.Unmarshal(data, session); err != nil {
		return nil, err
	}

	switch req := request.(type) {
	case *oauth2.AccessRequest:
		return cloneWithSession(req, session), nil
	case *oauth2.AuthorizeRequest:
		return cloneWithSession(req, session), nil
	default:
		return cloneWithSession(req.(*oauth2.Request), session), nil
	}
}

func cloneWithSession[T any, P interface {
	*T
	oauth2.Requester
}](request P, session oauth2.Session) oauth2.Requester {
	clone := *request

	P(&clone).SetSession(session)

	return P(&clone)
}

// CreateAuthorizeCodeSession marshals the session of the request and stores the request against the authorization
// code signature.
func (s *HydratingMemoryStore) CreateAuthorizeCodeSession(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	if err = s.marshal("ac:"+signature, request); err != nil {
		return err
	}

	return s.MemoryStore.CreateAuthorizeCodeSession(ctx, signature, request)
}

// GetAuthorizeCodeSession returns the request stored against the authorization code signature, carrying the
// caller-supplied session hydrated from the marshaled session. An invalidated code returns the stored request
// unhydrated alongside oauth2.ErrInvalidatedAuthorizeCode.
func (s *HydratingMemoryStore) GetAuthorizeCodeSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	if request, err = s.MemoryStore.GetAuthorizeCodeSession(ctx, signature, session); err != nil {
		return request, err
	}

	return s.hydrate("ac:"+signature, request, session)
}

// CreatePKCERequestSession marshals the session of the request and stores the request against the authorization code
// signature.
func (s *HydratingMemoryStore) CreatePKCERequestSession(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	if err = s.marshal("pkce:"+signature, request); err != nil {
		return err
	}

	return s.MemoryStore.CreatePKCERequestSession(ctx, signature, request)
}

// GetPKCERequestSession returns the PKCE request stored against the authorization code signature, carrying the
// caller-supplied session hydrated from the marshaled session.
func (s *HydratingMemoryStore) GetPKCERequestSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	if request, err = s.MemoryStore.GetPKCERequestSession(ctx, signature, session); err != nil {
		return nil, err
	}

	return s.hydrate("pkce:"+signature, request, session)
}

// CreateAccessTokenSession marshals the session of the request and stores the request against the access token
// signature.
func (s *HydratingMemoryStore) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	if err = s.marshal("at:"+signature, request); err != nil {
		return err
	}

	return s.MemoryStore.CreateAccessTokenSession(ctx, signature, request)
}

// GetAccessTokenSession returns the request stored against the access token signature, carrying the caller-supplied
// session hydrated from the marshaled session.
func (s *HydratingMemoryStore) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	if request, err = s.MemoryStore.GetAccessTokenSession(ctx, signature, session); err != nil {
		return nil, err
	}

	return s.hydrate("at:"+signature, request, session)
}

// CreateClientRegistrationTokenSession marshals the session of the request and stores the request against the client
// registration token signature.
func (s *HydratingMemoryStore) CreateClientRegistrationTokenSession(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	if err = s.marshal("cr:"+signature, request); err != nil {
		return err
	}

	return s.MemoryStore.CreateClientRegistrationTokenSession(ctx, signature, request)
}

// GetClientRegistrationTokenSession returns the request stored against the client registration token signature,
// carrying the caller-supplied session hydrated from the marshaled session.
func (s *HydratingMemoryStore) GetClientRegistrationTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	if request, err = s.MemoryStore.GetClientRegistrationTokenSession(ctx, signature, session); err != nil {
		return nil, err
	}

	return s.hydrate("cr:"+signature, request, session)
}

// CreateRefreshTokenSession marshals the session of the request and stores the request against the refresh token
// signature.
func (s *HydratingMemoryStore) CreateRefreshTokenSession(ctx context.Context, signature, accessSignature string, request oauth2.Requester) (err error) {
	if err = s.marshal("rt:"+signature, request); err != nil {
		return err
	}

	return s.MemoryStore.CreateRefreshTokenSession(ctx, signature, accessSignature, request)
}

// UpdateRefreshTokenSession replaces the request stored against the refresh token signature and, when the request has a
// session, the marshaled session stored with it.
func (s *HydratingMemoryStore) UpdateRefreshTokenSession(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	data, err := marshalSession(request.GetSession())
	if err != nil {
		return err
	}

	if err = s.MemoryStore.UpdateRefreshTokenSession(ctx, signature, request); err != nil {
		return err
	}

	if data != nil {
		s.sessionsMutex.Lock()
		s.sessions["rt:"+signature] = data
		s.sessionsMutex.Unlock()
	}

	return nil
}

// GetRefreshTokenSession returns the request stored against the refresh token signature, carrying the caller-supplied
// session hydrated from the marshaled session. When the refresh token has been deactivated it returns the hydrated
// request alongside oauth2.ErrInactiveToken.
func (s *HydratingMemoryStore) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	if request, err = s.MemoryStore.GetRefreshTokenSession(ctx, signature, session); err != nil && !errors.Is(err, oauth2.ErrInactiveToken) {
		return nil, err
	}

	if stored, ok := request.(StoreRefreshToken); ok {
		request = stored.Requester
	}

	hydrated, herr := s.hydrate("rt:"+signature, request, session)
	if herr != nil {
		return nil, herr
	}

	return hydrated, err
}

// CreateDeviceCodeSession stores a copy of the request against its device code signature and its user code signature.
// The marshaled session is published under the same lock as the write and only once it succeeds.
func (s *HydratingMemoryStore) CreateDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) (err error) {
	return s.writeDeviceCodeSession(signature, request, func(stored oauth2.DeviceAuthorizeRequester) error {
		return s.MemoryStore.CreateDeviceCodeSession(ctx, signature, stored)
	})
}

// UpdateDeviceCodeSession replaces the request stored against the device code signature with a copy of the request,
// and the marshaled session stored with it. It is a whole row write: a request loaded before another write was made
// replaces that write.
func (s *HydratingMemoryStore) UpdateDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) (err error) {
	return s.writeDeviceCodeSession(signature, request, func(stored oauth2.DeviceAuthorizeRequester) error {
		return s.MemoryStore.UpdateDeviceCodeSession(ctx, signature, stored)
	})
}

// DecideDeviceCodeSession stores a copy of the request only while the stored request is undecided. The marshaled
// session is published under the same lock as the decision and only once it succeeds.
func (s *HydratingMemoryStore) DecideDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) (err error) {
	return s.writeDeviceCodeSession(signature, request, func(stored oauth2.DeviceAuthorizeRequester) error {
		return s.MemoryStore.DecideDeviceCodeSession(ctx, signature, stored)
	})
}

// GetDeviceCodeSession returns a copy of the request stored against the device code signature, carrying the
// caller-supplied session hydrated from the marshaled session. The request is returned alongside
// oauth2.ErrInvalidatedDeviceCode.
func (s *HydratingMemoryStore) GetDeviceCodeSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.DeviceAuthorizeRequester, err error) {
	s.sessionsMutex.RLock()
	defer s.sessionsMutex.RUnlock()

	request, err = s.MemoryStore.GetDeviceCodeSession(ctx, signature, session)

	return s.hydrateDeviceCodeSession(request, session, err)
}

// GetDeviceCodeSessionByUserCode returns a copy of the request stored against the user code signature, hydrated as
// GetDeviceCodeSession does.
func (s *HydratingMemoryStore) GetDeviceCodeSessionByUserCode(ctx context.Context, signature string, session oauth2.Session) (request oauth2.DeviceAuthorizeRequester, err error) {
	s.sessionsMutex.RLock()
	defer s.sessionsMutex.RUnlock()

	request, err = s.MemoryStore.GetDeviceCodeSessionByUserCode(ctx, signature, session)

	return s.hydrateDeviceCodeSession(request, session, err)
}

func (s *HydratingMemoryStore) writeDeviceCodeSession(signature string, request oauth2.DeviceAuthorizeRequester, write func(stored oauth2.DeviceAuthorizeRequester) error) (err error) {
	data, err := marshalSession(request.GetSession())
	if err != nil {
		return err
	}

	stored := copyDeviceCodeSession(request)

	s.sessionsMutex.Lock()
	defer s.sessionsMutex.Unlock()

	// ASVS v5.0.0-2.3.3, v5.0.0-15.4.2: An operation succeeds as a whole. The request and its session are stored under
	// one lock, and no session is stored when the request is refused.
	if err = write(stored); err != nil {
		return err
	}

	// An update of a session which is not stored writes nothing.
	if data != nil && s.hasDeviceCodeSession(signature) {
		s.sessions["dc:"+signature] = data
	}

	return nil
}

func (s *HydratingMemoryStore) hasDeviceCodeSession(signature string) (ok bool) {
	s.deviceCodesMutex.RLock()
	defer s.deviceCodesMutex.RUnlock()

	_, ok = s.DeviceCodes[signature]

	return ok
}

func (s *HydratingMemoryStore) hydrateDeviceCodeSession(request oauth2.DeviceAuthorizeRequester, session oauth2.Session, getErr error) (oauth2.DeviceAuthorizeRequester, error) {
	if request == nil || (getErr != nil && !errors.Is(getErr, oauth2.ErrInvalidatedDeviceCode)) {
		return nil, getErr
	}

	req, ok := request.(*oauth2.DeviceAuthorizeRequest)
	if !ok {
		return nil, fmt.Errorf("HydratingMemoryStore cannot hydrate a %T; it can only clone *oauth2.DeviceAuthorizeRequest", request)
	}

	clone := *req

	if session == nil {
		return &clone, getErr
	}

	data, found := s.sessions["dc:"+req.GetDeviceCodeSignature()]
	if !found {
		return &clone, getErr
	}

	if err := json.Unmarshal(data, session); err != nil {
		return nil, err
	}

	clone.Session = session

	return &clone, getErr
}

// CreateCIBASession stores a copy of the request against the 'auth_req_id' signature. The marshaled session is
// published under the same lock as the write and only once it succeeds, so a failed write leaves no session behind.
func (s *HydratingMemoryStore) CreateCIBASession(ctx context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) (err error) {
	return s.writeCIBASession(signature, request, func() error {
		return s.MemoryStore.CreateCIBASession(ctx, signature, request)
	})
}

// UpdateCIBASession writes the polling state of the request onto the stored request, as MemoryStore does. The
// marshaled session is not republished.
func (s *HydratingMemoryStore) UpdateCIBASession(ctx context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) (err error) {
	return s.MemoryStore.UpdateCIBASession(ctx, signature, request)
}

// DecideCIBASession stores the request only while the stored request is pending. The marshaled session is published
// under the same lock as the decision and only once it succeeds, so a reader never sees a decided request with another
// decider's session and a rejected decision never overwrites the blob.
func (s *HydratingMemoryStore) DecideCIBASession(ctx context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) (err error) {
	return s.writeCIBASession(signature, request, func() error {
		return s.MemoryStore.DecideCIBASession(ctx, signature, request)
	})
}

func (s *HydratingMemoryStore) writeCIBASession(signature string, request oauth2.BackChannelAuthenticationRequester, write func() error) (err error) {
	data, err := marshalSession(request.GetSession())
	if err != nil {
		return err
	}

	s.sessionsMutex.Lock()
	defer s.sessionsMutex.Unlock()

	// ASVS v5.0.0-2.3.3, v5.0.0-15.4.2: An operation succeeds as a whole. The request and its session are stored under
	// one lock, and no session is stored when the request is refused.
	if err = write(); err != nil {
		return err
	}

	if data != nil {
		s.sessions["ciba:"+signature] = data
	}

	return nil
}

func marshalSession(session oauth2.Session) (data []byte, err error) {
	if session == nil {
		return nil, nil
	}

	return json.Marshal(session)
}

// GetCIBASession returns the request stored against the 'auth_req_id' signature, carrying the caller-supplied session
// hydrated from the marshaled session. The request is returned alongside oauth2.ErrInvalidatedCIBASession.
func (s *HydratingMemoryStore) GetCIBASession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.BackChannelAuthenticationRequester, err error) {
	s.sessionsMutex.RLock()
	defer s.sessionsMutex.RUnlock()

	request, err = s.MemoryStore.GetCIBASession(ctx, signature, session)

	return s.hydrateCIBA("ciba:"+signature, request, session, err)
}

// GetCIBASessionByRequestID returns the request with the given request ID, hydrated as GetCIBASession does.
func (s *HydratingMemoryStore) GetCIBASessionByRequestID(ctx context.Context, requestID string, session oauth2.Session) (request oauth2.BackChannelAuthenticationRequester, err error) {
	s.cibaSessionsMutex.RLock()
	signature, ok := s.CIBARequestIDs[requestID]
	s.cibaSessionsMutex.RUnlock()

	if !ok {
		return nil, oauth2.ErrNotFound
	}

	return s.GetCIBASession(ctx, signature, session)
}

// hydrateCIBA requires the caller to hold sessionsMutex.
func (s *HydratingMemoryStore) hydrateCIBA(key string, request oauth2.BackChannelAuthenticationRequester, session oauth2.Session, getErr error) (oauth2.BackChannelAuthenticationRequester, error) {
	if request == nil || (getErr != nil && !errors.Is(getErr, oauth2.ErrInvalidatedCIBASession)) {
		return nil, getErr
	}

	req, ok := request.(*oauth2.BackChannelAuthenticationRequest)
	if !ok {
		return nil, fmt.Errorf("HydratingMemoryStore cannot hydrate a %T; it can only clone *oauth2.BackChannelAuthenticationRequest", request)
	}

	if session == nil {
		return req, getErr
	}

	data, found := s.sessions[key]
	if !found {
		return req, getErr
	}

	if err := json.Unmarshal(data, session); err != nil {
		return nil, err
	}

	req.Session = session

	return req, getErr
}

// CreateCredentialOfferSession marshals the session of the pre-authorized request, when there is one, under the
// offer identifier and stores the offer.
func (s *HydratingMemoryStore) CreateCredentialOfferSession(ctx context.Context, state *oauth2.CredentialOfferState, requester oauth2.Requester) (err error) {
	if err = s.MemoryStore.CreateCredentialOfferSession(ctx, state, requester); err != nil {
		return err
	}

	if requester == nil {
		return nil
	}

	return s.marshal(credentialOfferSessionKey(state.ID), requester)
}

// GetCredentialOfferSessionByPreAuthorizedCode returns the offer with the pre-authorized code signature, and its
// request carrying the caller-supplied session hydrated from the marshaled session.
func (s *HydratingMemoryStore) GetCredentialOfferSessionByPreAuthorizedCode(ctx context.Context, signature string, session oauth2.Session) (state *oauth2.CredentialOfferState, requester oauth2.Requester, err error) {
	if state, requester, err = s.MemoryStore.GetCredentialOfferSessionByPreAuthorizedCode(ctx, signature, session); err != nil || requester == nil {
		return state, requester, err
	}

	if requester, err = s.hydrate(credentialOfferSessionKey(state.ID), requester, session); err != nil {
		return nil, nil, err
	}

	return state, requester, nil
}

func credentialOfferSessionKey(id string) string {
	return "vco:" + id
}

// CreateDeferredCredentialSession marshals the transaction, holder keys as JWK JSON, under its signature and stores
// it, so that mutating the transaction after it is stored does not change the stored copy.
func (s *HydratingMemoryStore) CreateDeferredCredentialSession(ctx context.Context, transaction *oauth2.DeferredCredentialTransaction) (err error) {
	if transaction == nil {
		return fmt.Errorf("the deferred credential transaction has no signature")
	}

	var data []byte

	if data, err = json.Marshal(transaction); err != nil {
		return err
	}

	if err = s.MemoryStore.CreateDeferredCredentialSession(ctx, transaction); err != nil {
		return err
	}

	s.sessionsMutex.Lock()
	defer s.sessionsMutex.Unlock()

	s.sessions[deferredCredentialSessionKey(transaction.Signature)] = data

	return nil
}

// GetDeferredCredentialSession returns the transaction with the signature, unmarshaled from the stored copy.
func (s *HydratingMemoryStore) GetDeferredCredentialSession(ctx context.Context, signature string) (transaction *oauth2.DeferredCredentialTransaction, err error) {
	if _, err = s.MemoryStore.GetDeferredCredentialSession(ctx, signature); err != nil {
		return nil, err
	}

	s.sessionsMutex.RLock()
	data, ok := s.sessions[deferredCredentialSessionKey(signature)]
	s.sessionsMutex.RUnlock()

	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrNotFound)
	}

	transaction = &oauth2.DeferredCredentialTransaction{}

	if err = json.Unmarshal(data, transaction); err != nil {
		return nil, err
	}

	return transaction, nil
}

// DeleteDeferredCredentialSession deletes the transaction with the signature and its stored copy.
func (s *HydratingMemoryStore) DeleteDeferredCredentialSession(ctx context.Context, signature string) (err error) {
	if err = s.MemoryStore.DeleteDeferredCredentialSession(ctx, signature); err != nil {
		return err
	}

	s.sessionsMutex.Lock()
	defer s.sessionsMutex.Unlock()

	delete(s.sessions, deferredCredentialSessionKey(signature))

	return nil
}

func deferredCredentialSessionKey(signature string) string {
	return "vcd:" + signature
}

// CreateVPTransaction implements openid4vp.Storage, holding the record as JSON.
func (s *HydratingMemoryStore) CreateVPTransaction(_ context.Context, record *openid4vp.Transaction) (err error) {
	return s.vpTransactionTable().create(record)
}

// GetVPTransaction implements openid4vp.Storage.
func (s *HydratingMemoryStore) GetVPTransaction(_ context.Context, idSignature string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactionTable().get(idSignature)
}

// GetVPTransactionByRequestHandle implements openid4vp.Storage.
func (s *HydratingMemoryStore) GetVPTransactionByRequestHandle(_ context.Context, handle string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactionTable().getBy(func(stored *openid4vp.Transaction) bool { return stored.RequestHandle == handle }, handle)
}

// GetVPTransactionByState implements openid4vp.Storage.
func (s *HydratingMemoryStore) GetVPTransactionByState(_ context.Context, state string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactionTable().getBy(func(stored *openid4vp.Transaction) bool { return stored.State == state }, state)
}

// SetVPTransactionRequested implements openid4vp.Storage.
func (s *HydratingMemoryStore) SetVPTransactionRequested(_ context.Context, idSignature, walletNonce string, at time.Time) (err error) {
	return s.vpTransactionTable().setRequested(idSignature, walletNonce, at)
}

// SetVPTransactionOutcome implements openid4vp.Storage.
func (s *HydratingMemoryStore) SetVPTransactionOutcome(_ context.Context, idSignature string, outcome *openid4vp.Outcome, responseCodeSignature string, at time.Time) (err error) {
	return s.vpTransactionTable().setOutcome(idSignature, outcome, responseCodeSignature, at)
}

// ConsumeVPTransaction implements openid4vp.Storage.
func (s *HydratingMemoryStore) ConsumeVPTransaction(_ context.Context, idSignature, responseCodeSignature string) (record *openid4vp.Transaction, err error) {
	return s.vpTransactionTable().consume(idSignature, responseCodeSignature)
}

// DeleteVPTransaction implements openid4vp.Storage.
func (s *HydratingMemoryStore) DeleteVPTransaction(_ context.Context, idSignature string) (err error) {
	return s.vpTransactionTable().delete(idSignature)
}

func (s *HydratingMemoryStore) vpTransactionTable() *vpTransactionTable[[]byte] {
	return &vpTransactionTable[[]byte]{
		mutex:   &s.vpTransactionsMutex,
		records: &s.vpTransactions,
		now:     s.now,
		encode:  func(record *openid4vp.Transaction) ([]byte, error) { return json.Marshal(record) },
		decode:  decodeVPTransaction,
		view:    decodeVPTransaction,
	}
}

// CreateCredentialStatusList implements oauth2.CredentialStatusStorage, holding the records as JSON.
func (s *HydratingMemoryStore) CreateCredentialStatusList(_ context.Context, list *oauth2.CredentialStatusList) (err error) {
	return s.credentialStatusTable().create(list)
}

// GetCredentialStatusList implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) GetCredentialStatusList(_ context.Context, id string) (list *oauth2.CredentialStatusList, err error) {
	return s.credentialStatusTable().get(id)
}

// GetOpenCredentialStatusLists implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) GetOpenCredentialStatusLists(_ context.Context, bits int) (lists []*oauth2.CredentialStatusList, err error) {
	return s.credentialStatusTable().open(bits)
}

// GetCredentialStatusLists implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) GetCredentialStatusLists(_ context.Context) (ids []string, err error) {
	return s.credentialStatusTable().ids(), nil
}

// AllocateCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) AllocateCredentialStatus(_ context.Context, listID string, index uint64, statusID string, limit uint64, at time.Time) (err error) {
	return s.credentialStatusTable().allocate(listID, index, statusID, limit, at)
}

// GetCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) GetCredentialStatus(_ context.Context, statusID string) (entries []*oauth2.CredentialStatusEntry, err error) {
	return s.credentialStatusTable().status(statusID)
}

// SetCredentialStatus implements oauth2.CredentialStatusStorage.
func (s *HydratingMemoryStore) SetCredentialStatus(_ context.Context, statusID string, status uint8, at time.Time) (err error) {
	return s.credentialStatusTable().set(statusID, status, at)
}

func (s *HydratingMemoryStore) credentialStatusTable() *credentialStatusTable[[]byte, []byte] {
	return &credentialStatusTable[[]byte, []byte]{
		mutex:         &s.credentialStatusMutex,
		lists:         &s.credentialStatusLists,
		entries:       &s.credentialStatusEntries,
		encodeList:    encodeCredentialStatusList,
		decodeList:    decodeCredentialStatusList,
		viewList:      decodeCredentialStatusList,
		encodeEntries: encodeCredentialStatusEntries,
		decodeEntries: decodeCredentialStatusEntries,
	}
}
