// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestGetClientOpenIDFederation(t *testing.T) {
	const (
		entity   = "https://rp.example"
		pathed   = "https://rp.example/app"
		queried  = "https://rp.example/app?x=1"
		reserved = "https://ta.example"
	)

	automatic := []string{OpenIDFederationRegistrationTypeAutomatic}
	explicitOnly := []string{OpenIDFederationRegistrationTypeExplicit}
	both := []string{OpenIDFederationRegistrationTypeExplicit, OpenIDFederationRegistrationTypeAutomatic}

	registeredURL := &DefaultClient{ID: entity}
	resolved := newStubFederationClient(entity, OpenIDFederationRegistrationTypeAutomatic)
	explicit := newStubFederationClient(entity, OpenIDFederationRegistrationTypeExplicit)
	resolvedPathed := newStubFederationClient(pathed, OpenIDFederationRegistrationTypeAutomatic)
	document := &stubDocumentClient{Client: &DefaultClient{ID: pathed}, document: true}
	explicitPathed := newStubFederationClient(pathed, OpenIDFederationRegistrationTypeExplicit)
	marked := &stubDocumentFederationClient{stubFederationClient: newStubFederationClient(pathed, OpenIDFederationRegistrationTypeAutomatic)}
	documentQueried := &stubDocumentClient{Client: &DefaultClient{ID: queried}, document: true}
	failure := errors.New("the store is unavailable")
	absent := errorsx.WithStack(ErrNotFound.WithDebug("The identifier publishes no Entity Configuration."))

	var typedNil *stubFederationClient

	testCases := []struct {
		name      string
		store     stubClientGetter
		config    any
		id        string
		expected  Client
		err       error
		same      error
		debug     string
		resolves  int
		documents int
	}{
		{
			name:     "ShouldReturnStoredClientWithURLIdentifier",
			store:    stubClientGetter{clients: map[string]Client{entity: registeredURL}},
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:       entity,
			expected: registeredURL,
		},
		{
			name:     "ShouldResolveUnknownEntityIdentifier",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:       entity,
			expected: resolved,
			resolves: 1,
		},
		{
			name:     "ShouldResolveWhenBothRegistrationTypesAreConfigured",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: both, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:       entity,
			expected: resolved,
			resolves: 1,
		},
		{
			name:     "ShouldReturnAnExplicitRegistrationWhenBothRegistrationTypesAreConfigured",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: both, OpenIDFederationClientResolver: &stubFederationResolver{client: explicit}},
			id:       entity,
			expected: explicit,
			resolves: 1,
		},
		{
			name:   "ShouldRefuseToResolveWithoutAnIssuer",
			config: &Config{OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:     pathed,
			err:    ErrServerError,
			debug:  "no issuer is configured",
		},
		{
			name:     "ShouldResolveWithoutAuthorizationServerIdentification",
			config:   &Config{Issuer: testIssuer, DisableAuthorizationServerIdentification: true, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:       entity,
			expected: resolved,
			resolves: 1,
		},
		{
			name:   "ShouldNotResolveWithoutRegistrationTypes",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:     "ShouldResolveAnExplicitRegistrationWithOnlyExplicitRegistration",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: explicitOnly, OpenIDFederationClientResolver: &stubFederationResolver{client: explicit}},
			id:       entity,
			expected: explicit,
			resolves: 1,
		},
		{
			name:     "ShouldReturnTheStoreErrorForAnAutomaticRegistrationWithOnlyExplicitRegistration",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: explicitOnly, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:       pathed,
			same:     ErrNotFound,
			resolves: 1,
		},
		{
			name:     "ShouldReturnTheStoreErrorForAnExplicitRegistrationWithOnlyAutomaticRegistration",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: explicitPathed}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:       pathed,
			same:     ErrNotFound,
			resolves: 1,
		},
		{
			name:   "ShouldNotResolveWithARegistrationTypeOfAnotherCase",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: []string{"Automatic"}, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:   "ShouldReturnTheStoreErrorWithANilResolver",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic},
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:   "ShouldReturnTheStoreErrorWithANilPointerResolver",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: (*stubFederationResolver)(nil)},
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:   "ShouldReturnTheStoreErrorWithAConfigWhichIsNotAProvider",
			config: struct{}{},
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:   "ShouldReturnTheStoreErrorWithANilConfig",
			config: nil,
			id:     entity,
			same:   ErrNotFound,
		},
		{
			name:   "ShouldNotResolveOnStoreFailure",
			store:  stubClientGetter{err: failure},
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			same:   failure,
		},
		{
			name:   "ShouldNotResolveWhenAStoreFailureWrapsNotFound",
			store:  stubClientGetter{err: ErrTemporarilyUnavailable.WithWrap(ErrNotFound)},
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			err:    ErrTemporarilyUnavailable,
		},
		{
			name:   "ShouldNotResolveAnOpaqueIdentifier",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     "unknown",
			same:   ErrNotFound,
		},
		{
			name:   "ShouldNotResolveAnHTTPIdentifier",
			config: &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     "http://rp.example",
			same:   ErrNotFound,
		},
		{
			name:   "ShouldRefuseTheIssuer",
			config: &Config{Issuer: entity, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			err:    ErrInvalidClient,
			debug:  "is the identifier of this authorization server or of a party it trusts",
		},
		{
			name:   "ShouldRefuseAnEndpointURL",
			config: &Config{Issuer: testIssuer, EndpointURLs: EndpointURLs{Authorization: pathed}, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed}},
			id:     pathed,
			err:    ErrInvalidClient,
			debug:  "is the identifier of this authorization server or of a party it trusts",
		},
		{
			name:   "ShouldRefuseAReservedIdentifier",
			config: &Config{Issuer: testIssuer, OpenIDFederationReservedIdentifiers: []string{reserved, entity}, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			err:    ErrInvalidClient,
			debug:  "is the identifier of this authorization server or of a party it trusts",
		},
		{
			name:   "ShouldRefuseAReservedIdentifierOfClientIDMetadataDocuments",
			config: &Config{Issuer: testIssuer, ClientIDMetadataDocumentReservedIdentifiers: []string{entity}, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}},
			id:     entity,
			err:    ErrInvalidClient,
			debug:  "is the identifier of this authorization server or of a party it trusts",
		},
		{
			name:      "ShouldRefuseAReservedIdentifierWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationReservedIdentifiers: []string{pathed}, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			err:       ErrInvalidClient,
			debug:     "is the identifier of this authorization server or of a party it trusts",
			documents: 0,
		},
		{
			name:     "ShouldRefuseNilResolverResult",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseNilPointerResolverResult",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: typedNil}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseResolverResultWithAnotherIdentifier",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: newStubFederationClient(entity+"/", OpenIDFederationRegistrationTypeAutomatic)}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseResolverResultWithTheIdentifierInAnotherCase",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: newStubFederationClient("https://RP.example", OpenIDFederationRegistrationTypeAutomatic)}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseResolverResultWithAnEmptyRegistrationType",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: newStubFederationClient(entity, "")}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseResolverResultWithAnUnknownRegistrationType",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: newStubFederationClient(entity, "Automatic")}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseResolverResultWithoutARegistrationType",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: &DefaultClient{ID: entity}}},
			id:       entity,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseAClientIDMetadataDocumentClientFromTheResolver",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: document}},
			id:       pathed,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseAFederationClientWhichReportsTheDocumentMarker",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: marked}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:       pathed,
			err:      ErrServerError,
			resolves: 1,
		},
		{
			name:     "ShouldRefuseAClientWithAnErrorFromTheResolver",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved, err: ErrInvalidTrustChain}},
			id:       entity,
			err:      ErrInvalidTrustChain,
			resolves: 1,
		},
		{
			name:      "ShouldFallThroughToClientIDMetadataDocumentsWhenNotAnEntity",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: absent}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			expected:  document,
			resolves:  1,
			documents: 1,
		},
		{
			name:      "ShouldFallThroughWhenNotFoundIsWrappedWithoutACode",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: &stubWrappingError{err: ErrNotFound}}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			expected:  document,
			resolves:  1,
			documents: 1,
		},
		{
			name:      "ShouldNotReturnTheClientOfANotFoundResolver",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed, err: absent}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			expected:  document,
			resolves:  1,
			documents: 1,
		},
		{
			name:     "ShouldReturnTheResolverNotFoundWithoutClientIDMetadataDocuments",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: absent}},
			id:       pathed,
			same:     absent,
			resolves: 1,
		},
		{
			name:      "ShouldReturnTheResolverNotFoundWhenNotAClientIdentifierURL",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: absent}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        entity,
			same:      absent,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldReturnTheResolverNotFoundWhenTheDomainIsNotAllowed",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: absent}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}, ClientIDMetadataDocumentAllowedDomainSuffixes: []string{"example.com"}},
			id:        pathed,
			same:      absent,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldReturnInvalidTrustChainWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: ErrInvalidTrustChain}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			err:       ErrInvalidTrustChain,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldReturnInvalidClientWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: ErrInvalidClient}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			err:       ErrInvalidClient,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldReturnInvalidTrustAnchorWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: ErrInvalidTrustAnchor}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			err:       ErrInvalidTrustAnchor,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldReturnInvalidMetadataWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: ErrInvalidMetadata}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			err:       ErrInvalidMetadata,
			resolves:  1,
			documents: 0,
		},
		{
			name:     "ShouldReturnATemporaryFailureWithoutConsultingClientIDMetadataDocuments",
			config:   &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: ErrTemporarilyUnavailable}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:       pathed,
			err:      ErrTemporarilyUnavailable,
			resolves: 1,
		},
		{
			name:      "ShouldReturnAnErrorWithoutACodeWithoutConsultingClientIDMetadataDocuments",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{err: failure}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			same:      failure,
			resolves:  1,
			documents: 0,
		},
		{
			name:      "ShouldSkipFederationForAnIdentifierWithAQuery",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: automatic, OpenIDFederationClientResolver: &stubFederationResolver{client: resolved}, ClientIDMetadataDocumentResolver: &stubResolver{client: documentQueried}},
			id:        queried,
			expected:  documentQueried,
			resolves:  0,
			documents: 1,
		},
		{
			name:      "ShouldUseClientIDMetadataDocumentsWithoutARegistrationType",
			config:    &Config{Issuer: testIssuer, OpenIDFederationClientRegistrationTypes: []string{"Explicit", ""}, OpenIDFederationClientResolver: &stubFederationResolver{client: resolvedPathed}, ClientIDMetadataDocumentResolver: &stubResolver{client: document}},
			id:        pathed,
			expected:  document,
			resolves:  0,
			documents: 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := GetClient(t.Context(), tc.config, tc.store, tc.id)

			switch {
			case tc.same != nil:
				require.Error(t, err)
				assert.Same(t, tc.same, err) //nolint:testifylint
				assert.Nil(t, client)
			case tc.err != nil:
				require.True(t, IsOutermostError(err, tc.err), "%v", err)
				assert.Nil(t, client)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.debug)
			default:
				require.NoError(t, err)
				assert.Same(t, tc.expected, client)
			}

			if config, ok := tc.config.(*Config); ok {
				if resolver, ok := config.OpenIDFederationClientResolver.(*stubFederationResolver); ok && resolver != nil {
					assert.Equal(t, tc.resolves, resolver.calls)

					if tc.resolves != 0 {
						assert.Equal(t, tc.id, resolver.id)
					}
				}

				if resolver, ok := config.ClientIDMetadataDocumentResolver.(*stubResolver); ok {
					assert.Equal(t, tc.documents, resolver.calls)
				}
			}
		})
	}
}

func TestGetClientOpenIDFederationUndetermined(t *testing.T) {
	const (
		entity = "https://rp.example"
		pathed = "https://rp.example/app"
	)

	document := &stubDocumentClient{Client: &DefaultClient{ID: pathed}, document: true}
	undetermined := errorsx.WithStack(ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(context.DeadlineExceeded)))
	refused := errorsx.WithStack(ErrInvalidClient.WithDebug("The document is not valid."))
	temporary := errorsx.WithStack(ErrTemporarilyUnavailable.WithDebug("The document was not retrieved."))

	testCases := []struct {
		name      string
		resolver  ClientIDMetadataDocumentResolver
		suffixes  []string
		disabled  bool
		id        string
		expected  Client
		same      error
		err       error
		documents int
	}{
		{name: "ShouldReturnTheDocumentClient", resolver: &stubResolver{client: document}, id: pathed, expected: document, documents: 1},
		{name: "ShouldReturnTheTemporaryErrorWithoutAResolver", id: pathed, same: undetermined},
		{name: "ShouldReturnTheTemporaryErrorWhenNotAClientIdentifierURL", resolver: &stubResolver{client: document}, id: entity, same: undetermined},
		{name: "ShouldReturnTheTemporaryErrorWhenTheDomainIsNotAllowed", resolver: &stubResolver{client: document}, suffixes: []string{"example.com"}, id: pathed, same: undetermined},
		{name: "ShouldReturnTheTemporaryErrorWhenTheDocumentIsNotFound", resolver: &stubResolver{err: errorsx.WithStack(ErrNotFound)}, id: pathed, same: undetermined, documents: 1},
		{name: "ShouldReturnTheRefusalOfTheDocument", resolver: &stubResolver{err: refused}, id: pathed, same: refused, documents: 1},
		{name: "ShouldReturnTheTemporaryErrorOfTheDocument", resolver: &stubResolver{err: temporary}, id: pathed, same: temporary, documents: 1},
		{name: "ShouldReturnTheServerErrorOfAnUnusableDocumentClient", resolver: &stubResolver{}, id: pathed, err: ErrServerError, documents: 1},
		{name: "ShouldReturnTheServerErrorWithoutAuthorizationServerIdentification", resolver: &stubResolver{client: document}, disabled: true, id: pathed, err: ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			federation := &stubFederationResolver{err: undetermined}

			config := &Config{
				Issuer:                                        testIssuer,
				DisableAuthorizationServerIdentification:      tc.disabled,
				ClientIDMetadataDocumentResolver:              tc.resolver,
				ClientIDMetadataDocumentAllowedDomainSuffixes: tc.suffixes,
				OpenIDFederationClientResolver:                federation,
				OpenIDFederationClientRegistrationTypes:       []string{OpenIDFederationRegistrationTypeAutomatic},
			}

			client, err := GetClient(t.Context(), config, stubClientGetter{}, tc.id)

			switch {
			case tc.same != nil:
				assert.Same(t, tc.same, err) //nolint:testifylint
				assert.Nil(t, client)
			case tc.err != nil:
				require.True(t, IsOutermostError(err, tc.err), "%v", err)
				assert.Nil(t, client)
			default:
				require.NoError(t, err)
				assert.Same(t, tc.expected, client)
			}

			assert.Equal(t, 1, federation.calls)

			if resolver, ok := tc.resolver.(*stubResolver); ok {
				assert.Equal(t, tc.documents, resolver.calls)
			}
		})
	}
}

func TestGetClientOpenIDFederationResolverErrorForms(t *testing.T) {
	plain := errors.New("connection refused")

	testCases := []struct {
		name  string
		err   error
		final bool
	}{
		{"ShouldContinueOnNotFound", ErrNotFound, false},
		{"ShouldContinueOnNotFoundWithACause", errorsx.WithStack(ErrNotFound.WithWrap(plain)), false},
		{"ShouldContinueOnNotFoundJoinedWithAnotherError", errors.Join(plain, ErrNotFound), false},
		{"ShouldContinueOnUndetermined", ErrTemporarilyUnavailable.WithWrap(ErrNotFound), false},
		{"ShouldContinueOnUndeterminedWithAStack", errorsx.WithStack(ErrTemporarilyUnavailable.WithWrap(errorsx.WithStack(ErrNotFound.WithWrap(plain)))), false},
		{"ShouldContinueOnUndeterminedWrappedWithoutACode", &stubWrappingError{err: ErrTemporarilyUnavailable.WithWrap(ErrNotFound)}, false},
		{"ShouldContinueOnUndeterminedWithADeadline", ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(context.DeadlineExceeded)), false},
		{"ShouldContinueOnUndeterminedWhoseCauseIsJoined", ErrTemporarilyUnavailable.WithWrap(errors.Join(context.DeadlineExceeded, ErrNotFound)), false},
		{"ShouldEndOnATemporaryFailure", ErrTemporarilyUnavailable, true},
		{"ShouldEndOnATemporaryFailureWithAnotherCause", ErrTemporarilyUnavailable.WithWrap(plain), true},
		{"ShouldEndOnATemporaryFailureWhichWrapsAServerErrorWithNotFound", ErrTemporarilyUnavailable.WithWrap(ErrServerError.WithWrap(ErrNotFound)), true},
		{"ShouldEndOnUndeterminedWhichContainsInvalidTrustChain", ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(ErrInvalidTrustChain)), true},
		{"ShouldEndOnUndeterminedWhichContainsInvalidTrustAnchor", ErrTemporarilyUnavailable.WithWrap(errors.Join(ErrNotFound, ErrInvalidTrustAnchor)), true},
		{"ShouldEndOnUndeterminedWhichContainsInvalidMetadata", ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(ErrInvalidMetadata)), true},
		{"ShouldEndOnUndeterminedJoinedWithInvalidTrustChain", errors.Join(ErrTemporarilyUnavailable.WithWrap(ErrNotFound), ErrInvalidTrustChain), true},
		{"ShouldEndOnUndeterminedJoinedWithACancellation", errorsx.WithStack(errors.Join(ErrTemporarilyUnavailable.WithWrap(ErrNotFound), context.Canceled)), true},
		{"ShouldEndOnAServerErrorWhichWrapsNotFound", ErrServerError.WithWrap(ErrNotFound), true},
		{"ShouldEndOnAnErrorWithoutACode", plain, true},
		{"ShouldEndOnACancellation", context.Canceled, true},
		{"ShouldEndOnANilPointerError", (*RFC6749Error)(nil), true},
		{"ShouldEndOnInvalidTrustChainByValueWhichWrapsUndetermined", *ErrInvalidTrustChain.WithWrap(ErrTemporarilyUnavailable.WithWrap(ErrNotFound)), true},
		{"ShouldEndOnInvalidTrustAnchorByValueWhichWrapsUndetermined", *ErrInvalidTrustAnchor.WithWrap(ErrTemporarilyUnavailable.WithWrap(ErrNotFound)), true},
		{"ShouldEndOnInvalidMetadataByValueWhichWrapsUndetermined", *ErrInvalidMetadata.WithWrap(ErrTemporarilyUnavailable.WithWrap(ErrNotFound)), true},
		{"ShouldEndOnAServerErrorByValueWhichWrapsUndetermined", *ErrServerError.WithWrap(ErrTemporarilyUnavailable.WithWrap(ErrNotFound)), true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assertFederationResolverError(t, tc.err, tc.final)
		})
	}
}

func TestGetClientOpenIDFederationNotFoundWithAnotherOutcome(t *testing.T) {
	testCases := []struct {
		name string
		err  error
	}{
		{"InvalidTrustChain", ErrInvalidTrustChain},
		{"InvalidTrustAnchor", ErrInvalidTrustAnchor},
		{"InvalidMetadata", ErrInvalidMetadata},
		{"TemporarilyUnavailable", ErrTemporarilyUnavailable},
		{"Canceled", context.Canceled},
		{"DeadlineExceeded", context.DeadlineExceeded},
	}

	for _, tc := range testCases {
		t.Run("ShouldEndOnNotFoundWhichWraps"+tc.name, func(t *testing.T) {
			assertFederationResolverError(t, errorsx.WithStack(ErrNotFound.WithWrap(tc.err)), true)
		})

		t.Run("ShouldEndOnNotFoundWhichWrapsAJoined"+tc.name, func(t *testing.T) {
			assertFederationResolverError(t, ErrNotFound.WithWrap(errors.Join(errors.New("connection refused"), tc.err)), true)
		})

		t.Run("ShouldEndOnNotFoundJoinedBefore"+tc.name, func(t *testing.T) {
			assertFederationResolverError(t, errors.Join(ErrNotFound, tc.err), true)
		})

		t.Run("ShouldEndOnNotFoundJoinedAfter"+tc.name, func(t *testing.T) {
			assertFederationResolverError(t, errors.Join(tc.err, ErrNotFound), true)
		})
	}
}

func TestGetClientOpenIDFederationReadsTheRegistrationTypesOnce(t *testing.T) {
	const id = "https://rp.example"

	config := &stubFederationConfig{
		issuer:   testIssuer,
		resolver: &stubFederationResolver{client: newStubFederationClient(id, OpenIDFederationRegistrationTypeExplicit)},
		types:    []string{OpenIDFederationRegistrationTypeExplicit},
	}

	client, err := GetClient(t.Context(), config, stubClientGetter{}, id)

	require.NoError(t, err)
	assert.Equal(t, id, client.GetID())
	assert.Equal(t, 1, config.reads)
}

func TestGetClientOpenIDFederationReservedIdentifierSpellings(t *testing.T) {
	const reserved = "https://as.example.com/oauth2"

	testCases := []struct {
		name     string
		reserved string
		id       string
		refused  bool
	}{
		{"ShouldRefuseTheExactIdentifier", reserved, "https://as.example.com/oauth2", true},
		{"ShouldRefuseATrailingSlash", reserved, "https://as.example.com/oauth2/", true},
		{"ShouldRefuseTwoTrailingSlashes", reserved, "https://as.example.com/oauth2//", true},
		{"ShouldRefuseTheHostInAnotherCase", reserved, "https://AS.Example.COM/oauth2", true},
		{"ShouldRefuseTheDefaultPort", reserved, "https://as.example.com:443/oauth2", true},
		{"ShouldRefuseATrailingDotOfTheHost", reserved, "https://as.example.com./oauth2", true},
		{"ShouldRefuseAPercentEncodedLetter", reserved, "https://as.example.com/o%61uth2", true},
		{"ShouldRefuseAPercentEncodedLetterInLowerCaseHex", "https://as.example.com/a%2Db", "https://as.example.com/a%2db", true},
		{"ShouldRefuseAPercentEncodedSlash", "https://as.example.com/a/b", "https://as.example.com/a%2Fb", true},
		{"ShouldRefuseADotSegment", reserved, "https://as.example.com/a/../oauth2", true},
		{"ShouldRefuseAPercentEncodedDotSegment", reserved, "https://as.example.com/%2E/oauth2", true},
		{"ShouldRefuseAnEmptySegment", reserved, "https://as.example.com//oauth2", true},
		{"ShouldRefuseEverySpellingAtOnce", reserved, "https://AS.example.com.:443/%6Fauth2/", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasATrailingSlash", "https://as.example.com/", "https://as.example.com", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasTheDefaultPort", "https://as.example.com:443", "https://as.example.com/", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasAnUpperCaseHostAndScheme", "HTTPS://AS.EXAMPLE.COM", "https://as.example.com", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasAQuery", "https://as.example.com/oauth2?a=b", "https://as.example.com/oauth2", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasAFragment", "https://as.example.com/oauth2#a", "https://as.example.com/oauth2", true},
		{"ShouldRefuseWhenTheReservedIdentifierHasUserinfo", "https://user@as.example.com/oauth2", "https://as.example.com/oauth2", true},
		{"ShouldRefuseThePunycodeSpellingOfAReservedHost", "https://b\u00fccher.example/", "https://xn--bcher-kva.example", true},
		{"ShouldRefuseAnIPv6HostInAnotherCase", "https://[2001:DB8::1]/a", "https://[2001:db8::1]:443/a", true},
		{"ShouldRefuseTheDefaultPortWithALeadingZero", reserved, "https://as.example.com:0443/oauth2", true},
		{"ShouldRefuseAnotherPortWithLeadingZeros", "https://as.example.com:8443/oauth2", "https://as.example.com:0008443/oauth2", true},
		{"ShouldRefuseAnIPv6HostWithoutCompression", "https://[2001:db8::1]/a", "https://[2001:0db8:0:0:0:0:0:1]/a", true},
		{"ShouldRefuseAnIPv4HostMappedToIPv6", "https://192.0.2.1/a", "https://[::ffff:192.0.2.1]/a", true},
		{"ShouldRefuseAnIPv4HostMappedToIPv6InHexadecimal", "https://192.0.2.1/a", "https://[::ffff:c000:201]/a", true},
		{"ShouldRefuseAnIPv4HostWithATrailingDot", "https://192.0.2.1/a", "https://192.0.2.1./a", true},
		{"ShouldRefuseAnIPv4HostWhichTheReservedIdentifierMaps", "https://[::ffff:192.0.2.1]/a", "https://192.0.2.1/a", true},
		{"ShouldRefuseAHostOfOneNumber", reserved, "https://3221225985/a", true},
		{"ShouldRefuseAHostOfOneHexadecimalNumber", reserved, "https://0xC0000201/a", true},
		{"ShouldRefuseAnIPv4HostWithALeadingZero", reserved, "https://192.0.2.01/a", true},
		{"ShouldRefuseAnIPv4HostWithAHexadecimalPart", reserved, "https://192.0.2.0x1/a", true},
		{"ShouldRefuseAnIPv4HostOfThreeParts", reserved, "https://192.0.513/a", true},
		{"ShouldRefuseAnIPv4HostOfThreePartsWithATrailingDot", reserved, "https://192.0.513./a", true},
		{"ShouldRefuseAHostWithTwoTrailingDots", reserved, "https://rp.example../a", true},
		{"ShouldResolveAnIPv4Host", reserved, "https://192.0.2.1/a", false},
		{"ShouldResolveAnIPv6Host", reserved, "https://[2001:db8::1]/a", false},
		{"ShouldRefuseAHostWhoseLastLabelIsAHexadecimalPrefix", reserved, "https://192.0.2.0x/a", true},
		{"ShouldResolveAHostWhoseLastLabelOnlyBeginsAsAHexadecimalNumber", reserved, "https://rp.0xlabs/a", false},
		{"ShouldResolveAHostWithANumberBeforeTheLastLabel", reserved, "https://1.0x2.example/a", false},
		{"ShouldResolveAHostWhoseLastLabelBeginsWithANumber", reserved, "https://rp.1example/a", false},
		{"ShouldResolveAnotherPath", reserved, "https://as.example.com/oauth", false},
		{"ShouldResolveALongerPath", reserved, "https://as.example.com/oauth2/rp", false},
		{"ShouldResolveThePathInAnotherCase", reserved, "https://as.example.com/OAuth2", false},
		{"ShouldResolveAnotherPort", reserved, "https://as.example.com:8443/oauth2", false},
		{"ShouldResolveAnotherHost", reserved, "https://rp.example.com/oauth2", false},
		{"ShouldResolveASubdomain", reserved, "https://a.as.example.com/oauth2", false},
		{"ShouldResolveWhenTheReservedIdentifierUsesAnotherScheme", "http://as.example.com/oauth2", "https://as.example.com/oauth2", false},
		{"ShouldResolveWhenTheReservedIdentifierIsNotAURL", "as.example.com/oauth2", "https://as.example.com/oauth2", false},
		{"ShouldResolveWhenTheReservedIdentifierIsEmpty", "", "https://as.example.com", false},
		{"ShouldResolveWhenTheReservedIdentifierIsNotParsed", "https://as.example.com/%zz", "https://as.example.com/%25zz", false},
	}

	sources := []struct {
		name   string
		config func(reserved string) *Config
	}{
		{"Issuer", func(reserved string) *Config {
			if reserved == "" {
				reserved = testFederationIssuer
			}

			return &Config{Issuer: reserved}
		}},
		{"EndpointURL", func(reserved string) *Config {
			return &Config{Issuer: testFederationIssuer, EndpointURLs: EndpointURLs{JWKS: reserved}}
		}},
		{"ReservedIdentifier", func(reserved string) *Config {
			return &Config{Issuer: testFederationIssuer, OpenIDFederationReservedIdentifiers: []string{"https://ta.example", reserved}}
		}},
		{"Resolver", func(reserved string) *Config {
			return &Config{Issuer: testFederationIssuer, OpenIDFederationReservedIdentifiers: []string{"https://ta.example"}, OpenIDFederationClientResolver: &stubReservingResolver{reserved: []string{reserved}}}
		}},
		{"ClientIDMetadataDocumentReservedIdentifier", func(reserved string) *Config {
			return &Config{Issuer: testFederationIssuer, ClientIDMetadataDocumentReservedIdentifiers: []string{reserved}}
		}},
	}

	for _, source := range sources {
		t.Run(source.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					require.True(t, IsOpenIDFederationEntityIdentifier(tc.id))

					resolver := &stubFederationResolver{client: newStubFederationClient(tc.id, OpenIDFederationRegistrationTypeAutomatic)}

					config := source.config(tc.reserved)

					if reserving, ok := config.OpenIDFederationClientResolver.(*stubReservingResolver); ok {
						reserving.stubFederationResolver = resolver
					} else {
						config.OpenIDFederationClientResolver = resolver
					}

					config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic}

					client, err := GetClient(t.Context(), config, stubClientGetter{}, tc.id)

					if tc.refused {
						require.True(t, IsOutermostError(err, ErrInvalidClient), "%v", err)
						assert.Nil(t, client)
						assert.Equal(t, 0, resolver.calls)

						return
					}

					require.NoError(t, err)
					assert.Equal(t, tc.id, client.GetID())
					assert.Equal(t, 1, resolver.calls)
				})
			}
		})
	}
}

func TestValidateOpenIDFederationClientIdentifier(t *testing.T) {
	config := &Config{Issuer: "https://op.example", OpenIDFederationReservedIdentifiers: []string{"https://ta.example"}}

	for id, valid := range map[string]bool{
		"https://rp.example":         true,
		"https://rp.example/client":  true,
		"https://192.0.2.1":          true,
		"":                           false,
		"http://rp.example":          false,
		"https://rp.example?a=b":     false,
		"https://op.example":         false,
		"https://OP.example:443/":    false,
		"https://ta.example":         false,
		"https://rp.example.0x7f":    false,
		"https://xn--ta.example%2e/": false,
	} {
		t.Run(id, func(t *testing.T) {
			err := ValidateOpenIDFederationClientIdentifier(t.Context(), config, nil, id)

			if valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidClient)
			}
		})
	}
}

func TestGetClientOpenIDFederationReservesEveryEndpointURL(t *testing.T) {
	const id = "https://as.example.com/endpoint"

	var visit func(t *testing.T, path string, value reflect.Value, root reflect.Value)

	count := 0

	visit = func(t *testing.T, path string, value reflect.Value, root reflect.Value) {
		for i := range value.NumField() {
			field, name := value.Field(i), path+value.Type().Field(i).Name

			if field.Kind() == reflect.Struct {
				visit(t, name+".", field, root)

				continue
			}

			require.Equal(t, reflect.String, field.Kind(), name)

			count++

			t.Run("ShouldRefuse"+name, func(t *testing.T) {
				field.SetString(id)

				defer field.SetString("")

				resolver := &stubFederationResolver{client: newStubFederationClient(id, OpenIDFederationRegistrationTypeAutomatic)}

				config := &Config{
					Issuer:                                  testFederationIssuer,
					EndpointURLs:                            root.Interface().(EndpointURLs),
					OpenIDFederationClientResolver:          resolver,
					OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic},
				}

				client, err := GetClient(t.Context(), config, stubClientGetter{}, id)

				require.True(t, IsOutermostError(err, ErrInvalidClient), "%v", err)
				assert.Nil(t, client)
				assert.Equal(t, 0, resolver.calls)
			})
		}
	}

	urls := reflect.New(reflect.TypeFor[EndpointURLs]()).Elem()

	visit(t, "", urls, urls)

	assert.Equal(t, 22, count)
}

func TestGetClientOpenIDFederationKeepsClientIDMetadataDocumentComparison(t *testing.T) {
	const issuer = "https://auth.example.com/oauth2"

	document := &stubDocumentClient{Client: &DefaultClient{ID: issuer + "/"}, document: true}

	t.Run("ShouldResolveADocumentForAnotherSpellingWithoutFederation", func(t *testing.T) {
		resolver := &stubResolver{client: document}

		client, err := GetClient(t.Context(), &Config{Issuer: issuer, ClientIDMetadataDocumentResolver: resolver}, stubClientGetter{}, issuer+"/")

		require.NoError(t, err)
		assert.Same(t, document, client)
		assert.Equal(t, 1, resolver.calls)
	})

	t.Run("ShouldRefuseAnotherSpellingWithFederation", func(t *testing.T) {
		resolver := &stubResolver{client: document}
		federation := &stubFederationResolver{err: ErrNotFound}

		config := &Config{
			Issuer:                                  issuer,
			ClientIDMetadataDocumentResolver:        resolver,
			OpenIDFederationClientResolver:          federation,
			OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic},
		}

		client, err := GetClient(t.Context(), config, stubClientGetter{}, issuer+"/")

		require.True(t, IsOutermostError(err, ErrInvalidClient), "%v", err)
		assert.Nil(t, client)
		assert.Equal(t, 0, federation.calls)
		assert.Equal(t, 0, resolver.calls)
	})
}

func TestGetClientOpenIDFederationConfigProviderWithoutReservedIdentifiers(t *testing.T) {
	const id = "https://rp.example"

	resolver := &stubFederationResolver{client: newStubFederationClient(id, OpenIDFederationRegistrationTypeAutomatic)}
	config := &stubFederationConfig{issuer: testIssuer, resolver: resolver, types: []string{OpenIDFederationRegistrationTypeAutomatic}}

	client, err := GetClient(t.Context(), config, stubClientGetter{}, id)

	require.NoError(t, err)
	assert.Equal(t, id, client.GetID())
	assert.Equal(t, 1, resolver.calls)
}

func TestGetClientOpenIDFederationConcurrentLookups(t *testing.T) {
	const (
		workers = 16
		rounds  = 50
	)

	resolver := &concurrentFederationResolver{}

	config := &Config{
		Issuer:                                  testIssuer,
		EndpointURLs:                            EndpointURLs{Token: testIssuer + "/token"},
		OpenIDFederationClientResolver:          resolver,
		OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeExplicit, OpenIDFederationRegistrationTypeAutomatic},
		OpenIDFederationReservedIdentifiers:     []string{"https://ta.example", "https://ia.example/"},
	}

	store := stubClientGetter{clients: map[string]Client{"https://stored.example": &DefaultClient{ID: "https://stored.example"}}}

	var group sync.WaitGroup

	for worker := range workers {
		group.Go(func() {
			for round := range rounds {
				id := fmt.Sprintf("https://rp-%d-%d.example", worker, round)

				ctx := WithOpenIDFederationTrustChain(t.Context(), []string{id}, []string{testIssuer})

				client, err := GetClient(ctx, config, store, id)

				if assert.NoError(t, err) {
					assert.Equal(t, id, client.GetID())
				}

				_, err = GetClient(ctx, config, store, "https://TA.example/")

				assert.True(t, IsOutermostError(err, ErrInvalidClient))

				_, err = GetClient(ctx, config, store, testIssuer+"/token")

				assert.True(t, IsOutermostError(err, ErrInvalidClient))

				client, err = GetClient(ctx, config, store, "https://stored.example")

				if assert.NoError(t, err) {
					assert.Equal(t, "https://stored.example", client.GetID())
				}
			}
		})
	}

	group.Wait()

	assert.Equal(t, int64(workers*rounds), resolver.calls.Load())
	assert.Equal(t, []string{"https://ta.example", "https://ia.example/"}, config.OpenIDFederationReservedIdentifiers)
}

func TestGetClientOpenIDFederationConfigProviderWithoutAnIssuer(t *testing.T) {
	const id = "https://rp.example"

	resolver := &stubFederationResolver{client: newStubFederationClient(id, OpenIDFederationRegistrationTypeAutomatic)}
	provider := &stubFederationConfig{resolver: resolver, types: []string{OpenIDFederationRegistrationTypeAutomatic}}

	testCases := []struct {
		name   string
		config any
	}{
		{"ShouldFailWithAnEmptyIssuer", provider},
		{"ShouldFailWithoutAnIssuerProvider", struct{ OpenIDFederationConfigProvider }{provider}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := GetClient(t.Context(), tc.config, stubClientGetter{}, id)

			require.True(t, IsOutermostError(err, ErrServerError), "%v", err)
			assert.Nil(t, client)
		})
	}

	assert.Equal(t, 0, resolver.calls)
}

type stubReservingResolver struct {
	*stubFederationResolver

	reserved []string
}

func (r *stubReservingResolver) GetOpenIDFederationReservedIdentifiers(_ context.Context) (identifiers []string) {
	return r.reserved
}

func assertFederationResolverError(t *testing.T, have error, final bool) {
	t.Helper()

	const id = "https://rp.example/app"

	document := &stubDocumentClient{Client: &DefaultClient{ID: id}, document: true}
	documents := &stubResolver{client: document}

	config := &Config{
		Issuer:                                  testIssuer,
		ClientIDMetadataDocumentResolver:        documents,
		OpenIDFederationClientResolver:          &stubFederationResolver{err: have},
		OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic},
	}

	client, err := GetClient(t.Context(), config, stubClientGetter{}, id)

	if final {
		if IsOutermostError(have, ErrInvalidTrustChain) || IsOutermostError(have, ErrInvalidTrustAnchor) || IsOutermostError(have, ErrInvalidMetadata) {
			require.Equal(t, have.Error(), err.Error())

			err = errors.Unwrap(err)
		}

		assert.Equal(t, have, err)
		assert.Nil(t, client)
		assert.Equal(t, 0, documents.calls)

		return
	}

	require.NoError(t, err)
	assert.Same(t, document, client)
	assert.Equal(t, 1, documents.calls)
}

type stubFederationResolver struct {
	client Client
	err    error
	calls  int
	id     string
}

func (s *stubFederationResolver) ResolveOpenIDFederationClient(_ context.Context, id string) (Client, error) {
	s.calls++
	s.id = id

	return s.client, s.err
}

type concurrentFederationResolver struct {
	calls atomic.Int64
}

func (s *concurrentFederationResolver) ResolveOpenIDFederationClient(ctx context.Context, id string) (Client, error) {
	s.calls.Add(1)

	chain, peer := OpenIDFederationTrustChainFromContext(ctx)

	if len(chain) != 1 || chain[0] != id || len(peer) != 1 {
		return nil, ErrInvalidTrustChain
	}

	return newStubFederationClient(id, OpenIDFederationRegistrationTypeAutomatic), nil
}

type stubWrappingError struct {
	err error
}

func (e *stubWrappingError) Error() string {
	return "no entity configuration: " + e.err.Error()
}

func (e *stubWrappingError) Unwrap() error {
	return e.err
}

type stubFederationClient struct {
	Client

	registration string
}

func newStubFederationClient(id, registration string) *stubFederationClient {
	return &stubFederationClient{Client: &DefaultClient{ID: id}, registration: registration}
}

func (c *stubFederationClient) GetOpenIDFederationRegistrationType() (registration string) {
	return c.registration
}

type stubDocumentFederationClient struct {
	*stubFederationClient
}

func (c *stubDocumentFederationClient) IsClientIDMetadataDocumentClient() (is bool) {
	return true
}

type stubFederationConfig struct {
	issuer   string
	reads    int
	resolver OpenIDFederationClientResolver
	types    []string
}

func (c *stubFederationConfig) GetIssuer(_ context.Context) string {
	return c.issuer
}

func (c *stubFederationConfig) GetOpenIDFederationClientResolver(_ context.Context) OpenIDFederationClientResolver {
	return c.resolver
}

func (c *stubFederationConfig) GetOpenIDFederationHTTPClient(_ context.Context) *retryablehttp.Client {
	return nil
}

func (c *stubFederationConfig) GetOpenIDFederationJWKSFetcherStrategy(_ context.Context) jwt.JWKSFetcherStrategy {
	return nil
}

func (c *stubFederationConfig) GetOpenIDFederationClientRegistrationTypes(_ context.Context) []string {
	c.reads++

	return c.types
}

func (c *stubFederationConfig) GetOpenIDFederationMetadata(_ context.Context) *OpenIDFederationMetadata {
	return nil
}
