// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestPreAuthorizedFlow(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, TxCodeDescription: "Sent by email", Session: &DefaultSession{Subject: "arthur"}})

			state, err := h.memory.GetCredentialOfferSession(h.ctx, strings.TrimPrefix(result.ByReferenceURI, "openid-credential-offer://?credential_offer_uri="+url.QueryEscape(testCredentialOfferEndpoint+"/")))
			require.NoError(t, err)

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, introspected, err := h.provider.IntrospectToken(h.ctx, response.GetAccessToken(), AccessToken, h.session())
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			holder := newCredentialHolderKey(t)

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			served, errServed := h.provider.NewCredentialOfferResponse(h.ctx, httptest.NewRequest(http.MethodGet, testCredentialOfferEndpoint+"/"+state.ID, nil), state.ID)

			grant := result.Offer.Grants.PreAuthorizedCode

			require.NotNil(t, grant)
			assert.Nil(t, result.Offer.Grants.AuthorizationCode)
			assert.Equal(t, &CredentialOfferTxCode{InputMode: "numeric", Length: 6, Description: "Sent by email"}, grant.TxCode)
			assert.Regexp(t, `^[0-9]{6}$`, result.TxCode)
			assert.NotEmpty(t, state.PreAuthorizedCodeSignature)
			assert.NotEqual(t, grant.PreAuthorizedCode, state.PreAuthorizedCodeSignature)
			assert.NotEmpty(t, state.TxCodeSignature)
			assert.NotEqual(t, result.TxCode, state.TxCodeSignature)
			assert.NotContains(t, string(state.OfferJSON), result.TxCode)
			assert.NotEmpty(t, state.RequestID)
			assert.Equal(t, state.RequestID, introspected.GetID())
			assert.Equal(t, "arthur", introspected.GetSession().GetSubject())
			assert.Equal(t, testCredentialClientID, introspected.GetClient().GetID())
			assert.Equal(t, Arguments{testCredentialIssuer}, introspected.GetGrantedAudience())
			assert.Nil(t, served)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errServed).ErrorField)
			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}, "derived_from_scope": "pid"}}, h.tokenResponseDetails(response))
			assert.Equal(t, []string{"pid"}, testPreAuthorizedScopes(response))
			assert.Nil(t, response.GetExtra(consts.AccessResponseRefreshToken))
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
		})
	}
}

func TestPreAuthorizedNoTxCode(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			none := false

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, TxCode: &none, Session: h.session()})
			required := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			_, errUnexpected := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterTxCode: []string{"123456"}}), true)
			_, errMissing := testPreAuthorizedToken(h, url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeOAuthPreAuthorizedCode},
				consts.FormParameterPreAuthorizedCode: []string{required.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode},
			}, true)

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			assert.Nil(t, result.Offer.Grants.PreAuthorizedCode.TxCode)
			assert.Empty(t, result.TxCode)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errUnexpected).ErrorField)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errMissing).ErrorField)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.NotEmpty(t, response.GetAccessToken())
		})
	}
}

func TestPreAuthorizedTxCodeCap(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			survives := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})
			burnt := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			wrong := make([]string, 0, 9)

			for range 4 {
				_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(survives, url.Values{consts.FormParameterTxCode: []string{testPreAuthorizedWrongTxCode(survives.TxCode)}}), true)

				wrong = append(wrong, ErrorToRFC6749Error(err).ErrorField)
			}

			response, errSurvives := testPreAuthorizedToken(h, testPreAuthorizedForm(survives, nil), true)

			for range 5 {
				_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(burnt, url.Values{consts.FormParameterTxCode: []string{testPreAuthorizedWrongTxCode(burnt.TxCode)}}), true)

				wrong = append(wrong, ErrorToRFC6749Error(err).ErrorField)
			}

			_, errBurnt := testPreAuthorizedToken(h, testPreAuthorizedForm(burnt, nil), true)

			assert.Equal(t, slices.Repeat([]string{"invalid_grant"}, 9), wrong)
			require.NoError(t, ErrorToDebugRFC6749Error(errSurvives))
			assert.NotEmpty(t, response.GetAccessToken())
			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(errBurnt).ErrorField)
		})
	}
}

func TestPreAuthorizedTxCodeMatchFailingALaterCheck(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			state, err := h.memory.GetCredentialOfferSession(h.ctx, strings.TrimPrefix(result.ByReferenceURI, "openid-credential-offer://?credential_offer_uri="+url.QueryEscape(testCredentialOfferEndpoint+"/")))
			require.NoError(t, err)

			wrong := make([]string, 0, 4)

			for range 4 {
				_, errWrong := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterTxCode: []string{testPreAuthorizedWrongTxCode(result.TxCode)}}), true)

				wrong = append(wrong, ErrorToRFC6749Error(errWrong).ErrorField)
			}

			h.config.DPoPNonceRequired = true

			_, errChallenged := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			challenged, err := h.memory.GetCredentialOfferSession(h.ctx, state.ID)
			require.NoError(t, err)

			rw := httptest.NewRecorder()

			h.provider.WriteAccessError(h.ctx, rw, nil, errChallenged)

			r := testPreAuthorizedRequest(h, testPreAuthorizedForm(result, nil), true)
			r.Header.Set(consts.HeaderDPoP, h.dpopProof(testCredentialTokenURL, map[string]any{consts.ClaimNonce: rw.Header().Get(consts.HeaderDPoPNonce)}))

			response, errRetry := testPreAuthorizedSend(h, r)

			assert.Equal(t, slices.Repeat([]string{"invalid_grant"}, 4), wrong)
			assert.Equal(t, "use_dpop_nonce", ErrorToRFC6749Error(errChallenged).ErrorField)
			assert.Equal(t, 4, challenged.TxCodeAttempts)
			assert.NotEmpty(t, rw.Header().Get(consts.HeaderDPoPNonce))
			require.NoError(t, ErrorToDebugRFC6749Error(errRetry))
			assert.NotEmpty(t, response.GetAccessToken())
		})
	}
}

func TestPreAuthorizedReplayRevokes(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			concurrent := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})
			sequential := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			requests := []*http.Request{
				testPreAuthorizedRequest(h, testPreAuthorizedForm(concurrent, nil), true),
				testPreAuthorizedRequest(h, testPreAuthorizedForm(concurrent, nil), true),
			}

			var (
				wg        sync.WaitGroup
				responses [2]AccessResponder
				errs      [2]error
			)

			for i, r := range requests {
				wg.Add(1)

				go func() {
					defer wg.Done()

					responses[i], errs[i] = testPreAuthorizedSend(h, r)
				}()
			}

			wg.Wait()

			var (
				winners []string
				losers  []string
			)

			for i, err := range errs {
				if err == nil {
					winners = append(winners, responses[i].GetAccessToken())
				} else {
					losers = append(losers, ErrorToRFC6749Error(err).ErrorField)
				}
			}

			require.Len(t, winners, 1)

			rwConcurrent := h.send(h.dpopRequest(winners[0], h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			first, errFirst := testPreAuthorizedToken(h, testPreAuthorizedForm(sequential, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(errFirst))

			rwBefore := h.send(h.dpopRequest(first.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			_, errReplay := testPreAuthorizedToken(h, testPreAuthorizedForm(sequential, nil), true)

			rwAfter := h.send(h.dpopRequest(first.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			refresh, _ := first.GetExtra(consts.AccessResponseRefreshToken).(string)

			_, errRefresh := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refresh},
			}, h.tokenProof(), nil)

			assert.Equal(t, []string{"invalid_grant"}, losers)
			assert.Equal(t, http.StatusUnauthorized, rwConcurrent.Code, rwConcurrent.Body.String())
			assert.Equal(t, http.StatusOK, rwBefore.Code, rwBefore.Body.String())
			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(errReplay).ErrorField)
			assert.Equal(t, http.StatusUnauthorized, rwAfter.Code, rwAfter.Body.String())
			assert.NotEmpty(t, refresh)
			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(errRefresh).ErrorField)
		})
	}
}

func TestPreAuthorizedReplayWithoutTxCodeDoesNotRevoke(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, errWrong := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterTxCode: []string{testPreAuthorizedWrongTxCode(result.TxCode)}}), true)

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(errWrong).ErrorField)
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
		})
	}
}

func TestPreAuthorizedExpired(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, clock := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			clock.now = clock.now.Add(5 * time.Minute)

			_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestPreAuthorizedNarrowScope(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})
			all := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterScope: []string{"pid"}}), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			responseAll, err := testPreAuthorizedToken(h, testPreAuthorizedForm(all, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "mdl", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, []string{"pid"}, testPreAuthorizedScopes(response))
			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}, "derived_from_scope": "pid"}}, h.tokenResponseDetails(response))
			assert.Nil(t, response.GetExtra(consts.AccessResponseRefreshToken))
			assert.ElementsMatch(t, []string{"pid", "mdl", consts.ScopeOffline}, testPreAuthorizedScopes(responseAll))
			assert.Len(t, h.tokenResponseDetails(responseAll), 2)
			assert.Equal(t, http.StatusBadRequest, rw.Code, rw.Body.String())
			assert.Equal(t, "unknown_credential_identifier", credentialResponseBody(t, rw)["error"])
		})
	}
}

func TestPreAuthorizedNarrowDetails(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl"}, PreAuthorizedCode: true, Session: h.session()})
			union := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl", "plain"}, PreAuthorizedCode: true, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"mdl","credential_identifiers":["pid"]}]`},
			}), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			responseUnion, err := testPreAuthorizedToken(h, testPreAuthorizedForm(union, url.Values{
				consts.FormParameterScope:                []string{"pid"},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"mdl"}]`},
			}), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rwOutside := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))
			rwInside := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "mdl", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}}}, h.tokenResponseDetails(response))
			assert.Equal(t, []string{"mdl"}, testPreAuthorizedScopes(response))
			assert.Equal(t, []any{
				map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}},
				map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}, "derived_from_scope": "pid"},
			}, h.tokenResponseDetails(responseUnion))
			assert.Equal(t, []string{"pid"}, testPreAuthorizedScopes(responseUnion))
			assert.Equal(t, http.StatusBadRequest, rwOutside.Code, rwOutside.Body.String())
			assert.Equal(t, http.StatusOK, rwInside.Code, rwInside.Body.String())
		})
	}
}

func TestPreAuthorizedOutsideOffer(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})
			other := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			_, errScope := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterScope: []string{"pid mdl"}}), true)
			_, errOffline := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterScope: []string{"pid " + consts.ScopeOffline}}), true)
			_, errDetails := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"mdl"}]`},
			}), true)
			_, errUnknown := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"unknown"}]`},
			}), true)
			_, errAudience := testPreAuthorizedToken(h, testPreAuthorizedForm(other, url.Values{consts.FormParameterAudience: []string{"https://other.example.com"}}), true)

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			assert.Equal(t, "invalid_scope", ErrorToRFC6749Error(errScope).ErrorField)
			assert.Equal(t, "invalid_scope", ErrorToRFC6749Error(errOffline).ErrorField)
			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errDetails).ErrorField)
			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errUnknown).ErrorField)
			assert.Equal(t, "invalid_target", ErrorToRFC6749Error(errAudience).ErrorField)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.NotEmpty(t, response.GetAccessToken())
		})
	}
}

func TestPreAuthorizedRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			refresh, _ := response.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.NotEmpty(t, refresh)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refresh},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			holder := newCredentialHolderKey(t)

			rw := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.ElementsMatch(t, []string{"pid", consts.ScopeOffline}, testPreAuthorizedScopes(response))
			assert.NotEqual(t, response.GetAccessToken(), refreshed.GetAccessToken())
			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}, "derived_from_scope": "pid"}}, h.tokenResponseDetails(refreshed))
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
		})
	}
}

func TestPreAuthorizedRefreshClientNotAllowedTheType(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			client, ok := h.memory.Clients[testCredentialClientID].(*DefaultClient)
			require.True(t, ok)

			h.memory.Clients[testCredentialClientID] = &internal.AuthorizationDetailsClient{DefaultClient: client, AuthorizationDetailsTypes: []string{}}

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})
			requested := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			_, errRequested := testPreAuthorizedToken(h, testPreAuthorizedForm(requested, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}), true)

			refresh, _ := response.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.NotEmpty(t, refresh)

			_, errRefreshRequested := h.token(url.Values{
				consts.FormParameterGrantType:            []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken:         []string{refresh},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}, h.tokenProof(), nil)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refresh},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errRequested).ErrorField)
			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errRefreshRequested).ErrorField)
			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}, "derived_from_scope": "pid"}}, h.tokenResponseDetails(refreshed))
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
		})
	}
}

func TestPreAuthorizedDownscopedRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			refresh, _ := response.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.NotEmpty(t, refresh)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refresh},
				consts.FormParameterScope:        []string{consts.ScopeOffline},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(refreshed.GetAccessToken(), h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			assert.Len(t, h.tokenResponseDetails(response), 1)
			assert.Nil(t, h.tokenResponseDetails(refreshed))
			assert.Equal(t, http.StatusForbidden, rw.Code, rw.Body.String())
			assert.Equal(t, "insufficient_scope", credentialError(t, rw))
		})
	}
}

func TestPreAuthorizedAnonymous(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{consts.ScopeOffline}, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			holder := newCredentialHolderKey(t)

			rwIssuer := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{testPreAuthorizedKeyProofWithIssuer(h, testCredentialClientID)}},
			}), ""))

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			rwBearer := h.send(h.bearerRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)})))

			h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = false

			rwDisabled := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, "DPoP", response.GetTokenType())
			assert.ElementsMatch(t, []string{"pid", consts.ScopeOffline}, testPreAuthorizedScopes(response))
			assert.Nil(t, response.GetExtra(consts.AccessResponseRefreshToken))
			assert.Len(t, h.tokenResponseDetails(response), 1)
			assert.Equal(t, http.StatusBadRequest, rwIssuer.Code, rwIssuer.Body.String())
			assert.Equal(t, "invalid_proof", credentialResponseBody(t, rwIssuer)["error"])
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Len(t, credentialResponseCredentials(t, rw), 1)
			assert.Equal(t, http.StatusUnauthorized, rwBearer.Code, rwBearer.Body.String())
			assert.Equal(t, http.StatusUnauthorized, rwDisabled.Code, rwDisabled.Body.String())
		})
	}
}

func TestPreAuthorizedAnonymousOtherGrantToken(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			stored := make([]string, 0, 1)

			for _, requester := range h.memory.AccessTokens {
				stored = append(stored, requester.GetRequestForm().Get(consts.FormParameterGrantType))

				requester.GetRequestForm().Set(consts.FormParameterGrantType, consts.GrantTypeClientCredentials)
			}

			rwOther := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Equal(t, []string{consts.GrantTypeOAuthPreAuthorizedCode}, stored)
			assert.Equal(t, http.StatusUnauthorized, rwOther.Code, rwOther.Body.String())
			assert.Equal(t, "invalid_token", credentialResponseBody(t, rwOther)["error"])
		})
	}
}

func TestPreAuthorizedJWTProfileAccessToken(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, true)

			h.config.CredentialIssuer.PreAuthorizedCode = true
			h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = true

			client, ok := h.memory.Clients[testCredentialClientID].(*DefaultClient)
			require.True(t, ok)

			client.GrantTypes = append(client.GrantTypes, consts.GrantTypeOAuthPreAuthorizedCode)

			authenticated := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})
			anonymous := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(authenticated, nil), true)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			responseAnonymous, err := testPreAuthorizedToken(h, testPreAuthorizedForm(anonymous, nil), false)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			rw := h.send(h.dpopRequest(response.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))
			rwAnonymous := h.send(h.dpopRequest(responseAnonymous.GetAccessToken(), h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			assert.Equal(t, 2, strings.Count(response.GetAccessToken(), "."))
			assert.Equal(t, 2, strings.Count(responseAnonymous.GetAccessToken(), "."))
			assert.Equal(t, http.StatusOK, rw.Code, rw.Body.String())
			assert.Equal(t, http.StatusOK, rwAnonymous.Code, rwAnonymous.Body.String())
		})
	}
}

func TestPreAuthorizedAnonymousDisabled(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, false)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)

			response, errClient := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			assert.Equal(t, "invalid_client", ErrorToRFC6749Error(err).ErrorField)
			require.NoError(t, ErrorToDebugRFC6749Error(errClient))
			assert.NotEmpty(t, response.GetAccessToken())
		})
	}
}

func TestPreAuthorizedAnonymousRestrictedOffer(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, ClientID: testCredentialClientID, Session: h.session()})
			other := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, ClientID: "other", Session: h.session()})

			_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)
			_, errOther := testPreAuthorizedToken(h, testPreAuthorizedForm(other, nil), true)

			response, errClient := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(err).ErrorField)
			assert.Equal(t, "invalid_grant", ErrorToRFC6749Error(errOther).ErrorField)
			require.NoError(t, ErrorToDebugRFC6749Error(errClient))
			assert.NotEmpty(t, response.GetAccessToken())
		})
	}
}

func TestPreAuthorizedAnonymousDetails(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid", "mdl"}, PreAuthorizedCode: true, Session: h.session()})

			_, errMalformed := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterAuthorizationDetails: []string{`[{"type":`}}), false)
			_, errType := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{consts.FormParameterAuthorizationDetails: []string{`[{"type":"payment"}]`}}), false)
			_, errOutside := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"plain"}]`},
			}), false)

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, url.Values{
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"mdl"}]`},
			}), false)

			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errMalformed).ErrorField)
			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errType).ErrorField)
			assert.Equal(t, "invalid_authorization_details", ErrorToRFC6749Error(errOutside).ErrorField)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Equal(t, []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}}}, h.tokenResponseDetails(response))
		})
	}
}

func TestPreAuthorizedAnonymousDetailsOtherGrants(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			code := h.authorize(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid")

			malformed := testPreAuthorizedRequest(h, url.Values{
				consts.FormParameterGrantType:            []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode:    []string{code},
				consts.FormParameterRedirectURI:          []string{testCredentialRedirectURI},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":`},
			}, false)

			valid := testPreAuthorizedRequest(h, url.Values{
				consts.FormParameterGrantType:            []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode:    []string{code},
				consts.FormParameterRedirectURI:          []string{testCredentialRedirectURI},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}, false)

			identified := testPreAuthorizedRequest(h, url.Values{
				consts.FormParameterGrantType:            []string{consts.GrantTypeOAuthPreAuthorizedCode},
				consts.FormParameterPreAuthorizedCode:    []string{"unknown"},
				consts.FormParameterClientID:             []string{"unknown"},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":`},
			}, false)

			_, errMalformed := h.provider.NewAccessRequest(h.ctx, malformed, h.session())
			requester, errValid := h.provider.NewAccessRequest(h.ctx, valid, h.session())
			_, errIdentified := h.provider.NewAccessRequest(h.ctx, identified, h.session())

			assert.Equal(t, "invalid_client", ErrorToRFC6749Error(errMalformed).ErrorField)
			assert.Equal(t, "invalid_client", ErrorToRFC6749Error(errValid).ErrorField)
			assert.Equal(t, "invalid_client", ErrorToRFC6749Error(errIdentified).ErrorField)
			require.NotNil(t, requester)
			assert.Empty(t, requester.GetRequestedAuthorizationDetails())
		})
	}
}

func TestPreAuthorizedUnauthorizedClient(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			client, ok := h.memory.Clients[testCredentialClientID].(*DefaultClient)
			require.True(t, ok)

			client.GrantTypes = []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken}

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			_, errUnknown := testPreAuthorizedToken(h, url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeOAuthPreAuthorizedCode},
				consts.FormParameterPreAuthorizedCode: []string{"unknown"},
			}, true)

			assert.Equal(t, "unauthorized_client", ErrorToRFC6749Error(err).ErrorField)
			assert.Equal(t, "unauthorized_client", ErrorToRFC6749Error(errUnknown).ErrorField)
		})
	}
}

func TestPreAuthorizedDisabledGrant(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			h.config.CredentialIssuer.PreAuthorizedCode = false

			offer, errOffer := h.provider.NewCredentialOffer(h.ctx, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			_, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)
			_, errAnonymous := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)

			assert.Nil(t, offer)
			assert.Equal(t, "invalid_request", ErrorToRFC6749Error(errOffer).ErrorField)
			assert.Equal(t, "unsupported_grant_type", ErrorToRFC6749Error(err).ErrorField)
			assert.Equal(t, "unsupported_grant_type", ErrorToRFC6749Error(errAnonymous).ErrorField)
		})
	}
}

func TestPreAuthorizedDiscovery(t *testing.T) {
	testCases := []struct {
		name      string
		enabled   bool
		anonymous bool
		grant     bool
		supported bool
	}{
		{"ShouldAdvertiseNothingWhenDisabled", false, false, false, false},
		{"ShouldNotAdvertiseAnonymousAccessWhenTheGrantIsDisabled", false, true, false, false},
		{"ShouldAdvertiseTheGrant", true, false, true, false},
		{"ShouldAdvertiseAnonymousAccess", true, true, true, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, grantManagementAPIStores[0].new, tc.anonymous)

			h.config.CredentialIssuer.PreAuthorizedCode = tc.enabled
			h.config.EndpointURLs = EndpointURLs{Authorization: testCredentialIssuer + "/authorize", Token: testCredentialTokenURL, JWKS: testCredentialIssuer + "/jwks.json"}

			metadata, err := h.provider.NewOAuth2AuthorizationServerMetadata(h.ctx)
			require.NoError(t, err)

			assert.Equal(t, tc.grant, strings.Contains(strings.Join(metadata.GrantTypesSupported, " "), "urn:ietf:params:oauth:grant-type:pre-authorized_code"))
			assert.Equal(t, tc.supported, metadata.OpenID4VCIMetadata != nil && metadata.PreAuthorizedGrantAnonymousAccessSupported)
		})
	}
}

func TestNewCredentialOfferPreAuthorizedValidation(t *testing.T) {
	testCases := []struct {
		name   string
		modify func(config *CredentialIssuerConfig)
		params *CredentialOfferParams
		err    string
	}{
		{"ShouldRefuseAnOfferWithoutASession", nil, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true}, "invalid_request"},
		{"ShouldRefuseASubjectOtherThanTheSessionSubject", nil, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Subject: "alice", Session: &DefaultSession{Subject: "bob"}}, "invalid_request"},
		{"ShouldRefuseACredentialScope", nil, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{"mdl"}, Session: &DefaultSession{}}, "invalid_request"},
		{"ShouldRefuseAnEmptyScope", nil, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Scopes: []string{""}, Session: &DefaultSession{}}, "invalid_request"},
		{"ShouldRefuseAShortTxCodeLength", func(config *CredentialIssuerConfig) { config.TxCodeLength = 3 }, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: &DefaultSession{}}, "server_error"},
		{"ShouldFailWithoutATxCodeStrategy", func(config *CredentialIssuerConfig) {
			config.Strategy = testCredentialOfferHandleOnlyStrategy{config.Strategy}
		}, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: &DefaultSession{}}, "server_error"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, grantManagementAPIStores[0].new, false)

			if tc.modify != nil {
				tc.modify(h.config.CredentialIssuer)
			}

			result, err := h.provider.NewCredentialOffer(h.ctx, tc.params)

			assert.Nil(t, result)
			assert.Equal(t, tc.err, ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestNewCredentialOfferPreAuthorizedTxCodeLength(t *testing.T) {
	h, _ := newPreAuthorizedHarness(t, grantManagementAPIStores[0].new, false)

	h.config.CredentialIssuer.TxCodeLength = 9

	result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, AuthorizationCode: true, PreAuthorizedCode: true, Session: h.session()})

	response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

	assert.Regexp(t, `^[0-9]{9}$`, result.TxCode)
	assert.Equal(t, 9, result.Offer.Grants.PreAuthorizedCode.TxCode.Length)
	assert.NotEmpty(t, result.Offer.Grants.AuthorizationCode.IssuerState)
	require.NoError(t, ErrorToDebugRFC6749Error(err))
	assert.NotEmpty(t, response.GetAccessToken())
}

func TestNewCredentialOfferPreAuthorizedSubject(t *testing.T) {
	h, _ := newPreAuthorizedHarness(t, grantManagementAPIStores[0].new, false)

	result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Subject: "peter", Session: h.session()})

	response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), true)

	require.NoError(t, ErrorToDebugRFC6749Error(err))
	assert.NotEmpty(t, response.GetAccessToken())
}

type testCredentialOfferHandleOnlyStrategy struct {
	CredentialIssuerStrategy
}

func newPreAuthorizedHarness(t *testing.T, stores func() (any, *storage.MemoryStore), anonymous bool) (*credentialHarness, *testCredentialOfferClock) {
	t.Helper()

	h, clock := newCredentialOfferHarness(t, stores)

	h.config.CredentialIssuer.PreAuthorizedCode = true
	h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = anonymous

	client, ok := h.memory.Clients[testCredentialClientID].(*DefaultClient)
	require.True(t, ok)

	client.GrantTypes = append(client.GrantTypes, consts.GrantTypeOAuthPreAuthorizedCode)

	return h, clock
}

func testPreAuthorizedOffer(h *credentialHarness, params *CredentialOfferParams) *CredentialOfferResult {
	h.t.Helper()

	result, err := h.provider.NewCredentialOffer(h.ctx, params)
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	return result
}

func testPreAuthorizedForm(result *CredentialOfferResult, extra url.Values) url.Values {
	form := url.Values{
		consts.FormParameterGrantType:         []string{consts.GrantTypeOAuthPreAuthorizedCode},
		consts.FormParameterPreAuthorizedCode: []string{result.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode},
	}

	if result.TxCode != "" {
		form.Set(consts.FormParameterTxCode, result.TxCode)
	}

	for k, v := range extra {
		form[k] = v
	}

	return form
}

func testPreAuthorizedRequest(h *credentialHarness, form url.Values, client bool) *http.Request {
	h.t.Helper()

	r := httptest.NewRequest(http.MethodPost, testCredentialTokenURL, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.Header.Set(consts.HeaderDPoP, h.tokenProof())

	if client {
		r.SetBasicAuth(testCredentialClientID, testCredentialClientSecret)
	}

	return r
}

func testPreAuthorizedSend(h *credentialHarness, r *http.Request) (AccessResponder, error) {
	access, err := h.provider.NewAccessRequest(h.ctx, r, h.session())
	if err != nil {
		return nil, err
	}

	return h.provider.NewAccessResponse(h.ctx, access)
}

func testPreAuthorizedToken(h *credentialHarness, form url.Values, client bool) (AccessResponder, error) {
	h.t.Helper()

	return testPreAuthorizedSend(h, testPreAuthorizedRequest(h, form, client))
}

func testPreAuthorizedWrongTxCode(code string) string {
	digit := byte('0')

	if code[0] == digit {
		digit = '1'
	}

	return string(digit) + code[1:]
}

func testPreAuthorizedKeyProofWithIssuer(h *credentialHarness, issuer string) string {
	h.t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: newCredentialHolderKey(h.t)},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(consts.JSONWebTokenTypeOpenID4VCIProof)),
	)
	require.NoError(h.t, err)

	proof, err := josejwt.Signed(signer).Claims(map[string]any{
		consts.ClaimAudience: testCredentialIssuer,
		consts.ClaimIssuedAt: time.Now().Unix(),
		consts.ClaimNonce:    h.nonce(),
		consts.ClaimIssuer:   issuer,
	}).Serialize()
	require.NoError(h.t, err)

	return proof
}

func testPreAuthorizedScopes(response AccessResponder) []string {
	scope, _ := response.ToMap()[consts.AccessResponseScope].(string)

	return strings.Fields(scope)
}
