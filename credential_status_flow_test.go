// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestCredentialFlow_Status(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newCredentialHarness(t, sc.new, false)

			clock := &statusTestClock{now: statusTestNow}
			pki := newStatusTestPKI(t)

			h.config.Clock = clock
			h.memory.Clock = clock.Now
			h.config.CredentialIssuer.Keys = newStatusTestPKI(t)
			h.config.CredentialIssuer.Datasets = &statusTestDatasets{statusID: "cred-1"}
			h.config.CredentialIssuer.Status = &CredentialStatusConfig{Endpoint: statusTestEndpoint, Keys: &statusTestKeys{pki: pki}}

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			rw := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))
			require.Equal(t, http.StatusOK, rw.Code, rw.Body.String())

			credentials := credentialResponseCredentials(t, rw)
			require.Len(t, credentials, 1)

			reference := statusTestReference(t, credentials[0])

			verifier := &statuslist.Verifier{Anchors: pki, Clock: clock}

			fetch := func() uint8 {
				served := httptest.NewRecorder()

				h.provider.WriteStatusListResponse(h.ctx, served, httptest.NewRequest(http.MethodGet, reference.URI, nil))
				require.Equal(t, http.StatusOK, served.Code, served.Body.String())

				verified, err := verifier.Verify(h.ctx, served.Body.String(), reference.URI)
				require.NoError(t, err)

				status, err := verified.List.Get(reference.Index)
				require.NoError(t, err)

				return status
			}

			before := fetch()

			require.NoError(t, h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusInvalid))

			after := fetch()

			assert.Equal(t, statuslist.StatusValid, before)
			assert.Equal(t, statuslist.StatusInvalid, after)
		})
	}
}
