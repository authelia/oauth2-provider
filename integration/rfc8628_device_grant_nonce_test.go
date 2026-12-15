// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
)

func TestDeviceFlowNonceEntropy(t *testing.T) {
	s := storage.NewMemoryStore()

	f := compose.ComposeAllEnabled(&oauth2.Config{
		GlobalSecret:                          []byte("some-secret-thats-random-some-secret-thats-random-"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
		RFC8628UserVerificationURL:            "https://www.authelia.com/device",
	}, s, gen.MustRSAKey())

	ts := deviceFlowServer(t, f, &openid.DefaultSession{Subject: testSubject, UserCodeBindingSubject: testSubject})
	defer ts.Close()

	s.Clients[testClientIDRAR] = &oauth2.DefaultClient{
		ID:           testClientIDRAR,
		ClientSecret: oauth2.NewBCryptClientSecret(`$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y`),
		GrantTypes:   []string{consts.GrantTypeOAuthDeviceCode},
		Scopes:       []string{consts.ScopeOpenID},
	}

	testCases := []struct {
		name   string
		nonce  string
		status int
		err    string
	}{
		{name: "ShouldPassSufficientNonce", nonce: "1234567890", status: http.StatusOK},
		{name: "ShouldFailShortNonce", nonce: "abc", status: http.StatusBadRequest, err: "insufficient_entropy"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{
				consts.FormParameterScope: {consts.ScopeOpenID},
				consts.FormParameterNonce: {tc.nonce},
			}

			req := newFormRequest(t, ts.URL+"/device_authorization", form)
			req.SetBasicAuth(testClientIDRAR, testClientSecret)

			status, data := doRequest(t, req)

			body := struct {
				Error string `json:"error"`
			}{}
			require.NoError(t, json.Unmarshal(data, &body))

			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.err, body.Error)
		})
	}
}
