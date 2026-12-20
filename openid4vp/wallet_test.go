// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
)

type testWallet struct {
	Issuer    *testPKI
	HolderKey *ecdsa.PrivateKey
}

func newTestWallet(t *testing.T) *testWallet {
	t.Helper()

	return &testWallet{Issuer: newTestPKI(t), HolderKey: newTestKey(t)}
}

func (w *testWallet) GetCredentialSigningKey(_ context.Context, _ string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	return w.Issuer.LeafKey, jose.ES256, w.Issuer.Chain(), nil
}

func (w *testWallet) Anchors() testAnchors {
	return testAnchors{anchors: []*x509.Certificate{w.Issuer.Root}}
}

func (w *testWallet) HolderJWK() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: w.HolderKey.Public(), Algorithm: string(jose.ES256)}
}

func (w *testWallet) PID() *sdjwtvc.Credential {
	return &sdjwtvc.Credential{
		Type: testPIDType,
		Claims: map[string]any{
			"given_name":  "Erika",
			"family_name": "Mustermann",
			"birthdate":   "1984-01-26",
			"address":     map[string]any{"country": "DE", "locality": "Berlin"},
		},
		Disclosable: []claimspath.Pointer{
			{claimspath.Key("given_name")},
			{claimspath.Key("family_name")},
			{claimspath.Key("birthdate")},
			{claimspath.Key("address")},
			{claimspath.Key("address"), claimspath.Key("country")},
		},
		HolderKey: w.HolderJWK(),
	}
}

func (w *testWallet) Issue(t *testing.T, credential *sdjwtvc.Credential) *sdjwt.SDJWT {
	t.Helper()

	if credential.Clock == nil {
		credential.Clock = testClock{}
	}

	issued, err := sdjwtvc.Issue(t.Context(), w, credential)
	require.NoError(t, err)

	return issued
}

func (w *testWallet) KeyBinding(transaction *openid4vp.Transaction) *sdjwt.KeyBindingOptions {
	return &sdjwt.KeyBindingOptions{
		Key:       w.HolderKey,
		Algorithm: jose.ES256,
		Audience:  transaction.ClientID,
		Nonce:     transaction.Nonce,
		IssuedAt:  testNow,
	}
}

func (w *testWallet) Present(t *testing.T, issued *sdjwt.SDJWT, names []string, kb *sdjwt.KeyBindingOptions) string {
	t.Helper()

	var selected []*sdjwt.Disclosure

	for _, disclosure := range issued.Disclosures {
		if slices.Contains(names, disclosure.Name) {
			selected = append(selected, disclosure)
		}
	}

	presentation, err := issued.Present(selected, kb)
	require.NoError(t, err)

	return presentation
}

func (w *testWallet) PresentPID(t *testing.T, transaction *openid4vp.Transaction, names ...string) string {
	t.Helper()

	if len(names) == 0 {
		names = []string{"given_name", "address", "country"}
	}

	return w.Present(t, w.Issue(t, w.PID()), names, w.KeyBinding(transaction))
}

func (w *testWallet) StaleKeyBinding(transaction *openid4vp.Transaction, age time.Duration) *sdjwt.KeyBindingOptions {
	kb := w.KeyBinding(transaction)
	kb.IssuedAt = testNow.Add(-age)

	return kb
}
