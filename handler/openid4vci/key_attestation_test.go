// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestKeyAttestation_Example(t *testing.T) {
	h := newTestKeyAttestationHarness(t)

	token := h.attestation(h.claims(nil))

	result, err := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), jwtProofs(h.proof(h.holder, token, nil)))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.Len(t, result.Keys, 1)
	require.Len(t, result.Attestations, 1)

	attestation := result.Attestations[0]

	require.NotNil(t, attestation)
	require.Len(t, attestation.AttestedKeys, 1)
	require.Len(t, attestation.Chain, 2)

	assert.True(t, h.holder.PublicKey.Equal(result.Keys[0].Key))
	assert.True(t, h.holder.PublicKey.Equal(attestation.AttestedKeys[0].Key))
	assert.Equal(t, []string{"iso_18045_moderate"}, attestation.KeyStorage)
	assert.Equal(t, []string{"iso_18045_moderate"}, attestation.UserAuthentication)
	assert.Equal(t, h.pki.leaf, attestation.Chain[0])
	assert.Equal(t, h.pki.root, attestation.Chain[len(attestation.Chain)-1])
	assert.Equal(t, h.clock.now.Add(time.Hour), attestation.ExpiresAt)
	assert.Equal(t, h.clock.now, attestation.IssuedAt)
	assert.Equal(t, "https://wallet-provider.example.com", attestation.Claims["iss"])
	assert.Equal(t, []x5c.AnchorRequest{{Purpose: x5c.PurposeKeyAttestation, CredentialType: "urn:pid"}}, h.pki.requests)
}

func TestKeyAttestation_Rejects(t *testing.T) {
	h := newTestKeyAttestationHarness(t)

	otherRootKey, otherRoot := newTestAttesterCertificate(t, "Other Root", nil, nil)
	otherLeafKey, otherLeaf := newTestAttesterCertificate(t, "Other Leaf", otherRoot, otherRootKey)
	selfSignedKey, selfSigned := newTestAttesterCertificate(t, "Self Signed", nil, nil)
	keyP384 := newTestProofKey(t, elliptic.P384())
	forger := newTestProofKey(t, elliptic.P256())

	weak, err := rsa.GenerateKey(rand.Reader, 1024)

	require.NoError(t, err)

	testCases := []struct {
		name    string
		key     any
		header  func(header map[string]any)
		claims  func(claims map[string]any)
		setup   func(config *oauth2.CredentialKeyAttestationConfig)
		jwtOnly bool
		cause   error
		hint    string
	}{
		{
			name:   "ShouldFailWithoutType",
			header: func(header map[string]any) { delete(header, "typ") },
			cause:  x5c.ErrType,
		},
		{
			name:   "ShouldFailWithTypeJWT",
			header: func(header map[string]any) { header["typ"] = "JWT" },
			cause:  x5c.ErrType,
		},
		{
			name:   "ShouldFailWithHS256",
			key:    []byte(strings.Repeat("k", 32)),
			header: func(header map[string]any) { header["alg"] = "HS256" },
			cause:  x5c.ErrAlgorithm,
		},
		{
			name:   "ShouldFailWithAnAlgorithmOutsideTheProofType",
			key:    keyP384,
			header: func(header map[string]any) { header["alg"] = "ES384" },
			cause:  x5c.ErrAlgorithm,
		},
		{
			name:   "ShouldFailWithoutCertificateChainOrResolver",
			header: func(header map[string]any) { delete(header, "x5c") },
			cause:  x5c.ErrMissingChain,
		},
		{
			name:   "ShouldFailWithTheAnchorInTheChain",
			header: func(header map[string]any) { header["x5c"] = testX5C(h.pki.leaf, h.pki.root) },
			cause:  x5c.ErrAnchorInChain,
		},
		{
			name:   "ShouldFailWithASelfSignedSigner",
			key:    selfSignedKey,
			header: func(header map[string]any) { header["x5c"] = testX5C(selfSigned) },
			cause:  x5c.ErrSelfSignedLeaf,
		},
		{
			name:   "ShouldFailWithAnUntrustedAnchor",
			key:    otherLeafKey,
			header: func(header map[string]any) { header["x5c"] = testX5C(otherLeaf) },
			cause:  x5c.ErrChainInvalid,
		},
		{
			name:  "ShouldFailWithAForgedSignature",
			key:   forger,
			cause: x5c.ErrSignature,
		},
		{
			name:   "ShouldFailWithoutIssuedAt",
			claims: func(claims map[string]any) { delete(claims, "iat") },
			hint:   "'iat'",
		},
		{
			name:   "ShouldFailWithAStringIssuedAt",
			claims: func(claims map[string]any) { claims["iat"] = "1798761600" },
			hint:   "'iat'",
		},
		{
			name:    "ShouldFailWithoutExpirationForTheJWTProofType",
			claims:  func(claims map[string]any) { delete(claims, "exp") },
			jwtOnly: true,
			hint:    "'exp'",
		},
		{
			name:   "ShouldFailWithExpirationAtTheClockLessTheSkew",
			claims: func(claims map[string]any) { claims["exp"] = h.clock.now.Add(-10 * time.Second).Unix() },
			hint:   "expired",
		},
		{
			name:   "ShouldFailWithoutAttestedKeys",
			claims: func(claims map[string]any) { delete(claims, "attested_keys") },
			hint:   "'attested_keys'",
		},
		{
			name:   "ShouldFailWithEmptyAttestedKeys",
			claims: func(claims map[string]any) { claims["attested_keys"] = []any{} },
			hint:   "'attested_keys'",
		},
		{
			name:   "ShouldFailWithAStringAttestedKey",
			claims: func(claims map[string]any) { claims["attested_keys"] = []any{"key"} },
			hint:   "'attested_keys'",
		},
		{
			name:   "ShouldFailWithAPrivateAttestedKey",
			claims: func(claims map[string]any) { claims["attested_keys"] = []any{&jose.JSONWebKey{Key: h.holder}} },
			hint:   "valid public keys",
		},
		{
			name:   "ShouldFailWithAWeakRSAAttestedKey",
			claims: func(claims map[string]any) { claims["attested_keys"] = []any{&jose.JSONWebKey{Key: &weak.PublicKey}} },
			hint:   "1024 bit RSA key",
		},
		{
			name:   "ShouldFailWithEmptyKeyStorage",
			claims: func(claims map[string]any) { claims["key_storage"] = []any{} },
			hint:   "'key_storage'",
		},
		{
			name:   "ShouldFailWithNumericKeyStorage",
			claims: func(claims map[string]any) { claims["key_storage"] = []any{1} },
			hint:   "'key_storage'",
		},
		{
			name:   "ShouldFailWithEmptyUserAuthentication",
			claims: func(claims map[string]any) { claims["user_authentication"] = []any{} },
			hint:   "'user_authentication'",
		},
		{
			name:   "ShouldFailWithoutNonce",
			claims: func(claims map[string]any) { delete(claims, "nonce") },
			hint:   "'nonce'",
		},
		{
			name:   "ShouldFailWithANumericNonce",
			claims: func(claims map[string]any) { claims["nonce"] = 1 },
			hint:   "'nonce'",
		},
		{
			name:   "ShouldFailWithARepeatedMember",
			claims: func(claims map[string]any) { claims["extra"] = json.RawMessage(`{"a":1,"a":2}`) },
			hint:   "claims could not be parsed",
		},
		{
			name: "ShouldFailWhenThePolicyRefuses",
			setup: func(config *oauth2.CredentialKeyAttestationConfig) {
				config.Policy = &testKeyAttestationPolicy{err: errors.New("refused")}
			},
			hint: "refused by policy",
		},
		{
			name: "ShouldFailWhenTheRevocationCheckFails",
			setup: func(config *oauth2.CredentialKeyAttestationConfig) {
				config.Revocation = &testRevocationChecker{err: errors.New("revoked")}
			},
			cause: x5c.ErrRevoked,
		},
	}

	for _, conveyance := range []string{oauth2.CredentialProofTypeJWT, oauth2.CredentialProofTypeAttestation} {
		for _, tc := range testCases {
			if tc.jwtOnly && conveyance != oauth2.CredentialProofTypeJWT {
				continue
			}

			t.Run(conveyance+"/"+tc.name, func(t *testing.T) {
				settings := *h.config.CredentialIssuer.KeyAttestations

				defer func() { *h.config.CredentialIssuer.KeyAttestations = settings }()

				if tc.setup != nil {
					tc.setup(h.config.CredentialIssuer.KeyAttestations)
				}

				key := tc.key
				if key == nil {
					key = h.pki.leafKey
				}

				token := h.attestationWith(key, tc.header, h.claims(tc.claims))

				result, err := h.validate(conveyance, token)

				assert.Nil(t, result)
				assert.ErrorIs(t, err, oauth2.ErrInvalidProof)

				if tc.cause != nil {
					assert.ErrorIs(t, err, tc.cause)
				}

				if tc.hint != "" {
					assert.Contains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), tc.hint)
				}
			})
		}
	}
}

func TestKeyAttestation_TypedNilHooks(t *testing.T) {
	h := newTestKeyAttestationHarness(t)

	h.config.CredentialIssuer.KeyAttestations.Resolver = (*testKeyAttestationResolver)(nil)
	h.config.CredentialIssuer.KeyAttestations.Policy = (*testKeyAttestationPolicy)(nil)

	result, err := h.validate(oauth2.CredentialProofTypeJWT, h.attestation(h.claims(nil)))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.Len(t, result.Attestations, 1)

	result, err = h.validate(oauth2.CredentialProofTypeJWT, h.attestationWith(h.pki.leafKey, func(header map[string]any) { delete(header, "x5c") }, h.claims(nil)))

	assert.Nil(t, result)
	assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
	assert.ErrorIs(t, err, x5c.ErrMissingChain)
}

func TestKeyAttestation_AnchorProviderFailure(t *testing.T) {
	for _, conveyance := range []string{oauth2.CredentialProofTypeJWT, oauth2.CredentialProofTypeAttestation} {
		t.Run(conveyance, func(t *testing.T) {
			h := newTestKeyAttestationHarness(t)
			h.pki.err = errors.New("anchor provider unavailable")

			result, err := h.validate(conveyance, h.attestation(h.claims(nil)))

			assert.Nil(t, result)
			assert.ErrorIs(t, err, oauth2.ErrServerError)
			assert.ErrorIs(t, err, x5c.ErrAnchorProvider)
			assert.NotErrorIs(t, err, oauth2.ErrInvalidProof)
		})
	}
}

func TestKeyAttestation_Nonce(t *testing.T) {
	for _, conveyance := range []string{oauth2.CredentialProofTypeJWT, oauth2.CredentialProofTypeAttestation} {
		t.Run(conveyance, func(t *testing.T) {
			h := newTestKeyAttestationHarness(t)

			token := h.attestation(h.claims(func(claims map[string]any) { claims["nonce"] = tamperTestNonce(t, h.nonce) }))

			result, err := h.validate(conveyance, token)

			assert.Nil(t, result)
			assert.ErrorIs(t, err, oauth2.ErrInvalidNonce)
		})
	}
}

func TestKeyAttestation_ExpOptional(t *testing.T) {
	h := newTestKeyAttestationHarness(t)

	result, err := h.validate(oauth2.CredentialProofTypeAttestation, h.attestation(h.claims(func(claims map[string]any) { delete(claims, "exp") })))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.Len(t, result.Attestations, 1)

	skewed, errSkewed := h.validate(oauth2.CredentialProofTypeAttestation, h.attestation(h.claims(func(claims map[string]any) { claims["exp"] = h.clock.now.Add(-9 * time.Second).Unix() })))

	expired, errExpired := h.validate(oauth2.CredentialProofTypeAttestation, h.attestation(h.claims(func(claims map[string]any) { claims["exp"] = h.clock.now.Add(-10 * time.Second).Unix() })))

	assert.True(t, result.Attestations[0].ExpiresAt.IsZero())
	assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(errSkewed))
	assert.NotNil(t, skewed)
	assert.Nil(t, expired)
	assert.ErrorIs(t, errExpired, oauth2.ErrInvalidProof)
}

func TestKeyAttestation_Required(t *testing.T) {
	testCases := []struct {
		name        string
		requirement *oauth2.KeyAttestationRequirement
		claims      func(claims map[string]any)
		conveyance  string
		plain       bool
		err         error
	}{
		{
			name:        "ShouldFailWithoutAnAcceptedKeyStorage",
			requirement: &oauth2.KeyAttestationRequirement{KeyStorage: []string{"iso_18045_high"}},
			conveyance:  oauth2.CredentialProofTypeAttestation,
			err:         oauth2.ErrInvalidProof,
		},
		{
			name:        "ShouldPassWithAnAcceptedKeyStorage",
			requirement: &oauth2.KeyAttestationRequirement{KeyStorage: []string{"iso_18045_high"}},
			claims: func(claims map[string]any) {
				claims["key_storage"] = []any{"iso_18045_moderate", "iso_18045_high"}
			},
			conveyance: oauth2.CredentialProofTypeAttestation,
		},
		{
			name:        "ShouldFailWithoutUserAuthentication",
			requirement: &oauth2.KeyAttestationRequirement{UserAuthentication: []string{"iso_18045_moderate"}},
			claims:      func(claims map[string]any) { delete(claims, "user_authentication") },
			conveyance:  oauth2.CredentialProofTypeJWT,
			err:         oauth2.ErrInvalidProof,
		},
		{
			name:        "ShouldPassAnyAttestationWithAnEmptyRequirement",
			requirement: &oauth2.KeyAttestationRequirement{},
			claims: func(claims map[string]any) {
				delete(claims, "key_storage")
				delete(claims, "user_authentication")
			},
			conveyance: oauth2.CredentialProofTypeJWT,
		},
		{
			name:        "ShouldFailWithAJWTProofWithoutAKeyAttestation",
			requirement: &oauth2.KeyAttestationRequirement{},
			conveyance:  oauth2.CredentialProofTypeJWT,
			plain:       true,
			err:         oauth2.ErrInvalidProof,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestKeyAttestationHarness(t)
			h.configuration().KeyAttestationsRequired = tc.requirement

			var (
				result *oauth2.CredentialProofResult
				err    error
			)

			if tc.plain {
				result, err = h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), jwtProofs(h.proof(h.holder, "", nil)))
			} else {
				result, err = h.validate(tc.conveyance, h.attestation(h.claims(tc.claims)))
			}

			if tc.err != nil {
				assert.Nil(t, result)
				assert.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Len(t, result.Keys, 1)
			assert.NotNil(t, result.Attestations[0])
		})
	}
}

func TestKeyAttestation_Status(t *testing.T) {
	reference := map[string]any{"status_list": map[string]any{"idx": 9, "uri": testKeyAttestationStatusURI}}

	testCases := []struct {
		name            string
		checker         *testStatusChecker
		status          map[string]any
		allowUnchecked  bool
		allowUnresolved bool
		forged          bool
		calls           int
		fails           bool
		serverError     bool
	}{
		{name: "ShouldPassValid", checker: &testStatusChecker{}, status: reference, calls: 1},
		{name: "ShouldFailInvalid", checker: &testStatusChecker{status: 0x01}, status: reference, calls: 1, fails: true},
		{name: "ShouldFailSuspended", checker: &testStatusChecker{status: 0x02}, status: reference, calls: 1, fails: true},
		{name: "ShouldFailUnchecked", status: reference, fails: true},
		{name: "ShouldPassUncheckedWithOptIn", status: reference, allowUnchecked: true},
		{name: "ShouldFailUnresolved", checker: &testStatusChecker{err: errors.New("status provider unavailable")}, status: reference, calls: 1, fails: true},
		{name: "ShouldFailFetchAsServerError", checker: &testStatusChecker{err: fmt.Errorf("%w: status provider timed out", statuslist.ErrFetch)}, status: reference, calls: 1, fails: true, serverError: true},
		{name: "ShouldPassUnresolvedWithOptIn", checker: &testStatusChecker{err: errors.New("status provider unavailable")}, status: reference, allowUnresolved: true, calls: 1},
		{name: "ShouldFailOutOfBoundsWithOptIn", checker: &testStatusChecker{err: statuslist.ErrIndexOutOfBounds}, status: reference, allowUnchecked: true, allowUnresolved: true, calls: 1, fails: true},
		{name: "ShouldFailInvalidReferenceWithOptIn", checker: &testStatusChecker{}, status: map[string]any{"status_list": map[string]any{"idx": -1, "uri": testKeyAttestationStatusURI}}, allowUnchecked: true, allowUnresolved: true, fails: true},
		{name: "ShouldIgnoreStatusWithoutStatusList", checker: &testStatusChecker{status: 0x01}, status: map[string]any{"other": map[string]any{"idx": 9}}},
		{name: "ShouldNotCheckForged", checker: &testStatusChecker{}, status: reference, forged: true, fails: true},
	}

	for _, conveyance := range []string{oauth2.CredentialProofTypeJWT, oauth2.CredentialProofTypeAttestation} {
		for _, tc := range testCases {
			t.Run(conveyance+"/"+tc.name, func(t *testing.T) {
				h := newTestKeyAttestationHarness(t)

				var checker *testStatusChecker

				if tc.checker != nil {
					checker = &testStatusChecker{status: tc.checker.status, err: tc.checker.err}
					h.config.CredentialIssuer.KeyAttestations.Status = checker
				}

				h.config.CredentialIssuer.KeyAttestations.AllowUncheckedStatus = tc.allowUnchecked
				h.config.CredentialIssuer.KeyAttestations.AllowUnresolvedStatus = tc.allowUnresolved

				key := h.pki.leafKey
				if tc.forged {
					key = newTestProofKey(t, elliptic.P256())
				}

				token := h.attestationWith(key, nil, h.claims(func(claims map[string]any) { claims["status"] = tc.status }))

				result, err := h.validate(conveyance, token)

				if checker != nil {
					require.Len(t, checker.references, tc.calls)

					if tc.calls != 0 {
						assert.Equal(t, &statuslist.Reference{URI: testKeyAttestationStatusURI, Index: 9}, checker.references[0])
					}
				}

				if tc.serverError {
					assert.Nil(t, result)
					assert.ErrorIs(t, err, oauth2.ErrServerError)
					assert.ErrorIs(t, err, statuslist.ErrFetch)
					assert.NotContains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), testKeyAttestationStatusURI)

					return
				}

				if tc.fails {
					assert.Nil(t, result)
					assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
					assert.NotContains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), testKeyAttestationStatusURI)

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				require.Len(t, result.Attestations, 1)
				assert.Len(t, result.Attestations[0].Status, len(tc.status))
			})
		}
	}
}

type testKeyAttestationHarness struct {
	t        *testing.T
	clock    *testClock
	config   *oauth2.Config
	strategy *DefaultStrategy
	pki      *testAttesterPKI
	client   oauth2.Client
	holder   *ecdsa.PrivateKey
	nonce    string
}

type testAttesterPKI struct {
	root     *x509.Certificate
	rootKey  crypto.Signer
	leaf     *x509.Certificate
	leafKey  crypto.Signer
	anchors  []*x509.Certificate
	err      error
	requests []x5c.AnchorRequest
}

func (p *testAttesterPKI) GetTrustAnchors(_ context.Context, request *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	p.requests = append(p.requests, *request)

	return p.anchors, p.err
}

type testKeyAttestationPolicy struct {
	err error
}

func (p *testKeyAttestationPolicy) CheckKeyAttestation(_ context.Context, _ oauth2.Client, _ *oauth2.CredentialConfiguration, _ *oauth2.KeyAttestation) error {
	return p.err
}

type testKeyAttestationResolver struct {
	key any
}

func (r *testKeyAttestationResolver) ResolveKeyAttestationKey(_ context.Context, _ oauth2.Client, _, _ map[string]any) (any, error) {
	return r.key, nil
}

type testStatusChecker struct {
	status     uint8
	err        error
	references []*statuslist.Reference
}

func (c *testStatusChecker) CheckStatus(_ context.Context, reference *statuslist.Reference) (uint8, error) {
	c.references = append(c.references, reference)

	return c.status, c.err
}

type testRevocationChecker struct {
	err error
}

func (c *testRevocationChecker) CheckRevocation(_ context.Context, _ []*x509.Certificate) error {
	return c.err
}

func newTestKeyAttestationHarness(t *testing.T) *testKeyAttestationHarness {
	t.Helper()

	clock := &testClock{now: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)}
	pki := newTestAttesterPKI(t)

	config := newTestProofConfig(clock)
	config.CredentialIssuer.KeyAttestations = &oauth2.CredentialKeyAttestationConfig{Anchors: pki}
	config.CredentialIssuer.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}

	strategy := &DefaultStrategy{Config: config}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	return &testKeyAttestationHarness{
		t:        t,
		clock:    clock,
		config:   config,
		strategy: strategy,
		pki:      pki,
		client:   &oauth2.DefaultClient{ID: "wallet"},
		holder:   newTestProofKey(t, elliptic.P256()),
		nonce:    nonce,
	}
}

func (h *testKeyAttestationHarness) configuration() *oauth2.CredentialConfiguration {
	return h.config.CredentialIssuer.Configurations[0]
}

func (h *testKeyAttestationHarness) claims(mutate func(claims map[string]any)) map[string]any {
	claims := map[string]any{
		"iss":                 "https://wallet-provider.example.com",
		"iat":                 h.clock.now.Unix(),
		"exp":                 h.clock.now.Add(time.Hour).Unix(),
		"key_storage":         []any{"iso_18045_moderate"},
		"user_authentication": []any{"iso_18045_moderate"},
		"attested_keys":       []any{publicTestJWK(h.holder)},
		"nonce":               h.nonce,
	}

	if mutate != nil {
		mutate(claims)
	}

	return claims
}

func (h *testKeyAttestationHarness) attestation(claims map[string]any) string {
	return h.attestationWith(h.pki.leafKey, nil, claims)
}

func (h *testKeyAttestationHarness) attestationWith(key any, mutate func(header map[string]any), claims map[string]any) string {
	header := map[string]any{"typ": jwt.JSONWebTokenTypeKeyAttestation, "alg": "ES256", "x5c": testX5C(h.pki.leaf)}

	if mutate != nil {
		mutate(header)
	}

	return mintTestJWS(h.t, key, header, claims)
}

func (h *testKeyAttestationHarness) proof(key *ecdsa.PrivateKey, attestation string, headers map[string]any) string {
	all := map[string]any{}

	if attestation != "" {
		all["key_attestation"] = attestation
	}

	for name, value := range headers {
		all[name] = value
	}

	return mintTestProof(h.t, jose.ES256, key, publicTestJWK(key), all, map[string]any{"aud": h.config.Issuer, "iat": h.clock.now.Unix(), "nonce": h.nonce})
}

func (h *testKeyAttestationHarness) validate(conveyance, token string) (*oauth2.CredentialProofResult, error) {
	if conveyance == oauth2.CredentialProofTypeJWT {
		return h.strategy.ValidateCredentialProofs(h.t.Context(), h.client, h.configuration(), jwtProofs(h.proof(h.holder, token, nil)))
	}

	return h.strategy.ValidateCredentialProofs(h.t.Context(), h.client, h.configuration(), &oauth2.CredentialProofs{Type: oauth2.CredentialProofTypeAttestation, Values: []string{token}})
}

func newTestAttesterPKI(t *testing.T) *testAttesterPKI {
	t.Helper()

	rootKey, root := newTestAttesterCertificate(t, "Attester Root", nil, nil)
	leafKey, leaf := newTestAttesterCertificate(t, "Attester", root, rootKey)

	return &testAttesterPKI{root: root, rootKey: rootKey, leaf: leaf, leafKey: leafKey, anchors: []*x509.Certificate{root}}
}

func newTestAttesterCertificate(t *testing.T, name string, parent *x509.Certificate, parentKey crypto.Signer) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key := newTestProofKey(t, elliptic.P256())

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))

	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  parent == nil,
	}

	if parent == nil {
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = template, key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)

	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)

	require.NoError(t, err)

	return key, certificate
}

func testX5C(certificates ...*x509.Certificate) []string {
	values := make([]string, len(certificates))

	for i, certificate := range certificates {
		values[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return values
}

func mintTestJWS(t *testing.T, key any, header, claims map[string]any) string {
	t.Helper()

	rawHeader, err := json.Marshal(header)

	require.NoError(t, err)

	payload, err := json.Marshal(claims)

	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(rawHeader) + "." + base64.RawURLEncoding.EncodeToString(payload)

	var signature []byte

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		var digest []byte

		if k.Curve == elliptic.P384() {
			sum := sha512.Sum384([]byte(input))
			digest = sum[:]
		} else {
			sum := sha256.Sum256([]byte(input))
			digest = sum[:]
		}

		r, s, err := ecdsa.Sign(rand.Reader, k, digest)

		require.NoError(t, err)

		size := (k.Curve.Params().BitSize + 7) / 8
		signature = make([]byte, 2*size)
		r.FillBytes(signature[:size])
		s.FillBytes(signature[size:])
	case []byte:
		mac := hmac.New(sha256.New, k)
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	default:
		require.FailNow(t, "unsupported test key")
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}
