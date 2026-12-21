// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestIssueCredentials_Status(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			credentials := h.issue(1)
			require.Len(t, credentials, 1)

			reference := statusTestReference(t, credentials[0])

			entries, err := h.provider.GetCredentialStatus(h.ctx, "cred-1")
			require.NoError(t, err)
			require.Len(t, entries, 1)

			assert.Regexp(t, regexp.MustCompile(`^https://issuer\.example/statuslists/[A-Za-z0-9_-]{22}$`), reference.URI)
			assert.Less(t, reference.Index, uint64(131072))
			assert.Equal(t, statusTestEndpoint+"/"+entries[0].ListID, reference.URI)
			assert.Equal(t, reference.Index, entries[0].Index)
			assert.Equal(t, statuslist.StatusValid, entries[0].Status)
			assert.Equal(t, statusTestNow, entries[0].AllocatedAt)
		})
	}
}

func TestIssueCredentials_StatusBatch(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			credentials := h.issue(3)
			require.Len(t, credentials, 3)

			indexes := map[uint64]struct{}{}

			for _, credential := range credentials {
				indexes[statusTestReference(t, credential).Index] = struct{}{}
			}

			entries, err := h.provider.GetCredentialStatus(h.ctx, "cred-1")
			require.NoError(t, err)

			assert.Len(t, indexes, 3)
			assert.Len(t, entries, 3)
		})
	}
}

func TestIssueCredentials_StatusUnpredictable(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			indexes := make([]uint64, 256)
			seen := map[uint64]struct{}{}

			for i := range indexes {
				indexes[i] = statusTestReference(t, h.issue(1)[0]).Index
				seen[indexes[i]] = struct{}{}
			}

			consecutive := 0

			for i := 1; i < len(indexes); i++ {
				if indexes[i] == indexes[i-1]+1 {
					consecutive++
				}
			}

			assert.False(t, slices.IsSorted(indexes))
			assert.Less(t, consecutive, 4)
			assert.Len(t, seen, 256)
		})
	}
}

func TestIssueCredentials_StatusRollOver(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, func(status *CredentialStatusConfig) {
				status.Size = 16
			})

			uris := make([]string, 9)

			for i := range uris {
				uris[i] = statusTestReference(t, h.issue(1)[0]).URI
			}

			first, err := h.store.GetCredentialStatusList(h.ctx, strings.TrimPrefix(uris[0], statusTestEndpoint+"/"))
			require.NoError(t, err)

			for _, uri := range uris[1:8] {
				assert.Equal(t, uris[0], uri)
			}

			assert.NotEqual(t, uris[0], uris[8])
			assert.True(t, first.Closed)
			assert.Equal(t, uint64(8), first.Count)
		})
	}
}

func TestIssueCredentials_StatusListOwnSize(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			require.NoError(t, h.store.CreateCredentialStatusList(h.ctx, &CredentialStatusList{
				ID:        "older",
				Bits:      1,
				Size:      16,
				Entries:   make([]byte, 2),
				Allocated: make([]byte, 2),
				CreatedAt: statusTestNow.Add(-time.Hour),
				UpdatedAt: statusTestNow.Add(-time.Hour),
			}))

			references := make([]*statuslist.Reference, 9)

			for i := range references {
				references[i] = statusTestReference(t, h.issue(1)[0])
			}

			older, err := h.store.GetCredentialStatusList(h.ctx, "older")
			require.NoError(t, err)

			for _, reference := range references[:8] {
				assert.Equal(t, statusTestEndpoint+"/older", reference.URI)
				assert.Less(t, reference.Index, uint64(16))
			}

			assert.NotEqual(t, statusTestEndpoint+"/older", references[8].URI)
			assert.True(t, older.Closed)
		})
	}
}

func TestIssueCredentials_StatusErrors(t *testing.T) {
	testCases := []struct {
		name    string
		setup   func(h *statusHarness)
		created bool
	}{
		{
			name: "ShouldRefuseAStatusClaimWithAStatusID",
			setup: func(h *statusHarness) {
				h.datasets.claims = map[string]any{"status": map[string]any{"status_list": map[string]any{"idx": 1, "uri": "https://other.example/1"}}}
			},
		},
		{
			name: "ShouldRefuseAStatusIDWithoutStatus",
			setup: func(h *statusHarness) {
				h.config.CredentialIssuer.Status = nil
			},
		},
		{
			name: "ShouldRefuseAStoreWithoutStatusStorage",
			setup: func(h *statusHarness) {
				h.provider.Store = &statusTestHiddenStore{Storage: h.provider.Store}
			},
		},
		{
			name: "ShouldRefuseAStoreFailure",
			setup: func(h *statusHarness) {
				h.provider.Store = &statusTestFailingStore{Storage: h.provider.Store, CredentialStatusStorage: h.store, err: errors.New("driver failure")}
			},
			created: true,
		},
	}

	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					h := newStatusHarness(t, sc.new, nil)

					tc.setup(h)

					response, err := h.provider.NewCredentialResponse(h.ctx, h.request(1))

					ids, errIDs := h.store.GetCredentialStatusLists(h.ctx)
					require.NoError(t, errIDs)

					assert.Nil(t, response)
					assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
					assert.Equal(t, tc.created, len(ids) != 0)
				})
			}
		})
	}
}

func TestIssueCredentials_StatusDrawLimit(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			t.Run("ShouldMoveToANewListWhenTheDrawsAreExhausted", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				store := &statusTestFullStore{Storage: h.provider.Store, CredentialStatusStorage: h.store, full: 1, calls: map[string]int{}}
				h.provider.Store = store

				reference := statusTestReference(t, h.issue(1)[0])

				ids, err := h.store.GetCredentialStatusLists(h.ctx)
				require.NoError(t, err)

				first, err := h.store.GetCredentialStatusList(h.ctx, store.seen[0])
				require.NoError(t, err)

				assert.Len(t, ids, 2)
				assert.Equal(t, 32, store.calls[store.seen[0]])
				assert.NotEqual(t, statusTestEndpoint+"/"+store.seen[0], reference.URI)
				assert.False(t, first.Closed)
			})

			t.Run("ShouldMoveToAnotherOpenListBeforeCreatingOne", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				for i, id := range []string{"older", "newer"} {
					require.NoError(t, h.store.CreateCredentialStatusList(h.ctx, &CredentialStatusList{
						ID:        id,
						Bits:      1,
						Size:      131072,
						Entries:   make([]byte, 16384),
						Allocated: make([]byte, 16384),
						CreatedAt: statusTestNow.Add(time.Duration(i-2) * time.Hour),
						UpdatedAt: statusTestNow,
					}))
				}

				store := &statusTestFullStore{Storage: h.provider.Store, CredentialStatusStorage: h.store, full: 1, calls: map[string]int{}}
				h.provider.Store = store

				reference := statusTestReference(t, h.issue(1)[0])

				ids, err := h.store.GetCredentialStatusLists(h.ctx)
				require.NoError(t, err)

				assert.Equal(t, []string{"newer", "older"}, ids)
				assert.Equal(t, []string{"older"}, store.seen)
				assert.Equal(t, 32, store.calls["older"])
				assert.Equal(t, statusTestEndpoint+"/newer", reference.URI)
			})

			t.Run("ShouldRefuseWhenEveryListAttemptIsExhausted", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				store := &statusTestFullStore{Storage: h.provider.Store, CredentialStatusStorage: h.store, full: 100, calls: map[string]int{}}
				h.provider.Store = store

				response, err := h.provider.NewCredentialResponse(h.ctx, h.request(1))

				assert.Nil(t, response)
				assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
				assert.Len(t, store.seen, 8)

				for _, id := range store.seen {
					assert.Equal(t, 32, store.calls[id])
				}
			})
		})
	}
}

func TestCredentialStatus_WithoutConfigurations(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			reference := statusTestReference(t, h.issue(1)[0])

			h.config.CredentialIssuer.Configurations = nil

			require.NoError(t, h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusInvalid))

			entries, err := h.provider.GetCredentialStatus(h.ctx, "cred-1")
			require.NoError(t, err)

			assert.Equal(t, statuslist.StatusInvalid, h.statusAt(reference))
			assert.Len(t, entries, 1)
		})
	}
}

func TestIssueCredentials_StatusUnchanged(t *testing.T) {
	h := newStatusHarness(t, grantManagementAPIStores[0].new, nil)

	h.config.CredentialIssuer.Status = nil
	h.datasets.statusID = ""
	h.datasets.claims = map[string]any{"status": map[string]any{"status_list": map[string]any{"idx": 7, "uri": "https://other.example/1"}}}

	credentials := h.issue(1)
	require.Len(t, credentials, 1)

	ids, err := h.store.GetCredentialStatusLists(h.ctx)
	require.NoError(t, err)

	assert.Equal(t, &statuslist.Reference{URI: "https://other.example/1", Index: 7}, statusTestReference(t, credentials[0]))
	assert.Empty(t, ids)
}

func TestValidateCredentialIssuerConfig_Status(t *testing.T) {
	keys := &statusTestKeys{}

	testCases := []struct {
		name   string
		mutate func(status *CredentialStatusConfig)
		err    bool
	}{
		{name: "ShouldPassAValidConfiguration", mutate: func(status *CredentialStatusConfig) {}},
		{name: "ShouldPassWithoutAggregation", mutate: func(status *CredentialStatusConfig) { status.AggregationEndpoint = "" }},
		{name: "ShouldPassEightBits", mutate: func(status *CredentialStatusConfig) { status.Bits, status.Size = 8, 12 }},
		{name: "ShouldRefuseAnEmptyEndpoint", mutate: func(status *CredentialStatusConfig) { status.Endpoint = "" }, err: true},
		{name: "ShouldRefuseAnHTTPEndpoint", mutate: func(status *CredentialStatusConfig) { status.Endpoint = "http://issuer.example/statuslists" }, err: true},
		{name: "ShouldRefuseAnEndpointWithAQuery", mutate: func(status *CredentialStatusConfig) { status.Endpoint += "?a=b" }, err: true},
		{name: "ShouldRefuseAnEndpointWithAFragment", mutate: func(status *CredentialStatusConfig) { status.Endpoint += "#a" }, err: true},
		{name: "ShouldRefuseAnHTTPAggregationEndpoint", mutate: func(status *CredentialStatusConfig) { status.AggregationEndpoint = "http://issuer.example/a" }, err: true},
		{name: "ShouldRefuseNilKeys", mutate: func(status *CredentialStatusConfig) { status.Keys = nil }, err: true},
		{name: "ShouldRefuseThreeBits", mutate: func(status *CredentialStatusConfig) { status.Bits = 3 }, err: true},
		{name: "ShouldRefuseZeroFillPercent", mutate: func(status *CredentialStatusConfig) { status.FillPercent = 0 }, err: true},
		{name: "ShouldRefuseFillPercentAbove100", mutate: func(status *CredentialStatusConfig) { status.FillPercent = 101 }, err: true},
		{name: "ShouldRefuseAPartialByte", mutate: func(status *CredentialStatusConfig) { status.Size = 12 }, err: true},
		{name: "ShouldRefuseZeroSize", mutate: func(status *CredentialStatusConfig) { status.Size = 0 }, err: true},
		{name: "ShouldRefuseAListAboveTheVerifierLimit", mutate: func(status *CredentialStatusConfig) { status.Size = 8 * (statuslist.DefaultMaxListBytes + 1) }, err: true},
		{name: "ShouldRefuseATTLAboveTheLifespan", mutate: func(status *CredentialStatusConfig) { status.TokenTTL = 25 * time.Hour }, err: true},
		{name: "ShouldRefuseATTLEqualToTheLifespan", mutate: func(status *CredentialStatusConfig) { status.TokenTTL = 24 * time.Hour }, err: true},
		{name: "ShouldPassATTLBelowTheLifespan", mutate: func(status *CredentialStatusConfig) { status.TokenTTL = 24*time.Hour - time.Second }},
		{name: "ShouldRefuseAFractionalTTL", mutate: func(status *CredentialStatusConfig) { status.TokenTTL = 1500 * time.Millisecond }, err: true},
		{name: "ShouldRefuseZeroTTL", mutate: func(status *CredentialStatusConfig) { status.TokenTTL = 0 }, err: true},
		{name: "ShouldRefuseZeroLifespan", mutate: func(status *CredentialStatusConfig) { status.TokenLifespan = 0 }, err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := testCredentialIssuerConfig()
			config.Status = &CredentialStatusConfig{
				Endpoint:            statusTestEndpoint,
				AggregationEndpoint: statusTestAggregation,
				Keys:                keys,
				Bits:                1,
				Size:                131072,
				FillPercent:         50,
				TokenLifespan:       24 * time.Hour,
				TokenTTL:            time.Hour,
			}

			tc.mutate(config.Status)

			err := ValidateCredentialIssuerConfig(testCredentialIssuer, config)

			if tc.err {
				assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
			} else {
				assert.NoError(t, err)
			}
		})
	}

	t.Run("ShouldApplyTheDefaults", func(t *testing.T) {
		original := testCredentialIssuerConfig()
		original.Status = &CredentialStatusConfig{Endpoint: statusTestEndpoint, Keys: keys}

		actual := (&Config{Issuer: testCredentialIssuer, CredentialIssuer: original}).GetCredentialIssuerConfig(t.Context())

		require.NotNil(t, actual.Status)
		assert.NotSame(t, original.Status, actual.Status)
		assert.Equal(t, 0, original.Status.Bits)
		assert.Equal(t, 1, actual.Status.Bits)
		assert.Equal(t, uint64(131072), actual.Status.Size)
		assert.Equal(t, 50, actual.Status.FillPercent)
		assert.Equal(t, 24*time.Hour, actual.Status.TokenLifespan)
		assert.Equal(t, time.Hour, actual.Status.TokenTTL)
		assert.NoError(t, ValidateCredentialIssuerConfig(testCredentialIssuer, actual))
	})
}

func TestSetCredentialStatus(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			t.Run("ShouldServeTheNewStatus", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				reference := statusTestReference(t, h.issue(1)[0])

				before := h.statusAt(reference)

				require.NoError(t, h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusInvalid))

				entries, err := h.provider.GetCredentialStatus(h.ctx, "cred-1")
				require.NoError(t, err)

				assert.Equal(t, statuslist.StatusValid, before)
				assert.Equal(t, statuslist.StatusInvalid, h.statusAt(reference))
				assert.Equal(t, statuslist.StatusInvalid, entries[0].Status)
			})

			t.Run("ShouldReturnNotFoundForAnUnknownIdentifier", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				err := h.provider.SetCredentialStatus(h.ctx, "unknown", statuslist.StatusInvalid)

				_, errGet := h.provider.GetCredentialStatus(h.ctx, "unknown")

				assert.ErrorIs(t, err, ErrNotFound)
				assert.ErrorIs(t, errGet, ErrNotFound)
			})

			t.Run("ShouldRefuseAValueTooWide", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				h.issue(1)

				err := h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusSuspended)

				assert.ErrorIs(t, err, ErrCredentialStatusValue)
			})

			t.Run("ShouldRefuseWithoutStatus", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				h.config.CredentialIssuer.Status = nil

				err := h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusInvalid)

				_, errGet := h.provider.GetCredentialStatus(h.ctx, "cred-1")

				assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
				assert.Equal(t, "server_error", ErrorToRFC6749Error(errGet).ErrorField)
			})
		})
	}
}

type statusHarness struct {
	t        *testing.T
	ctx      context.Context
	provider *Fosite
	config   *Config
	store    CredentialStatusStorage
	clock    *statusTestClock
	pki      *testCredentialPKI
	keys     *statusTestKeys
	datasets *statusTestDatasets
}

func newStatusHarness(t *testing.T, stores func() (any, *storage.MemoryStore), mutate func(status *CredentialStatusConfig)) *statusHarness {
	t.Helper()

	store, memory := stores()

	clock := &statusTestClock{now: statusTestNow}
	memory.Clock = clock.Now

	pki := newStatusTestPKI(t)
	keys := &statusTestKeys{pki: pki}
	datasets := &statusTestDatasets{statusID: "cred-1"}

	status := &CredentialStatusConfig{Endpoint: statusTestEndpoint, AggregationEndpoint: statusTestAggregation, Keys: keys}

	if mutate != nil {
		mutate(status)
	}

	config := &Config{
		Issuer: statusTestIssuer,
		Clock:  clock,
		CredentialIssuer: &CredentialIssuerConfig{
			Configurations: []*CredentialConfiguration{
				{ID: "plain", Scope: "plain", VCT: "urn:example:plain"},
				{ID: "pid", Scope: "pid", VCT: testCredentialVCT, CryptographicBindingMethodsSupported: []string{CredentialBindingMethodJWK}},
			},
			BatchSize: 3,
			Keys:      pki,
			Datasets:  datasets,
			Status:    status,
		},
	}

	statusStore, ok := store.(CredentialStatusStorage)
	require.True(t, ok)

	return &statusHarness{
		t:        t,
		ctx:      t.Context(),
		provider: New(store.(Storage), config),
		config:   config,
		store:    statusStore,
		clock:    clock,
		pki:      pki,
		keys:     keys,
		datasets: datasets,
	}
}

func (h *statusHarness) request(n int) CredentialRequester {
	h.t.Helper()

	if n == 1 {
		return &CredentialRequest{Configuration: h.config.CredentialIssuer.Configurations[0]}
	}

	keys := make([]*jose.JSONWebKey, n)

	for i := range keys {
		keys[i] = &jose.JSONWebKey{Key: &newCredentialHolderKey(h.t).PublicKey}
	}

	return &CredentialRequest{Configuration: h.config.CredentialIssuer.Configurations[1], HolderKeys: keys}
}

func (h *statusHarness) issue(n int) (credentials []string) {
	h.t.Helper()

	response, err := h.provider.NewCredentialResponse(h.ctx, h.request(n))
	require.NoError(h.t, ErrorToDebugRFC6749Error(err))

	for _, item := range response.Credentials {
		credentials = append(credentials, item.Credential)
	}

	return credentials
}

func (h *statusHarness) serve(target, accept string) *httptest.ResponseRecorder {
	h.t.Helper()

	r := httptest.NewRequest(http.MethodGet, target, nil)

	if accept != "" {
		r.Header.Set("Accept", accept)
	}

	rw := httptest.NewRecorder()

	h.provider.WriteStatusListResponse(h.ctx, rw, r)

	return rw
}

func (h *statusHarness) verify(compact, uri string) *statuslist.Token {
	h.t.Helper()

	token, err := (&statuslist.Verifier{Anchors: h.pki, Clock: h.clock}).Verify(h.ctx, compact, uri)
	require.NoError(h.t, err)

	return token
}

func (h *statusHarness) statusAt(reference *statuslist.Reference) uint8 {
	h.t.Helper()

	rw := h.serve(reference.URI, "")
	require.Equal(h.t, http.StatusOK, rw.Code, rw.Body.String())

	status, err := h.verify(rw.Body.String(), reference.URI).List.Get(reference.Index)
	require.NoError(h.t, err)

	return status
}

type statusTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *statusTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *statusTestClock) NowUTC() time.Time {
	return c.Now().UTC()
}

func (c *statusTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

type statusTestKeys struct {
	pki   *testCredentialPKI
	calls atomic.Int64
}

func (k *statusTestKeys) GetStatusListSigningKey(_ context.Context, _ string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	k.calls.Add(1)

	return k.pki.leafKey, jose.ES256, []*x509.Certificate{k.pki.leaf}, nil
}

type statusTestDatasets struct {
	statusID string
	claims   map[string]any
}

func (d *statusTestDatasets) GetCredentialDataset(_ context.Context, _ CredentialRequester, _ *CredentialConfiguration, _ *jose.JSONWebKey, _ int) (*CredentialDataset, error) {
	claims := maps.Clone(d.claims)
	if claims == nil {
		claims = map[string]any{}
	}

	claims["given_name"] = "Arthur"

	return &CredentialDataset{Claims: claims, StatusID: d.statusID}, nil
}

type statusTestHiddenStore struct {
	Storage
}

type statusTestFailingStore struct {
	Storage
	CredentialStatusStorage

	err   error
	calls atomic.Int64
}

func (s *statusTestFailingStore) AllocateCredentialStatus(_ context.Context, _ string, _ uint64, _ string, _ uint64, _ time.Time) error {
	s.calls.Add(1)

	return s.err
}

type statusTestFullStore struct {
	Storage
	CredentialStatusStorage

	full  int
	seen  []string
	calls map[string]int
}

func (s *statusTestFullStore) AllocateCredentialStatus(ctx context.Context, listID string, index uint64, statusID string, limit uint64, at time.Time) error {
	if !slices.Contains(s.seen, listID) && len(s.seen) < s.full {
		s.seen = append(s.seen, listID)
	}

	if slices.Contains(s.seen, listID) {
		s.calls[listID]++

		return ErrCredentialStatusIndexTaken
	}

	return s.CredentialStatusStorage.AllocateCredentialStatus(ctx, listID, index, statusID, limit, at)
}

func newStatusTestPKI(t *testing.T) *testCredentialPKI {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	root := newStatusTestCertificate(t, rootKey, "Status Root", nil, nil)
	leaf := newStatusTestCertificate(t, leafKey, "Status Signer", root, rootKey)

	return &testCredentialPKI{root: root, rootKey: rootKey, leaf: leaf, leafKey: leafKey, alg: jose.ES256}
}

func newStatusTestCertificate(t *testing.T, key crypto.Signer, name string, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             statusTestNow.Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(72 * time.Hour),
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

	return certificate
}

func statusTestReference(t *testing.T, credential string) *statuslist.Reference {
	t.Helper()

	jws, _, _ := strings.Cut(credential, "~")

	parts := strings.Split(jws, ".")
	require.Len(t, parts, 3)

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	var claims map[string]any

	require.NoError(t, decoder.Decode(&claims))

	status, ok := claims["status"].(map[string]any)
	require.True(t, ok)

	reference, err := statuslist.ParseReference(status)
	require.NoError(t, err)
	require.NotNil(t, reference)

	return reference
}
