// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialStatusConfig enables library-managed Status Lists: each credential whose CredentialDataset sets StatusID
// is given a unique, randomly drawn index in an open list, and its 'status' claim references it. The application keeps
// the signing key and decides when a status changes with SetCredentialStatus. The store must implement
// CredentialStatusStorage.
//
// Lists are never deleted by the library; retiring a list once every credential it references has expired is the
// application's (Token Status List Section 13.1). CORS on the Status List endpoint (Section 8.1) and compression of
// its responses with Content-Encoding (Section 8.2) are the application's, such as in middleware.
//
// The "Defaults to" values are applied by *Config only; a custom CredentialIssuerConfigProvider must set every field.
//
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.2
type CredentialStatusConfig struct {
	// Endpoint is the base 'https' URL of the Status List endpoint; the list identifier is appended as a path segment.
	// Required.
	Endpoint string

	// AggregationEndpoint is the Status List Aggregation endpoint, published as 'status_list_aggregation_endpoint'
	// and in the 'aggregation_uri' of each Status List Token. Empty disables it. Section 9.
	AggregationEndpoint string

	// Keys provides the key and certificate chain each Status List Token is signed with. Required.
	Keys statuslist.KeyProvider

	// Bits is the number of bits of each status: 1, 2, 4 or 8. Defaults to 1. Section 4.1.
	Bits int

	// Size is the number of entries of a new list, a whole number of bytes at Bits. Defaults to 131072. Section 13.4.
	Size uint64

	// FillPercent is the share of entries after which a list takes no more, from 1 to 100. Defaults to 50. A value
	// near 100 makes the remaining indexes of a list predictable, which weakens the unpredictable index HAIP 1.0
	// Section 6.1 requires, and makes each draw more likely to hit a taken index, which slows issuance.
	FillPercent int

	// TokenLifespan is the time between the 'iat' and 'exp' of a Status List Token. Defaults to 24 hours.
	TokenLifespan time.Duration

	// TokenTTL is the 'ttl' of a Status List Token in whole seconds, less than TokenLifespan. Defaults to 1 hour.
	// Section 5.1.
	TokenTTL time.Duration

	// Cache reuses a signed Status List Token while its list is unchanged, the token is younger than TokenTTL and it
	// has not expired. Section 13.7. Nil signs a token for every request; NewCredentialStatusTokenCache is recommended in production. Entries are
	// keyed on the list URI and version only, so a change of the signing key, its chain or TokenLifespan shows in
	// served tokens after up to TokenTTL.
	// DEFAULT MISS ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. Without a cache every unauthenticated
	// request signs a Status List Token. NewCredentialStatusTokenCache meets this.
	Cache *CredentialStatusTokenCache
}

// CredentialStatusTokenCache holds signed Status List Tokens in process. Create it with
// NewCredentialStatusTokenCache; the zero value is not usable.
type CredentialStatusTokenCache struct {
	mutex  sync.Mutex
	tokens map[string]credentialStatusCachedToken
}

type credentialStatusCachedToken struct {
	version   uint64
	issuedAt  time.Time
	expiresAt time.Time
	compact   string
}

// NewCredentialStatusTokenCache returns an empty *CredentialStatusTokenCache.
func NewCredentialStatusTokenCache() (cache *CredentialStatusTokenCache) {
	return &CredentialStatusTokenCache{tokens: map[string]credentialStatusCachedToken{}}
}

// get returns the token of uri signed for version when it was issued less than ttl before now and has not expired.
func (c *CredentialStatusTokenCache) get(uri string, version uint64, now time.Time, ttl time.Duration) (compact string, ok bool) {
	if c == nil {
		return "", false
	}

	// ASVS v5.0.0-15.4.1: Objects shared between goroutines must be accessed safely. The cache is read under its lock.
	c.mutex.Lock()
	defer c.mutex.Unlock()

	token, ok := c.tokens[uri]
	// ASVS v5.0.0-9.2.1: A token must only be used in its time span. A cached token which is stale or expired is not
	// served.
	if !ok || token.version != version || now.Before(token.issuedAt) || !now.Before(token.issuedAt.Add(ttl)) ||
		!now.Before(token.expiresAt) {
		return "", false
	}

	return token.compact, true
}

// put records the token of uri unless one for a later version is held.
func (c *CredentialStatusTokenCache) put(uri string, version uint64, issuedAt, expiresAt time.Time, compact string) {
	if c == nil {
		return
	}

	// ASVS v5.0.0-15.4.1: Objects shared between goroutines must be accessed safely. The cache is written under its
	// lock.
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if c.tokens == nil {
		return
	}

	// ASVS v5.0.0-15.4.2: Check and use must be one atomic operation. An older version of the list never replaces a
	// newer one, so a revocation is not undone.
	if token, ok := c.tokens[uri]; ok && token.version > version {
		return
	}

	c.tokens[uri] = credentialStatusCachedToken{version: version, issuedAt: issuedAt, expiresAt: expiresAt, compact: compact}
}

// SetCredentialStatus writes status to every Status List entry of statusID. An unknown statusID is ErrNotFound, and a
// status which does not fit the bits of a list is ErrCredentialStatusValue. The next Status List Token of each list
// carries the change.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-7
func (f *Fosite) SetCredentialStatus(ctx context.Context, statusID string, status uint8) (err error) {
	var storage CredentialStatusStorage

	if storage, err = f.credentialStatusEnabled(ctx); err != nil {
		return err
	}

	return storage.SetCredentialStatus(ctx, statusID, status, GetClock(ctx, f.Config).NowUTC())
}

// GetCredentialStatus returns every Status List entry of statusID. An unknown statusID is ErrNotFound.
func (f *Fosite) GetCredentialStatus(ctx context.Context, statusID string) (entries []*CredentialStatusEntry, err error) {
	var storage CredentialStatusStorage

	if storage, err = f.credentialStatusEnabled(ctx); err != nil {
		return nil, err
	}

	return storage.GetCredentialStatus(ctx, statusID)
}

// credentialStatus returns the validated status configuration and its storage, or a nil configuration when status
// lists are not configured. Only the issuer identifier and the status configuration are validated.
func (f *Fosite) credentialStatus(ctx context.Context) (status *CredentialStatusConfig, storage CredentialStatusStorage, err error) {
	var config *CredentialIssuerConfig

	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	if config == nil || config.Status == nil {
		return nil, nil, nil
	}

	// Status serving outlives issuance, so the credential configurations are not required. Token Status List Section
	// 13.1.
	// ASVS v5.0.0-12.2.1: External services must use TLS. The status list URI is built from an https issuer only.
	if issuer := f.Config.GetIssuer(ctx); !isCredentialIssuerURL(issuer, false) {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebugf("The Credential Issuer identifier '%s' must be an absolute 'https' URL without a query or fragment component.", issuer))
	}

	if err = validateCredentialIssuerStatus(config); err != nil {
		return nil, nil, err
	}

	var ok bool

	if storage, ok = f.Store.(CredentialStatusStorage); !ok {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement oauth2.CredentialStatusStorage."))
	}

	return config.Status, storage, nil
}

// credentialStatusEnabled returns the status storage, or a server error when status lists are not configured.
func (f *Fosite) credentialStatusEnabled(ctx context.Context) (storage CredentialStatusStorage, err error) {
	var status *CredentialStatusConfig

	if status, storage, err = f.credentialStatus(ctx); err != nil {
		return nil, err
	}

	if status == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no status list configuration."))
	}

	return storage, nil
}

// credentialStatusStorage checks every dataset before any index is allocated, and returns the status storage when a
// dataset sets StatusID.
func (f *Fosite) credentialStatusStorage(config *CredentialIssuerConfig, datasets []*CredentialDataset) (storage CredentialStatusStorage, err error) {
	for i, dataset := range datasets {
		if dataset.StatusID == "" {
			continue
		}

		// ASVS v5.0.0-2.2.3: Combined values must be consistent. The data can not have a status when the library
		// assigns it.
		if _, ok := dataset.Claims[sdjwtvc.ClaimStatus]; ok {
			return nil, errorsx.WithStack(ErrServerError.WithDebugf("The credential dataset at index %d sets both a status identifier and a 'status' claim.", i))
		}

		if config.Status == nil {
			return nil, errorsx.WithStack(ErrServerError.WithDebugf("The credential dataset at index %d sets a status identifier but the Credential Issuer has no status list configuration.", i))
		}

		if storage == nil {
			var ok bool

			if storage, ok = f.Store.(CredentialStatusStorage); !ok {
				return nil, errorsx.WithStack(ErrServerError.WithDebug("The storage does not implement oauth2.CredentialStatusStorage."))
			}
		}
	}

	return storage, nil
}

// allocateCredentialStatus reserves a random free index for statusID in an open list, creating a list when none is
// open, and returns its reference. A list whose draws are exhausted is skipped for the rest of the allocation. A
// reservation whose credential then fails to be issued stays allocated as VALID, which an unused index is
// indistinguishable from.
//
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.3
func (f *Fosite) allocateCredentialStatus(ctx context.Context, status *CredentialStatusConfig, storage CredentialStatusStorage, statusID string) (reference *statuslist.Reference, err error) {
	now := GetClock(ctx, f.Config).NowUTC()
	exhausted := map[string]struct{}{}

	// ASVS v5.0.0-15.2.2: Costly work must be bounded. The attempts to find a list are limited.
	for range credentialStatusMaxListAttempts {
		var list *CredentialStatusList

		if list, err = openCredentialStatusList(ctx, status, storage, exhausted, now); err != nil {
			if errors.Is(err, ErrCredentialStatusListConflict) {
				continue
			}

			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The status list could not be opened."))
		}

		var index uint64

		index, err = allocateCredentialStatusIndex(ctx, storage, list, statusID, status.FillPercent, now)

		switch {
		case err == nil:
			return &statuslist.Reference{URI: credentialStatusListURI(status.Endpoint, list.ID), Index: index}, nil
		case errors.Is(err, errCredentialStatusDrawsExhausted):
			exhausted[list.ID] = struct{}{}
		case errors.Is(err, ErrCredentialStatusListClosed), errors.Is(err, ErrCredentialStatusListConflict), errors.Is(err, ErrNotFound):
			continue
		default:
			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The status list index could not be allocated."))
		}
	}

	return nil, errorsx.WithStack(ErrServerError.WithDebug("No status list took the entry."))
}

// openCredentialStatusList returns the oldest open list of the configured bits which is not exhausted, or creates one.
func openCredentialStatusList(ctx context.Context, status *CredentialStatusConfig, storage CredentialStatusStorage, exhausted map[string]struct{}, now time.Time) (list *CredentialStatusList, err error) {
	var lists []*CredentialStatusList

	if lists, err = storage.GetOpenCredentialStatusLists(ctx, status.Bits); err != nil {
		return nil, err
	}

	for _, open := range lists {
		if _, ok := exhausted[open.ID]; !ok {
			return open, nil
		}
	}

	id := make([]byte, credentialStatusListIDBytes)

	// ASVS v5.0.0-11.5.1: A value which must not be guessed needs at least 128 random bits. The list identifier has
	// 128.
	if _, err = rand.Read(id); err != nil {
		return nil, err
	}

	var values *statuslist.List

	// Token Status List Section 13.3.
	if values, err = statuslist.NewList(status.Bits, status.Size); err != nil {
		return nil, err
	}

	list = &CredentialStatusList{
		ID:        base64.RawURLEncoding.EncodeToString(id),
		Bits:      status.Bits,
		Size:      status.Size,
		Entries:   values.Bytes(),
		Allocated: make([]byte, (status.Size+7)/8),
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err = storage.CreateCredentialStatusList(ctx, list); err != nil {
		return nil, err
	}

	return list, nil
}

// allocateCredentialStatusIndex draws indexes over the size of the list until one is free, at most
// credentialStatusMaxDraws times. The fill limit is computed from the list's own size.
//
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1
func allocateCredentialStatusIndex(ctx context.Context, storage CredentialStatusStorage, list *CredentialStatusList, statusID string, fillPercent int, now time.Time) (index uint64, err error) {
	limit := max(list.Size*uint64(fillPercent)/100, 1) //nolint:gosec // G115: the fill percentage is validated between 1 and 100.
	bound := new(big.Int).SetUint64(list.Size)

	// ASVS v5.0.0-15.2.2: Costly work must be bounded. The attempts to find a free index are limited.
	for range credentialStatusMaxDraws {
		var drawn *big.Int

		if drawn, err = rand.Int(rand.Reader, bound); err != nil {
			return 0, err
		}

		index = drawn.Uint64()

		// ASVS v5.0.0-15.4.2, v5.0.0-2.3.4: Check and use must be one atomic operation. The storage takes the index or
		// reports that it is taken, so none is used twice.
		if err = storage.AllocateCredentialStatus(ctx, list.ID, index, statusID, limit, now); !errors.Is(err, ErrCredentialStatusIndexTaken) {
			return index, err
		}
	}

	return 0, errCredentialStatusDrawsExhausted
}

// credentialStatusListURI returns the URI of a list, its identifier appended to the endpoint as a path segment.
func credentialStatusListURI(endpoint, id string) string {
	return strings.TrimSuffix(endpoint, "/") + "/" + id
}
