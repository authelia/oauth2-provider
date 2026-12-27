// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package cimd

import (
	"math"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	memberClientID              = "client_id"
	memberClientSecret          = "client_secret"
	memberClientSecretExpiresAt = "client_secret_expires_at"
	memberAuthMethodsSupported  = "token_endpoint_auth_methods_supported"
	memberJSONWebKeys           = "jwks"
	memberSuffixAlgorithm       = "_alg"
)

const (
	maxDeltaSeconds = uint64(math.MaxInt64 / time.Second)
)

const (
	// DefaultMaxBodyBytes is the default number of bytes read from a Client ID Metadata Document response.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.11
	DefaultMaxBodyBytes = 5120

	// DefaultMaxLifespan is the default upper bound on how long a Client ID Metadata Document is cached.
	DefaultMaxLifespan = 24 * time.Hour

	// DefaultLifespan is the default cache lifetime of a Client ID Metadata Document served without cache headers.
	DefaultLifespan = time.Hour

	// DefaultMaxConcurrentFetches is the default number of Client ID Metadata Document fetches in progress at once.
	DefaultMaxConcurrentFetches = 16

	// DefaultMaxConcurrentFetchesPerDomain is the default number of Client ID Metadata Document fetches in progress at
	// once from one registrable domain. Half of them, rounded down, are only for a document which is stored.
	DefaultMaxConcurrentFetchesPerDomain = 4

	// DefaultFetchTimeout is the default time a Client ID Metadata Document fetch may take.
	DefaultFetchTimeout = 5 * time.Second

	// DefaultFetchRatePerDomain is the default number of Client ID Metadata Document fetches started per second from
	// one registrable domain.
	DefaultFetchRatePerDomain = 10

	// DefaultFetchBurstPerDomain is the default number of Client ID Metadata Document fetches which may be started at
	// once from one registrable domain before DefaultFetchRatePerDomain applies. Half of them, rounded down, are only
	// for a document which is stored.
	DefaultFetchBurstPerDomain = 20

	// DefaultMaxDocumentsPerDomain is the default number of Client ID Metadata Documents stored for one registrable
	// domain.
	DefaultMaxDocumentsPerDomain = 100

	// DefaultStaleGracePeriod is the default time after its cache lifetime that a Client ID Metadata Document is still
	// served when fetching it again fails transiently.
	DefaultStaleGracePeriod = 24 * time.Hour

	pruneInterval = 5 * time.Minute
)

var fallbackScopeStrategies = []oauth2.ScopeStrategy{
	oauth2.ExactScopeStrategy,
	oauth2.HierarchicScopeStrategy,
	oauth2.WildcardScopeStrategy,
}

var (
	knownMembers = buildKnownMembers()

	secretAuthMethods = []string{
		consts.ClientAuthMethodClientSecretBasic,
		consts.ClientAuthMethodClientSecretPost,
		consts.ClientAuthMethodClientSecretJWT,
	}

	secretKeyWrapAlgorithms = []string{"dir", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW"}

	privateJWKParameters = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
)

// DefaultTokenEndpointAuthMethods is the default value of Config.TokenEndpointAuthMethods.
var DefaultTokenEndpointAuthMethods = []string{
	consts.ClientAuthMethodPrivateKeyJWT,
	consts.ClientAuthMethodSelfSignedTLSClientAuth,
	consts.ClientAuthMethodTLSClientAuth,
	// DEFAULT MISS ASVS v5.0.0-10.4.16: Level 3 requires confidential clients which use mutual TLS or
	// 'private_key_jwt'. The default also permits 'none', a public client. Remove it from
	// Config.TokenEndpointAuthMethods to meet this.
	consts.ClientAuthMethodNone,
}
