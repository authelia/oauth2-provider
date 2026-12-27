package oauth2

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ResourceStrategy matches requested RFC 8707 resource indicators against the client's
// allowed resource list. Defaults to DefaultAudienceStrategy, which requires an exact match.
type ResourceStrategy func(haystack, needle []string) (err error)

// GetResourceStrategy resolves the ResourceStrategy to use for a request. If the client implements
// ResourceStrategyProvider and returns a non-nil strategy, the client's strategy is preferred over the global
// configuration. Otherwise the strategy from the provided config is used, falling back to DefaultAudienceStrategy
// when neither source supplies one.
func GetResourceStrategy(ctx context.Context, config ResourceStrategyProvider, client Client) (strategy ResourceStrategy) {
	if client != nil {
		if c, ok := client.(ResourceStrategyProvider); ok {
			strategy = c.GetResourceStrategy(ctx)
		}
	}

	if strategy == nil {
		strategy = config.GetResourceStrategy(ctx)

		if strategy == nil {
			strategy = DefaultAudienceStrategy
		}
	}

	return strategy
}

// DefaultResourceStrategy is an alias for PrefixResourceStrategy. It is not the default; it applies only when configured
// as the ResourceStrategy.
func DefaultResourceStrategy(haystack, needle []string) (err error) {
	return PrefixResourceStrategy(haystack, needle)
}

// PrefixResourceStrategy matches requested RFC 8707 resource indicators against the client's allowed resource list,
// accepting a requested resource at or below a registered one as IsMatchingResourceIndicator describes. The prefix ends
// on a path segment boundary, so 'https://example.com/api' covers 'https://example.com/api/users' and not
// 'https://example.com/api2'. It applies only when configured as the ResourceStrategy.
func PrefixResourceStrategy(haystack, needle []string) (err error) {
	if len(needle) == 0 {
		return nil
	}

	var nu, hu *url.URL

	for _, n := range needle {
		if nu, err = url.Parse(n); err != nil {
			return errorsx.WithStack(ErrInvalidTarget.WithDebugf("Requested resource '%s' could not be parsed.", n).WithWrap(err))
		}

		var found bool

		for _, h := range haystack {
			if hu, err = url.Parse(h); err != nil {
				continue
			}

			// ASVS v5.0.0-9.2.4: a token must be restricted to a validated audience; the requested resource must match
			// one registered for the client.
			if IsMatchingResourceIndicator(hu, nu) {
				found = true

				break
			}
		}

		if !found {
			return errorsx.WithStack(ErrInvalidTarget.WithDebugf("Requested resource '%s' has not been whitelisted by the OAuth 2.0 Client.", n))
		}
	}

	return nil
}

// ExactResourceStrategy matches requested RFC 8707 resource indicators against the client's allowed resource list with an
// exact string comparison. It applies only when configured as the ResourceStrategy.
func ExactResourceStrategy(haystack, needle []string) (err error) {
	for _, n := range needle {
		// ASVS v5.0.0-9.2.4: a token must be restricted to a validated audience; the requested resource must equal one
		// registered for the client.
		if !slices.Contains(haystack, n) {
			return errorsx.WithStack(ErrInvalidTarget.WithDebugf("Requested resource '%s' has not been whitelisted by the OAuth 2.0 Client.", n))
		}
	}

	return nil
}

// WildcardResourceStrategy matches requested RFC 8707 resource indicators against the client's allowed resource list.
// A requested resource must equal an allowed value exactly, or begin with the prefix of an allowed value which ends
// with '/*'. The prefix must be an absolute URI with a host and no query, so the wildcard only ever spans a path, and
// a requested resource carrying a fragment, a dot segment or an encoded slash never matches a wildcard. An allowed
// value with a wildcard anywhere else is compared exactly. It applies only when configured as the ResourceStrategy.
func WildcardResourceStrategy(haystack, needle []string) (err error) {
	for _, n := range needle {
		// ASVS v5.0.0-9.2.4: a token must be restricted to a validated audience; the requested resource must equal or
		// be below one registered for the client. This is only used when configured.
		if !isMatchingWildcardTarget(haystack, n) {
			return errorsx.WithStack(ErrInvalidTarget.WithDebugf("Requested resource '%s' has not been whitelisted by the OAuth 2.0 Client.", n))
		}
	}

	return nil
}

func isMatchingWildcardTarget(haystack []string, needle string) bool {
	if slices.Contains(haystack, needle) {
		return true
	}

	for _, h := range haystack {
		prefix, ok := getWildcardTargetPrefix(h)
		if !ok || !strings.HasPrefix(needle, prefix) {
			continue
		}

		uri, err := url.Parse(needle)
		// ASVS v5.0.0-1.1.1, v5.0.0-2.2.1: input must be in a canonical form when it is validated; a value that could
		// leave the prefix once normalized never matches a wildcard.
		if err != nil || strings.Contains(needle, "#") || hasDotOrEncodedSlashSegment(uri.EscapedPath()) {
			return false
		}

		return true
	}

	return false
}

func getWildcardTargetPrefix(resource string) (prefix string, ok bool) {
	if prefix, ok = strings.CutSuffix(resource, "*"); !ok || !strings.HasSuffix(prefix, "/") {
		return "", false
	}

	if strings.ContainsAny(prefix, "*?#") {
		return "", false
	}

	uri, err := url.Parse(prefix)
	if err != nil || uri.Scheme == "" || uri.Host == "" || uri.Opaque != "" || uri.User != nil {
		return "", false
	}

	if !strings.HasPrefix(uri.Path, "/") || hasDotOrEncodedSlashSegment(uri.EscapedPath()) {
		return "", false
	}

	return prefix, true
}

// IsMatchingResourceIndicator returns true if needleURL is haystackURL or a path below it. The scheme, host, opaque part
// and query must be identical, and a needle carrying userinfo or a fragment never matches. A needle path with a dot
// segment or an encoded slash never matches either: RFC 3986 Section 6.2.2.3 makes a dot segment equivalent to the path
// it resolves to, which can lie outside haystackURL, and a decoded encoded slash would hide one.
func IsMatchingResourceIndicator(haystackURL, needleURL *url.URL) bool {
	// ASVS v5.0.0-2.2.1: input must match its expected structure; the scheme, host and opaque part must equal the
	// registered ones.
	if needleURL.Scheme != haystackURL.Scheme || needleURL.Host != haystackURL.Host || needleURL.Opaque != haystackURL.Opaque {
		return false
	}

	// ASVS v5.0.0-2.2.1: input must match its expected structure; userinfo, a fragment or another query is refused.
	if needleURL.User != nil || needleURL.Fragment != "" || needleURL.RawQuery != haystackURL.RawQuery {
		return false
	}

	// ASVS v5.0.0-1.1.1, v5.0.0-2.2.1: input must be in a canonical form when it is validated; a path that could leave
	// the registered one once normalized is refused.
	if hasDotOrEncodedSlashSegment(needleURL.EscapedPath()) {
		return false
	}

	return isPathOrSubpath(haystackURL.Path, needleURL.Path)
}

// GetRequestedResources returns the values of the RFC 8707 'resource' form parameter.
// Multiple resources can be expressed as repeated parameters or as a single space-delimited value.
func GetRequestedResources(form url.Values) (resources []string) {
	if values, ok := GetResourcesParameter(consts.FormParameterResource, form); ok {
		return values
	}

	return []string{}
}

// ValidateResourceIndicators validates the 'resource' form parameter values as RFC 8707
// resource indicators. Values from the 'audience' form parameter are not URI-validated here;
// they are checked against the client's allowed audience list by the audience strategy.
func ValidateResourceIndicators(form url.Values) (err error) {
	resources, ok := GetResourcesParameter(consts.FormParameterResource, form)
	if !ok {
		return nil
	}

	for _, resource := range resources {
		if err = ValidateResourceIndicatorURI(resource); err != nil {
			return err
		}
	}

	return nil
}

// ValidateResourceIndicatorURI validates a single resource indicator URI.
func ValidateResourceIndicatorURI(resource string) (err error) {
	var uri *url.URL

	// ASVS v5.0.0-2.2.1: input must match its expected structure; a resource that is not a URI is refused.
	if uri, err = url.Parse(resource); err != nil {
		return errorsx.WithStack(ErrInvalidTarget.WithDebugf("Unable to parse resource indicator '%s' from the 'resource' parameter.", resource).WithWrap(err))
	}

	// ASVS v5.0.0-2.2.1: input must match its expected structure; a resource that is not an absolute URI is refused.
	if !uri.IsAbs() {
		return errorsx.WithStack(ErrInvalidTarget.WithDebugf("The 'resource' parameter must contain resource indicators that are absolute URIs but '%s' is not absolute.", resource))
	}

	// ASVS v5.0.0-2.2.1: input must match its expected structure; a resource with a fragment is refused.
	if strings.Contains(resource, "#") {
		return errorsx.WithStack(ErrInvalidTarget.WithDebugf("The 'resource' parameter must contain resource indicators that do not contain a fragment but '%s' contains a fragment.", resource))
	}

	return nil
}
