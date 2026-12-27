package oauth2

import (
	"net/url"
	"slices"
	"strings"

	"authelia.com/provider/oauth2/internal/slicesx"
)

// JoinGrantedAudienceAndResource returns the concatenation of the granted audience and resource
// indicator values, deduplicated, for use as the 'aud' claim in tokens and introspection responses.
func JoinGrantedAudienceAndResource(audience, resource Arguments) Arguments {
	if len(audience) == 0 && len(resource) == 0 {
		return nil
	}

	return slicesx.Unique(slices.Concat(audience, resource))
}

// GetResourcesParameter returns the resource identifiers from the given form parameter.
func GetResourcesParameter(parameter string, form url.Values) (resources []string, ok bool) {
	if resources, ok = form[parameter]; !ok {
		return []string{}, false
	}

	switch len(resources) {
	case 1:
		resources = splitSpaceDelimited(resources[0])

		return resources, len(resources) > 0
	case 0:
		return []string{}, false
	default:
		resources = RemoveEmpty(resources)

		return resources, len(resources) > 0
	}
}

func hasDotOrEncodedSlashSegment(escapedPath string) bool {
	for segment := range strings.SplitSeq(escapedPath, "/") {
		// ASVS v5.0.0-1.1.1: input must be in a canonical form when it is validated; an encoded slash that a later
		// decode would turn into a separator is detected.
		if strings.Contains(strings.ToLower(segment), "%2f") {
			return true
		}

		// ASVS v5.0.0-1.1.1: input must be in a canonical form when it is validated; a dot segment is detected in its
		// decoded form.
		if decoded, err := url.PathUnescape(segment); err != nil || decoded == pathSegmentCurrent || decoded == pathSegmentParent {
			return true
		}
	}

	return false
}

// isPathOrSubpath reports whether needlePath equals haystackPath or is a sub-path of it,
// after normalizing trailing slashes. A sub-path must break on a path-segment boundary
// so that '/users' does NOT match '/users123' but DOES match '/users/123'.
func isPathOrSubpath(haystackPath, needlePath string) bool {
	// 1. Exact equality, with whatever trailing slashes both sides happen to have.
	if needlePath == haystackPath {
		return true
	}

	// Strip any trailing '/' off the haystack so 'allowed' is the canonical form.
	allowed := strings.TrimRight(haystackPath, "/")

	// 2. Needle equals haystack-without-trailing-slash. Handles the case where the
	//    haystack has a trailing slash but the needle does not.
	if needlePath == allowed {
		return true
	}

	// 3. Needle is strictly longer than the allowed path and starts with allowed + "/".
	if len(needlePath) <= len(allowed) {
		return false
	}

	return strings.TrimRight(needlePath[:len(allowed)+1], "/")+"/" == allowed+"/"
}
