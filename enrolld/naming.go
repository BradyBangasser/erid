// Package naming derives canonical DNS names from verified instance identity.
//
// Scheme: {role}-{shortid}.{region}.{platform}.{zone-suffix}
// Example: worker-a3f9c2.us-east-1.aws.infra.bangasser.dev
//
// The short ID is a truncated hash of the verified platform and instance ID,
// so allocation is deterministic: a node that retries enrollment gets the same
// name rather than consuming a second one. Country is deliberately absent — it
// is a property of the region, belongs in certificate subjects and node
// metadata, and adding it as a DNS label would fragment platform-wide
// suffix matching for no gain.
package naming

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

const (
	shortIDLen    = 6  // hex chars; ~1 in 16.7M collision per pair
	maxShortIDLen = 12 // ceiling when extending on collision
	maxLabelLen   = 63
	maxFQDNLen    = 253
)

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Allocator builds FQDNs under a fixed suffix.
type Allocator struct {
	// Suffix is everything below the platform label, e.g.
	// "infra.bangasser.dev". No leading or trailing dot.
	Suffix string
	// Roles is the set of accepted role labels. Roles are immutable for a
	// node's life, which is what makes them safe to embed in the name.
	Roles map[string]bool
}

// NewAllocator validates the suffix and role set up front so that a
// misconfiguration fails at startup rather than at first enrollment.
func NewAllocator(suffix string, roles []string) (*Allocator, error) {
	suffix = strings.Trim(strings.ToLower(suffix), ".")
	if suffix == "" {
		return nil, fmt.Errorf("naming: suffix required")
	}
	for _, l := range strings.Split(suffix, ".") {
		if !labelRE.MatchString(l) {
			return nil, fmt.Errorf("naming: invalid label %q in suffix", l)
		}
	}
	if len(roles) == 0 {
		return nil, fmt.Errorf("naming: at least one role required")
	}
	rs := make(map[string]bool, len(roles))
	for _, r := range roles {
		r = strings.ToLower(r)
		if !labelRE.MatchString(r) {
			return nil, fmt.Errorf("naming: invalid role %q", r)
		}
		rs[r] = true
	}
	return &Allocator{Suffix: suffix, Roles: rs}, nil
}

// ShortID derives the stable per-instance identifier. Platform is mixed in so
// that identical instance IDs on different platforms cannot collide.
func ShortID(platform, instanceID string, length int) string {
	sum := sha256.Sum256([]byte(platform + "\x00" + instanceID))
	full := hex.EncodeToString(sum[:])
	if length > len(full) {
		length = len(full)
	}
	return full[:length]
}

// Candidates returns the FQDNs to try in order. The first is the normal
// allocation; later entries widen the short ID and are only reached when the
// store reports a collision with a different instance ID.
//
// region is normalised but not translated: AWS "us-east-1" and GCP
// "us-central1" both stay as the platform reports them, so the name always
// round-trips back to something you can look up in the provider's console.
func (a *Allocator) Candidates(role, platform, region, instanceID string) ([]string, error) {
	role = strings.ToLower(role)
	if !a.Roles[role] {
		return nil, fmt.Errorf("naming: unknown role %q", role)
	}

	platform = sanitiseLabel(platform)
	region = sanitiseLabel(region)
	if !labelRE.MatchString(platform) {
		return nil, fmt.Errorf("naming: invalid platform label %q", platform)
	}
	if !labelRE.MatchString(region) {
		return nil, fmt.Errorf("naming: invalid region label %q", region)
	}
	if instanceID == "" {
		return nil, fmt.Errorf("naming: empty instance id")
	}

	var out []string
	for n := shortIDLen; n <= maxShortIDLen; n += 2 {
		host := fmt.Sprintf("%s-%s", role, ShortID(platform, instanceID, n))
		if len(host) > maxLabelLen {
			break
		}
		fqdn := fmt.Sprintf("%s.%s.%s.%s", host, region, platform, a.Suffix)
		if len(fqdn) > maxFQDNLen {
			break
		}
		out = append(out, fqdn)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("naming: no valid name fits DNS limits for role %q", role)
	}
	return out, nil
}

// sanitiseLabel lowercases and replaces characters DNS will not accept.
// Platform and region come from verified attestation, so this is belt and
// braces rather than a security boundary.
func sanitiseLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
