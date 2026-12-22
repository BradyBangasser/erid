package attest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// OnPrem authenticates bare-metal and non-cloud nodes with a per-site
// pre-shared key.
//
// This is materially weaker than the cloud verifiers and there is no way
// around that without hardware attestation. A cloud identity document is
// signed by a party you do not control; this is signed by a key you handed to
// the node. Anyone holding a site key can enroll an arbitrary instance ID at
// that site.
//
// Mitigate with: one key per site (never one global key), short-lived
// enrollment windows, and single-use enrollment enforced in the store. If you
// have TPMs, replace this with real attestation.
type OnPrem struct {
	// SiteKeys maps a site name to its shared secret.
	SiteKeys map[string][]byte
	// MaxAge bounds how long a signed claim stays valid.
	MaxAge time.Duration
}

// onPremClaim is what the node signs. The node builds this itself, so nothing
// in it is trustworthy beyond the fact that the holder knows the site key.
type onPremClaim struct {
	Site       string `json:"site"`
	InstanceID string `json:"instance_id"`
	IssuedAt   int64  `json:"issued_at"`
	Signature  string `json:"signature"` // hex HMAC-SHA256 over the canonical string
}

// NewOnPrem builds an OnPrem verifier. Keys should come from a secrets store,
// not from a config file in the image.
func NewOnPrem(siteKeys map[string]string, maxAge time.Duration) (*OnPrem, error) {
	if len(siteKeys) == 0 {
		return nil, fmt.Errorf("onprem: at least one site key required")
	}
	keys := make(map[string][]byte, len(siteKeys))
	for site, k := range siteKeys {
		if len(k) < 32 {
			return nil, fmt.Errorf("onprem: site %q key too short (want >= 32 bytes)", site)
		}
		keys[site] = []byte(k)
	}
	return &OnPrem{SiteKeys: keys, MaxAge: maxAge}, nil
}

// Platform implements Verifier.
func (o *OnPrem) Platform() string { return "onprem" }

// SigningString is the canonical payload a node must HMAC. Exported so the
// node-side client and the server cannot drift apart.
func SigningString(site, instanceID string, issuedAt int64) string {
	return fmt.Sprintf("onprem\x00%s\x00%s\x00%d", site, instanceID, issuedAt)
}

// Verify implements Verifier. att.Blob is the JSON onPremClaim.
func (o *OnPrem) Verify(_ context.Context, att Attestation) (*Identity, error) {
	var claim onPremClaim
	if err := json.Unmarshal(att.Blob, &claim); err != nil {
		return nil, ErrInvalidAttestation
	}
	if claim.Site == "" || claim.InstanceID == "" {
		return nil, ErrInvalidAttestation
	}

	key, ok := o.SiteKeys[claim.Site]
	if !ok {
		// Still do the comparison work below against a dummy key so that an
		// unknown site is not distinguishable by timing from a bad signature.
		key = make([]byte, 32)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(SigningString(claim.Site, claim.InstanceID, claim.IssuedAt)))
	want := mac.Sum(nil)

	got, err := hex.DecodeString(strings.TrimSpace(claim.Signature))
	if err != nil || !hmac.Equal(want, got) || !ok {
		return nil, ErrInvalidAttestation
	}

	issued := time.Unix(claim.IssuedAt, 0)
	if o.MaxAge > 0 && time.Since(issued) > o.MaxAge {
		return nil, ErrStaleAttestation
	}
	if issued.After(time.Now().Add(2 * time.Minute)) {
		return nil, ErrInvalidAttestation
	}

	return &Identity{
		Platform:   "onprem",
		Region:     claim.Site,
		InstanceID: claim.InstanceID,
		Account:    claim.Site,
		LaunchedAt: issued,
	}, nil
}
