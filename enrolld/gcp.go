package attest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	gcpIssuer  = "https://accounts.google.com"
	gcpJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
)

type gcpClaims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	Google   struct {
		ComputeEngine struct {
			ProjectID    string `json:"project_id"`
			Zone         string `json:"zone"`
			InstanceID   string `json:"instance_id"`
			InstanceName string `json:"instance_name"`
		} `json:"compute_engine"`
	} `json:"google"`
}

// GCP verifies Compute Engine instance identity JWTs.
//
// Unlike AWS, these carry an expiry and a caller-chosen audience, so replay is
// bounded by the token itself. Request one on the node with:
//
//	curl -H 'Metadata-Flavor: Google' \
//	  "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity?audience=<Audience>&format=full"
//
// format=full is required: the default omits the compute_engine claims.
type GCP struct {
	// Audience must match what nodes request. Use your enrollment URL.
	Audience string
	// AllowedProjects, when non-empty, restricts enrollment to these projects.
	AllowedProjects map[string]bool
	// MaxClockSkew tolerated when checking exp/iat.
	MaxClockSkew time.Duration

	client *http.Client

	mu        sync.RWMutex
	keys      *jose.JSONWebKeySet
	fetchedAt time.Time
	cacheTTL  time.Duration
}

// NewGCP builds a GCP verifier. audience must be the exact string nodes pass
// to the metadata server.
func NewGCP(audience string, allowedProjects []string) *GCP {
	allowed := make(map[string]bool, len(allowedProjects))
	for _, p := range allowedProjects {
		if p != "" {
			allowed[p] = true
		}
	}
	return &GCP{
		Audience:        audience,
		AllowedProjects: allowed,
		MaxClockSkew:    2 * time.Minute,
		client:          &http.Client{Timeout: 10 * time.Second},
		cacheTTL:        1 * time.Hour,
	}
}

// Platform implements Verifier.
func (g *GCP) Platform() string { return "gcp" }

func (g *GCP) jwks(ctx context.Context) (*jose.JSONWebKeySet, error) {
	g.mu.RLock()
	if g.keys != nil && time.Since(g.fetchedAt) < g.cacheTTL {
		defer g.mu.RUnlock()
		return g.keys, nil
	}
	g.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gcpJWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching google jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("google jwks: status %d", resp.StatusCode)
	}

	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, fmt.Errorf("decoding google jwks: %w", err)
	}

	g.mu.Lock()
	g.keys, g.fetchedAt = &set, time.Now()
	g.mu.Unlock()
	return &set, nil
}

// Verify implements Verifier. att.Blob is the raw JWT. SourceIP is unused:
// the Google signature and audience binding are the proof.
func (g *GCP) Verify(ctx context.Context, att Attestation) (*Identity, error) {
	tok, err := jose.ParseSigned(strings.TrimSpace(string(att.Blob)),
		[]jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, ErrInvalidAttestation
	}

	set, err := g.jwks(ctx)
	if err != nil {
		return nil, err // infrastructure failure, not the caller's fault
	}

	var payload []byte
	for _, sig := range tok.Signatures {
		for _, key := range set.Key(sig.Header.KeyID) {
			if payload, err = tok.Verify(key); err == nil {
				break
			}
		}
		if payload != nil {
			break
		}
	}
	if payload == nil {
		return nil, ErrInvalidAttestation
	}

	var c gcpClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrInvalidAttestation
	}

	now := time.Now()
	switch {
	case c.Issuer != gcpIssuer:
		return nil, ErrInvalidAttestation
	case c.Audience != g.Audience:
		return nil, ErrInvalidAttestation
	case now.After(time.Unix(c.Expiry, 0).Add(g.MaxClockSkew)):
		return nil, ErrStaleAttestation
	case now.Before(time.Unix(c.IssuedAt, 0).Add(-g.MaxClockSkew)):
		return nil, ErrInvalidAttestation
	}

	ce := c.Google.ComputeEngine
	if ce.InstanceID == "" || ce.ProjectID == "" {
		// Almost always means the node omitted format=full.
		return nil, fmt.Errorf("%w: missing compute_engine claims", ErrInvalidAttestation)
	}
	if len(g.AllowedProjects) > 0 && !g.AllowedProjects[ce.ProjectID] {
		return nil, fmt.Errorf("%w: project %s not permitted", ErrInvalidAttestation, ce.ProjectID)
	}

	return &Identity{
		Platform:   "gcp",
		Region:     regionFromZone(ce.Zone),
		Zone:       shortZone(ce.Zone),
		InstanceID: ce.InstanceID,
		Account:    ce.ProjectID,
		LaunchedAt: time.Unix(c.IssuedAt, 0),
	}, nil
}

// shortZone turns "projects/123/zones/us-central1-a" into "us-central1-a".
func shortZone(zone string) string {
	if i := strings.LastIndex(zone, "/"); i >= 0 {
		return zone[i+1:]
	}
	return zone
}

// regionFromZone drops the trailing zone letter: "us-central1-a" -> "us-central1".
func regionFromZone(zone string) string {
	z := shortZone(zone)
	if i := strings.LastIndex(z, "-"); i > 0 {
		return z[:i]
	}
	return z
}
