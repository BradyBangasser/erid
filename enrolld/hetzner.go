package attest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const hetznerAPIBase = "https://api.hetzner.cloud/v1"

// hetznerServerData is the subset of the API's server object we rely on.
type hetznerServerData struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	Created   time.Time `json:"created"`
	PublicNet struct {
		IPv4 struct {
			IP      string `json:"ip"`
			Blocked bool   `json:"blocked"`
		} `json:"ipv4"`
		IPv6 struct {
			IP      string `json:"ip"` // a /64 prefix, not a single address
			Blocked bool   `json:"blocked"`
		} `json:"ipv6"`
	} `json:"public_net"`
	PrivateNet []struct {
		IP string `json:"ip"`
	} `json:"private_net"`
	Datacenter struct {
		Name     string `json:"name"` // e.g. "fsn1-dc14"
		Location struct {
			Name    string `json:"name"` // e.g. "fsn1"
			Country string `json:"country"`
		} `json:"location"`
	} `json:"datacenter"`
	Labels map[string]string `json:"labels"`
}

// hetznerServer wraps the API's top-level response envelope.
type hetznerServer struct {
	Server hetznerServerData `json:"server"`
}

// hetznerClaim is what the node sends. Nothing in it is trusted; it only
// selects which server record to fetch.
type hetznerClaim struct {
	InstanceID string `json:"instance_id"`
}

// Hetzner verifies Hetzner Cloud servers by querying the Cloud API.
//
// Hetzner publishes no signed instance identity document — the metadata
// service at 169.254.169.254 returns plaintext with no signature, and there is
// no instance IAM to hang an identity off. So there is no signature to check
// and the server ID a node reports is worth nothing on its own.
//
// What we do instead: ask the Hetzner API what that server's addresses are,
// and require the enrollment request to have arrived from one of them. The
// claim being proven is "I control the network address Hetzner assigned to
// server N", which is a real and useful property even though it is not a
// cryptographic attestation.
//
// The consequence for deployment: the request must reach enrolld with the
// node's Hetzner public IP intact. That means Hetzner nodes enroll over the
// public path BEFORE joining the tailnet — once Tailscale is up the source
// address is a tailnet IP and this check cannot work. Configure trusted
// proxies on the API server so X-Forwarded-For is only honoured from your
// ingress nodes.
//
// Hetzner Robot (dedicated servers) has no metadata service or Cloud API
// record. Enroll those with the OnPrem verifier.
type Hetzner struct {
	// Token is a read-only Hetzner Cloud API token. Scope it to one project.
	Token string
	// MaxAge rejects servers created longer ago than this, bounding the window
	// in which a stolen server ID plus a hijacked address is useful. Zero
	// disables the check.
	MaxAge time.Duration
	// RequiredLabels, if set, must all be present with matching values on the
	// server. A label like enroll=true gives you a kill switch that does not
	// require redeploying enrolld.
	RequiredLabels map[string]string
	// AllowPrivateNet also accepts addresses from attached private networks.
	// Off by default: a shared private network is a weaker boundary than a
	// public address, since any member could spoof another's source IP.
	AllowPrivateNet bool

	BaseURL string
	client  *http.Client
}

// NewHetzner builds a Hetzner verifier.
func NewHetzner(token string, maxAge time.Duration, requiredLabels map[string]string, allowPrivateNet bool) (*Hetzner, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("hetzner: API token required")
	}
	return &Hetzner{
		Token:           token,
		MaxAge:          maxAge,
		RequiredLabels:  requiredLabels,
		AllowPrivateNet: allowPrivateNet,
		BaseURL:         hetznerAPIBase,
		client:          &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// Platform implements Verifier.
func (h *Hetzner) Platform() string { return "hetzner" }

// Verify implements Verifier.
func (h *Hetzner) Verify(ctx context.Context, att Attestation) (*Identity, error) {
	if !att.SourceIP.IsValid() {
		// Without a source address there is no proof at all here. Fail loudly
		// rather than degrading to "trust the caller's server ID".
		return nil, fmt.Errorf("%w: hetzner enrollment requires a source address", ErrInvalidAttestation)
	}

	var claim hetznerClaim
	if err := json.Unmarshal(att.Blob, &claim); err != nil {
		return nil, ErrInvalidAttestation
	}
	id, err := strconv.ParseInt(strings.TrimSpace(claim.InstanceID), 10, 64)
	if err != nil || id <= 0 {
		return nil, ErrInvalidAttestation
	}

	srv, err := h.fetch(ctx, id)
	if err != nil {
		return nil, err
	}
	s := srv.Server

	if s.Status != "running" && s.Status != "initializing" && s.Status != "starting" {
		return nil, fmt.Errorf("%w: server %d status %q", ErrInvalidAttestation, id, s.Status)
	}

	// The load-bearing check.
	if !h.addressMatches(&s, att.SourceIP) {
		return nil, fmt.Errorf("%w: source %s is not an address of server %d",
			ErrInvalidAttestation, att.SourceIP, id)
	}

	for k, want := range h.RequiredLabels {
		if got, ok := s.Labels[k]; !ok || got != want {
			return nil, fmt.Errorf("%w: server %d missing label %s=%s", ErrInvalidAttestation, id, k, want)
		}
	}

	if h.MaxAge > 0 && time.Since(s.Created) > h.MaxAge {
		return nil, ErrStaleAttestation
	}

	region := s.Datacenter.Location.Name
	if region == "" {
		region = s.Datacenter.Name
	}

	return &Identity{
		Platform:   "hetzner",
		Region:     region,
		Zone:       s.Datacenter.Name,
		Country:    s.Datacenter.Location.Country,
		InstanceID: strconv.FormatInt(s.ID, 10),
		Account:    "hetzner-project",
		LaunchedAt: s.Created,
	}, nil
}

// addressMatches reports whether src is one of the server's addresses. IPv6 is
// a prefix comparison: Hetzner assigns a /64 and the host may use any address
// within it.
func (h *Hetzner) addressMatches(s *hetznerServerData, src netip.Addr) bool {
	src = src.Unmap()

	if v4 := s.PublicNet.IPv4.IP; v4 != "" && !s.PublicNet.IPv4.Blocked {
		if a, err := netip.ParseAddr(v4); err == nil && a.Unmap() == src {
			return true
		}
	}

	if v6 := s.PublicNet.IPv6.IP; v6 != "" && !s.PublicNet.IPv6.Blocked {
		if p, err := netip.ParsePrefix(v6); err == nil && p.Contains(src) {
			return true
		}
		// Some responses carry a bare address rather than a prefix.
		if a, err := netip.ParseAddr(v6); err == nil && a == src {
			return true
		}
	}

	if h.AllowPrivateNet {
		for _, pn := range s.PrivateNet {
			if a, err := netip.ParseAddr(pn.IP); err == nil && a.Unmap() == src {
				return true
			}
		}
	}
	return false
}

func (h *Hetzner) fetch(ctx context.Context, id int64) (*hetznerServer, error) {
	url := fmt.Sprintf("%s/servers/%d", strings.TrimRight(h.BaseURL, "/"), id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)

	resp, err := h.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hetzner api: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: no such server %d", ErrInvalidAttestation, id)
	case http.StatusUnauthorized, http.StatusForbidden:
		// Our credential problem, not the caller's. Do not report as a
		// rejected attestation or a token outage looks like an attack.
		return nil, fmt.Errorf("hetzner api: token rejected (status %d)", resp.StatusCode)
	case http.StatusTooManyRequests:
		// Hetzner allows 3600 requests per hour per token. A large scale-out
		// with aggressive retries can reach it; back off on the node side.
		return nil, fmt.Errorf("hetzner api: rate limited")
	default:
		return nil, fmt.Errorf("hetzner api: status %d", resp.StatusCode)
	}

	var out hetznerServer
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("hetzner api: decoding response: %w", err)
	}
	if out.Server.ID != id {
		return nil, fmt.Errorf("%w: server id mismatch", ErrInvalidAttestation)
	}
	return &out, nil
}
