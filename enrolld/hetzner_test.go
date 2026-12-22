package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func stubHetzner(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer testtoken" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func serverJSON(created time.Time, v4, v6, status string, labels map[string]string) string {
	l, _ := json.Marshal(labels)
	return fmt.Sprintf(`{"server":{
		"id":42001337,"name":"worker","status":%q,"created":%q,
		"public_net":{"ipv4":{"ip":%q,"blocked":false},"ipv6":{"ip":%q,"blocked":false}},
		"private_net":[{"ip":"10.0.0.5"}],
		"datacenter":{"name":"fsn1-dc14","location":{"name":"fsn1","country":"DE"}},
		"labels":%s}}`,
		status, created.Format(time.RFC3339), v4, v6, string(l))
}

func newHetzner(t *testing.T, srv *httptest.Server, labels map[string]string, priv bool) *Hetzner {
	t.Helper()
	h, err := NewHetzner("testtoken", 30*time.Minute, labels, priv)
	if err != nil {
		t.Fatalf("NewHetzner: %v", err)
	}
	h.BaseURL = srv.URL
	return h
}

func claim(id string) []byte {
	b, _ := json.Marshal(hetznerClaim{InstanceID: id})
	return b
}

func TestHetznerMatchingSourceIP(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	id, err := h.Verify(context.Background(), Attestation{
		Blob:     claim("42001337"),
		SourceIP: netip.MustParseAddr("1.2.3.4"),
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.Region != "fsn1" || id.Zone != "fsn1-dc14" || id.Country != "DE" {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if id.InstanceID != "42001337" {
		t.Fatalf("instance id = %q", id.InstanceID)
	}
}

// The central security property: knowing a server ID is not enough.
func TestHetznerWrongSourceIPRejected(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	_, err := h.Verify(context.Background(), Attestation{
		Blob:     claim("42001337"),
		SourceIP: netip.MustParseAddr("9.9.9.9"),
	})
	if !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("want ErrInvalidAttestation, got %v", err)
	}
}

func TestHetznerIPv6PrefixMatch(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	// Any address inside the assigned /64 is the same host.
	if _, err := h.Verify(context.Background(), Attestation{
		Blob:     claim("42001337"),
		SourceIP: netip.MustParseAddr("2001:db8:1::dead:beef"),
	}); err != nil {
		t.Fatalf("in-prefix address rejected: %v", err)
	}

	// An address outside it is not.
	if _, err := h.Verify(context.Background(), Attestation{
		Blob:     claim("42001337"),
		SourceIP: netip.MustParseAddr("2001:db8:2::1"),
	}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("out-of-prefix address accepted, got %v", err)
	}
}

func TestHetznerPrivateNetGated(t *testing.T) {
	body := serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil)

	srv := stubHetzner(t, body, 200)
	off := newHetzner(t, srv, nil, false)
	if _, err := off.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("10.0.0.5"),
	}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("private net accepted while disabled: %v", err)
	}

	srv2 := stubHetzner(t, body, 200)
	on := newHetzner(t, srv2, nil, true)
	if _, err := on.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("10.0.0.5"),
	}); err != nil {
		t.Fatalf("private net rejected while enabled: %v", err)
	}
}

func TestHetznerRequiredLabels(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running",
		map[string]string{"enroll": "false"}), 200)
	h := newHetzner(t, srv, map[string]string{"enroll": "true"}, false)

	if _, err := h.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("1.2.3.4"),
	}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("want label mismatch rejection, got %v", err)
	}
}

func TestHetznerStale(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now().Add(-24*time.Hour), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	if _, err := h.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("1.2.3.4"),
	}); !errors.Is(err, ErrStaleAttestation) {
		t.Fatalf("want ErrStaleAttestation, got %v", err)
	}
}

func TestHetznerDeletedServer(t *testing.T) {
	srv := stubHetzner(t, `{"error":{"code":"not_found"}}`, 404)
	h := newHetzner(t, srv, nil, false)

	if _, err := h.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("1.2.3.4"),
	}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("want ErrInvalidAttestation, got %v", err)
	}
}

// A bad API token is our problem, not the caller's: it must not be reported as
// a rejected attestation or an outage looks like an attack in the logs.
func TestHetznerBadTokenIsNotAttestationFailure(t *testing.T) {
	srv := stubHetzner(t, `{}`, 200)
	h := newHetzner(t, srv, nil, false)
	h.Token = "wrong"

	_, err := h.Verify(context.Background(), Attestation{
		Blob: claim("42001337"), SourceIP: netip.MustParseAddr("1.2.3.4"),
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if errors.Is(err, ErrInvalidAttestation) || errors.Is(err, ErrStaleAttestation) {
		t.Fatalf("credential failure misreported as attestation failure: %v", err)
	}
}

func TestHetznerMissingSourceIP(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	if _, err := h.Verify(context.Background(), Attestation{Blob: claim("42001337")}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("want rejection with no source IP, got %v", err)
	}
}

func TestHetznerIDMismatch(t *testing.T) {
	srv := stubHetzner(t, serverJSON(time.Now(), "1.2.3.4", "2001:db8:1::/64", "running", nil), 200)
	h := newHetzner(t, srv, nil, false)

	// Stub always returns id 42001337; ask for a different one.
	if _, err := h.Verify(context.Background(), Attestation{
		Blob: claim("99999"), SourceIP: netip.MustParseAddr("1.2.3.4"),
	}); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("want id mismatch rejection, got %v", err)
	}
}
