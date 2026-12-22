package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func req(t *testing.T, remote, xff string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/enroll", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func mustProxies(t *testing.T, cidrs ...string) *TrustedProxies {
	t.Helper()
	tp, err := NewTrustedProxies(cidrs)
	if err != nil {
		t.Fatalf("NewTrustedProxies: %v", err)
	}
	return tp
}

// The attack this defends against: a node claiming to be a Hetzner server it
// does not control by setting its own X-Forwarded-For.
func TestSpoofedXFFIgnoredFromUntrustedPeer(t *testing.T) {
	tp := mustProxies(t, "10.1.0.0/24")
	got := tp.ClientIP(req(t, "203.0.113.9:5000", "1.2.3.4"))
	if got.String() != "203.0.113.9" {
		t.Fatalf("honoured XFF from untrusted peer: got %s", got)
	}
}

func TestNoProxiesConfiguredNeverTrustsXFF(t *testing.T) {
	tp := mustProxies(t)
	got := tp.ClientIP(req(t, "203.0.113.9:5000", "1.2.3.4"))
	if got.String() != "203.0.113.9" {
		t.Fatalf("got %s, want direct peer", got)
	}
}

func TestXFFHonouredFromTrustedProxy(t *testing.T) {
	tp := mustProxies(t, "10.1.0.0/24")
	got := tp.ClientIP(req(t, "10.1.0.7:5000", "1.2.3.4"))
	if got.String() != "1.2.3.4" {
		t.Fatalf("got %s, want 1.2.3.4", got)
	}
}

// With a chain, take the rightmost address that is not itself a proxy: the
// last hop the trusted chain actually observed. Anything further left was
// supplied by the client and is not evidence.
func TestXFFChainTakesRightmostUntrusted(t *testing.T) {
	tp := mustProxies(t, "10.1.0.0/24")
	got := tp.ClientIP(req(t, "10.1.0.7:5000", "9.9.9.9, 1.2.3.4, 10.1.0.9"))
	if got.String() != "1.2.3.4" {
		t.Fatalf("got %s, want 1.2.3.4", got)
	}
}

func TestXFFAllTrustedFallsBackToPeer(t *testing.T) {
	tp := mustProxies(t, "10.1.0.0/24")
	got := tp.ClientIP(req(t, "10.1.0.7:5000", "10.1.0.8, 10.1.0.9"))
	if got.String() != "10.1.0.7" {
		t.Fatalf("got %s, want peer 10.1.0.7", got)
	}
}

func TestIPv6PeerAndSingleHostCIDR(t *testing.T) {
	tp := mustProxies(t, "2001:db8::1")
	got := tp.ClientIP(req(t, "[2001:db8::1]:5000", "1.2.3.4"))
	if got.String() != "1.2.3.4" {
		t.Fatalf("got %s, want 1.2.3.4", got)
	}
}

func TestMalformedXFFEntriesSkipped(t *testing.T) {
	tp := mustProxies(t, "10.1.0.0/24")
	got := tp.ClientIP(req(t, "10.1.0.7:5000", "1.2.3.4, not-an-ip"))
	if got.String() != "1.2.3.4" {
		t.Fatalf("got %s, want 1.2.3.4", got)
	}
}

func TestBadCIDRRejected(t *testing.T) {
	if _, err := NewTrustedProxies([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for malformed CIDR")
	}
}
