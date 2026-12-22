package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxies resolves the real client address from a request.
//
// This exists because the Hetzner verifier's only proof is the source address.
// X-Forwarded-For is a request header and therefore attacker-controlled: if we
// honoured it unconditionally, anyone could claim to be any Hetzner server by
// setting one line. So a forwarded header is read only when the immediate peer
// is a proxy we listed, and then only the rightmost untrusted hop is taken.
type TrustedProxies struct {
	nets []netip.Prefix
}

// NewTrustedProxies parses CIDRs. An empty list means no forwarded headers are
// ever honoured and the direct peer address is always used, which is the right
// default when enrolld is exposed directly.
func NewTrustedProxies(cidrs []string) (*TrustedProxies, error) {
	tp := &TrustedProxies{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			// Accept a bare address as a single-host prefix.
			a, aerr := netip.ParseAddr(c)
			if aerr != nil {
				return nil, err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		tp.nets = append(tp.nets, p)
	}
	return tp, nil
}

func (t *TrustedProxies) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range t.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ClientIP returns the address to treat as the origin of r.
//
// If the direct peer is not a trusted proxy, the peer address is returned and
// all forwarding headers are ignored. If it is, X-Forwarded-For is walked from
// right to left and the first address that is not itself a trusted proxy is
// returned — the last hop the proxy chain actually observed.
func (t *TrustedProxies) ClientIP(r *http.Request) netip.Addr {
	peer := peerAddr(r)
	if !peer.IsValid() || len(t.nets) == 0 || !t.trusted(peer) {
		return peer
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return peer
	}

	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !t.trusted(a) {
			return a
		}
	}
	return peer
}

func peerAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}
