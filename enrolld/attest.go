// Package attest verifies platform-issued instance identity documents.
//
// Every Verifier turns an opaque attestation blob into an Identity whose
// fields are cryptographically attributable to the platform, never
// self-reported by the caller.
package main

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	// ErrUnsupportedPlatform is returned when no verifier is registered.
	ErrUnsupportedPlatform = errors.New("attest: unsupported platform")
	// ErrInvalidAttestation covers every verification failure. Callers must
	// not distinguish causes to clients; doing so is an oracle.
	ErrInvalidAttestation = errors.New("attest: invalid attestation")
	// ErrStaleAttestation means the document verified but is too old to
	// accept for a first enrollment.
	ErrStaleAttestation = errors.New("attest: attestation too old")
)

// Identity is the set of facts a platform will vouch for. Every field here
// has been established by a verifier, never taken from the caller's word.
type Identity struct {
	Platform   string    `json:"platform"`
	Region     string    `json:"region"`
	Zone       string    `json:"zone,omitempty"`
	Country    string    `json:"country,omitempty"`
	InstanceID string    `json:"instance_id"`
	Account    string    `json:"account"`
	LaunchedAt time.Time `json:"launched_at"`
}

// Attestation is what a node presents. Blob is the platform-specific payload;
// SourceIP is the address the request actually arrived from, resolved by the
// caller against its trusted-proxy configuration.
//
// SourceIP exists because not every provider signs anything. AWS and GCP hand
// out documents signed by the platform, so their verifiers ignore it. Hetzner
// has no signed identity document at all, so proving "I am server 42001337"
// reduces to demonstrating control of that server's public address, and the
// source IP becomes the entire proof.
type Attestation struct {
	Blob     []byte
	SourceIP netip.Addr
}

// Verifier validates one platform's attestation format.
type Verifier interface {
	Platform() string
	Verify(ctx context.Context, att Attestation) (*Identity, error)
}

// Registry dispatches to the verifier for a named platform.
type Registry struct {
	verifiers map[string]Verifier
}

// NewRegistry builds a Registry from the given verifiers.
func NewRegistry(vs ...Verifier) *Registry {
	r := &Registry{verifiers: make(map[string]Verifier, len(vs))}
	for _, v := range vs {
		r.verifiers[v.Platform()] = v
	}
	return r
}

// Platforms lists the registered platform names.
func (r *Registry) Platforms() []string {
	out := make([]string, 0, len(r.verifiers))
	for p := range r.verifiers {
		out = append(out, p)
	}
	return out
}

// Verify dispatches to the verifier for platform.
func (r *Registry) Verify(ctx context.Context, platform string, att Attestation) (*Identity, error) {
	v, ok := r.verifiers[platform]
	if !ok {
		return nil, ErrUnsupportedPlatform
	}
	return v.Verify(ctx, att)
}
