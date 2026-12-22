// Package store persists name allocations.
//
// Consul KV is the backing store so that enrolld itself stays stateless and
// can run as a scaled Nomad service. Atomicity comes from Consul's
// check-and-set, not from a lock held in this process.
package main

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("store: not found")

// Record is one enrolled node.
type Record struct {
	FQDN       string    `json:"fqdn"`
	Role       string    `json:"role"`
	Platform   string    `json:"platform"`
	Region     string    `json:"region"`
	Zone       string    `json:"zone,omitempty"`
	Country    string    `json:"country,omitempty"`
	InstanceID string    `json:"instance_id"`
	Account    string    `json:"account"`
	Datacenter string    `json:"datacenter"`
	EnrolledAt time.Time `json:"enrolled_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// Store persists and looks up name allocations.
type Store interface {
	// ByInstance returns the record for a platform/instance pair.
	// Returns ErrNotFound if the instance has never enrolled.
	ByInstance(ctx context.Context, platform, instanceID string) (*Record, error)

	// ByFQDN returns the record holding a name, if any.
	ByFQDN(ctx context.Context, fqdn string) (*Record, error)

	// Claim atomically reserves fqdn for rec. It returns false without error
	// when the name is already held by a different instance, which is the
	// caller's signal to try the next candidate name.
	Claim(ctx context.Context, rec *Record) (bool, error)

	// Touch updates LastSeenAt for an existing record.
	Touch(ctx context.Context, platform, instanceID string) error

	// Release removes a record and frees its name.
	Release(ctx context.Context, platform, instanceID string) error

	// List returns every record, for reconciliation and the nodes endpoint.
	List(ctx context.Context) ([]*Record, error)
}
