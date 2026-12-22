package store

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	capi "github.com/hashicorp/consul/api"
)

// Consul implements Store on Consul's KV endpoint.
//
// Two indexes are maintained:
//
//	<prefix>/names/<fqdn>              -> Record   (authoritative, CAS-guarded)
//	<prefix>/instances/<platform>/<id> -> fqdn     (lookup for idempotent retry)
//
// The names index is the one that enforces uniqueness. The instances index is
// a convenience pointer and is written second; a crash between the two leaves
// a claimed name with no pointer, which the next enrollment attempt from the
// same instance repairs because the name is derived deterministically.
type Consul struct {
	kv     *capi.KV
	prefix string
}

// NewConsul builds a store rooted at prefix, e.g. "enrolld".
func NewConsul(cfg *capi.Config, prefix string) (*Consul, error) {
	client, err := capi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("consul client: %w", err)
	}
	return &Consul{kv: client.KV(), prefix: strings.Trim(prefix, "/")}, nil
}

func (c *Consul) nameKey(fqdn string) string {
	return path.Join(c.prefix, "names", strings.ToLower(fqdn))
}

func (c *Consul) instKey(platform, instanceID string) string {
	return path.Join(c.prefix, "instances", platform, instanceID)
}

func (c *Consul) opts(ctx context.Context) *capi.QueryOptions {
	return (&capi.QueryOptions{}).WithContext(ctx)
}

func (c *Consul) wopts(ctx context.Context) *capi.WriteOptions {
	return (&capi.WriteOptions{}).WithContext(ctx)
}

// ByFQDN implements Store.
func (c *Consul) ByFQDN(ctx context.Context, fqdn string) (*Record, error) {
	pair, _, err := c.kv.Get(c.nameKey(fqdn), c.opts(ctx))
	if err != nil {
		return nil, fmt.Errorf("consul get name: %w", err)
	}
	if pair == nil {
		return nil, ErrNotFound
	}
	var rec Record
	if err := json.Unmarshal(pair.Value, &rec); err != nil {
		return nil, fmt.Errorf("decoding record %s: %w", fqdn, err)
	}
	return &rec, nil
}

// ByInstance implements Store.
func (c *Consul) ByInstance(ctx context.Context, platform, instanceID string) (*Record, error) {
	pair, _, err := c.kv.Get(c.instKey(platform, instanceID), c.opts(ctx))
	if err != nil {
		return nil, fmt.Errorf("consul get instance: %w", err)
	}
	if pair == nil {
		return nil, ErrNotFound
	}
	return c.ByFQDN(ctx, string(pair.Value))
}

// Claim implements Store.
func (c *Consul) Claim(ctx context.Context, rec *Record) (bool, error) {
	body, err := json.Marshal(rec)
	if err != nil {
		return false, fmt.Errorf("encoding record: %w", err)
	}

	// ModifyIndex 0 means "create only if absent". This is the whole
	// concurrency story: two nodes racing for one name, exactly one wins.
	ok, _, err := c.kv.CAS(&capi.KVPair{
		Key:         c.nameKey(rec.FQDN),
		Value:       body,
		ModifyIndex: 0,
	}, c.wopts(ctx))
	if err != nil {
		return false, fmt.Errorf("consul cas: %w", err)
	}

	if !ok {
		// Name exists. If it is ours already, this is a retry, not a
		// collision — treat it as success and refresh the record.
		existing, err := c.ByFQDN(ctx, rec.FQDN)
		if err != nil {
			return false, err
		}
		if existing.InstanceID != rec.InstanceID || existing.Platform != rec.Platform {
			return false, nil
		}
		if _, err := c.kv.Put(&capi.KVPair{
			Key:   c.nameKey(rec.FQDN),
			Value: body,
		}, c.wopts(ctx)); err != nil {
			return false, fmt.Errorf("consul refresh: %w", err)
		}
	}

	if _, err := c.kv.Put(&capi.KVPair{
		Key:   c.instKey(rec.Platform, rec.InstanceID),
		Value: []byte(rec.FQDN),
	}, c.wopts(ctx)); err != nil {
		return false, fmt.Errorf("consul put instance index: %w", err)
	}
	return true, nil
}

// Touch implements Store.
func (c *Consul) Touch(ctx context.Context, platform, instanceID string) error {
	rec, err := c.ByInstance(ctx, platform, instanceID)
	if err != nil {
		return err
	}
	rec.LastSeenAt = time.Now().UTC()
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = c.kv.Put(&capi.KVPair{Key: c.nameKey(rec.FQDN), Value: body}, c.wopts(ctx))
	return err
}

// Release implements Store.
func (c *Consul) Release(ctx context.Context, platform, instanceID string) error {
	rec, err := c.ByInstance(ctx, platform, instanceID)
	if err != nil {
		return err
	}
	// Delete the name first: a crash here leaves an orphan pointer, which is
	// harmless and self-repairing. The reverse would leak the name forever.
	if _, err := c.kv.Delete(c.nameKey(rec.FQDN), c.wopts(ctx)); err != nil {
		return fmt.Errorf("consul delete name: %w", err)
	}
	if _, err := c.kv.Delete(c.instKey(platform, instanceID), c.wopts(ctx)); err != nil {
		return fmt.Errorf("consul delete instance index: %w", err)
	}
	return nil
}

// List implements Store.
func (c *Consul) List(ctx context.Context) ([]*Record, error) {
	pairs, _, err := c.kv.List(path.Join(c.prefix, "names")+"/", c.opts(ctx))
	if err != nil {
		return nil, fmt.Errorf("consul list: %w", err)
	}
	out := make([]*Record, 0, len(pairs))
	for _, p := range pairs {
		var rec Record
		if err := json.Unmarshal(p.Value, &rec); err != nil {
			continue // skip corrupt entries rather than failing the whole list
		}
		out = append(out, &rec)
	}
	return out, nil
}
