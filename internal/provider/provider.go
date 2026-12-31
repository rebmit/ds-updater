// Package provider defines the registrar abstraction for managing parent-zone
// DNSSEC Delegation Signer (DS) records and a registry for provider backends.
package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// DSKey uniquely identifies a DS record's cryptographic tuple (excluding any
// provider-specific opaque record ID).
type DSKey struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string // uppercase hex
}

// DSRecord represents a normalized DNSSEC Delegation Signer (DS) record.
type DSRecord struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string // uppercase hex
	ProviderID string // optional opaque ID for registrars that delete by ID
}

// Normalized returns a copy of r with Digest trimmed and uppercased.
func (r DSRecord) Normalized() DSRecord {
	r.Digest = strings.ToUpper(strings.TrimSpace(r.Digest))
	return r
}

// Key returns the normalized DSKey for set/map comparisons.
func (r DSRecord) Key() DSKey {
	n := r.Normalized()
	return DSKey{
		KeyTag:     n.KeyTag,
		Algorithm:  n.Algorithm,
		DigestType: n.DigestType,
		Digest:     n.Digest,
	}
}

// Equal reports whether r and other represent the same DS record value.
func (r DSRecord) Equal(other DSRecord) bool {
	return r.Key() == other.Key()
}

// IsDelete reports whether r is the RFC 8078 Section 4 DNSSEC deletion signal
// (keyTag=0, algorithm=0, digestType=0, digest=00).
func (r DSRecord) IsDelete() bool {
	n := r.Normalized()
	return n.KeyTag == 0 && n.Algorithm == 0 && n.DigestType == 0 && (n.Digest == "00" || n.Digest == "0")
}

// String formats the DS record in standard DNS presentation format.
func (r DSRecord) String() string {
	n := r.Normalized()
	return fmt.Sprintf("%d %d %d %s", n.KeyTag, n.Algorithm, n.DigestType, n.Digest)
}

// Provider manages DS records for domains at a registrar or parent operator.
type Provider interface {
	// Name returns the configured instance name of this provider.
	Name() string
	// ListDS returns the DS records currently configured at the registrar for domain.
	ListDS(ctx context.Context, domain string) ([]DSRecord, error)
	// AddDS adds a single DS record for domain at the registrar.
	AddDS(ctx context.Context, domain string, record DSRecord) error
	// DeleteDS removes a single DS record for domain at the registrar.
	DeleteDS(ctx context.Context, domain string, record DSRecord) error
}

// Factory constructs a Provider instance from its configured name and raw JSON config.
type Factory func(name string, raw json.RawMessage) (Provider, error)

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Factory)
)

// Register associates a provider type name (e.g. "namesilo") with its factory.
// It panics if typ is empty, factory is nil, or typ is already registered.
func Register(typ string, factory Factory) {
	if typ == "" {
		panic("provider: empty type name")
	}
	if factory == nil {
		panic("provider: nil factory")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[typ]; exists {
		panic(fmt.Sprintf("provider: duplicate registration for type %q", typ))
	}
	registry[typ] = factory
}

// Build constructs a Provider of the given type using the registered factory.
func Build(typ, name string, raw json.RawMessage) (Provider, error) {
	registryMu.RLock()
	factory, ok := registry[typ]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("provider %q: unknown provider type %q (registered: %s)", name, typ, strings.Join(Types(), ", "))
	}
	return factory(name, raw)
}

// Types returns the sorted list of registered provider type names.
func Types() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
