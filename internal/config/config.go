// Package config loads and validates the JSON configuration for ds-updater.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/rebmit/ds-updater/internal/provider"
)

const (
	DefaultResolver = "tls://9.9.9.9:853"
	DefaultTimeout  = 15 * time.Second
)

// Duration is a time.Duration encoded as a Go duration string in JSON (e.g. "15s").
type Duration time.Duration

// UnmarshalText parses a Go duration string.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// MarshalText formats the duration as a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// Config is the top-level JSON configuration for ds-updater.
type Config struct {
	Resolver  string                     `json:"resolver,omitempty"`
	Timeout   Duration                   `json:"timeout,omitempty"`
	Providers map[string]json.RawMessage `json:"providers"`
	Domains   []DomainConfig             `json:"domains"`
}

// DomainConfig binds a managed domain to a configured registrar provider.
type DomainConfig struct {
	Name        string  `json:"name"`
	Provider    string  `json:"provider"`
	DigestTypes []uint8 `json:"digestTypes,omitempty"`
}

type providerHeader struct {
	Type string `json:"type"`
}

// Load reads, decodes, applies defaults to, and validates a JSON config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}
	return Parse(data)
}

// Parse decodes, applies defaults to, and validates a JSON config blob.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: decode: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("config: unexpected trailing data after JSON object")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults populates omitted optional fields with defaults.
func (c *Config) ApplyDefaults() {
	if c.Resolver == "" {
		c.Resolver = DefaultResolver
	}
	if c.Timeout == 0 {
		c.Timeout = Duration(DefaultTimeout)
	}
	for i := range c.Domains {
		c.Domains[i].Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Domains[i].Name)), ".")
	}
}

// Validate checks all configuration fields.
func (c *Config) Validate() error {
	resolverAddr := c.Resolver
	if after, ok := strings.CutPrefix(resolverAddr, "tls://"); ok {
		resolverAddr = after
	} else if after, ok := strings.CutPrefix(resolverAddr, "tcp://"); ok {
		resolverAddr = after
	}
	if _, _, err := net.SplitHostPort(resolverAddr); err != nil {
		return fmt.Errorf("config: invalid resolver %q (expected [tls://|tcp://]host:port): %w", c.Resolver, err)
	}
	if time.Duration(c.Timeout) <= 0 {
		return fmt.Errorf("config: timeout must be positive, got %s", time.Duration(c.Timeout))
	}
	if len(c.Providers) == 0 {
		return errors.New("config: providers must contain at least one provider")
	}
	for name, raw := range c.Providers {
		if strings.TrimSpace(name) == "" {
			return errors.New("config: provider name must not be empty")
		}
		var hdr providerHeader
		if err := json.Unmarshal(raw, &hdr); err != nil {
			return fmt.Errorf("config: provider %q: decode type: %w", name, err)
		}
		if hdr.Type == "" {
			return fmt.Errorf("config: provider %q: missing required field \"type\"", name)
		}
	}
	if len(c.Domains) == 0 {
		return errors.New("config: domains must contain at least one domain")
	}
	seen := make(map[string]struct{}, len(c.Domains))
	for i, d := range c.Domains {
		if d.Name == "" || !isValidDomain(d.Name) {
			return fmt.Errorf("config: domains[%d]: invalid domain name %q", i, d.Name)
		}
		if _, dup := seen[d.Name]; dup {
			return fmt.Errorf("config: duplicate domain %q", d.Name)
		}
		seen[d.Name] = struct{}{}
		if d.Provider == "" {
			return fmt.Errorf("config: domains[%d] (%s): provider is required", i, d.Name)
		}
		if _, ok := c.Providers[d.Provider]; !ok {
			return fmt.Errorf("config: domains[%d] (%s): unknown provider %q", i, d.Name, d.Provider)
		}
		for _, dt := range d.DigestTypes {
			if dt == 0 {
				return fmt.Errorf("config: domains[%d] (%s): invalid digestType 0", i, d.Name)
			}
		}
	}
	return nil
}

// BuildProviders instantiates all configured providers via the provider registry.
func (c *Config) BuildProviders() (map[string]provider.Provider, error) {
	out := make(map[string]provider.Provider, len(c.Providers))
	for name, raw := range c.Providers {
		var hdr providerHeader
		if err := json.Unmarshal(raw, &hdr); err != nil {
			return nil, fmt.Errorf("config: provider %q: decode type: %w", name, err)
		}
		p, err := provider.Build(hdr.Type, name, raw)
		if err != nil {
			return nil, err
		}
		out[name] = p
	}
	return out, nil
}

func isValidDomain(name string) bool {
	if strings.ContainsAny(name, " \t\r\n") {
		return false
	}
	labels := dns.SplitDomainName(name)
	if len(labels) < 2 {
		return false
	}
	_, ok := dns.IsDomainName(name)
	return ok
}
