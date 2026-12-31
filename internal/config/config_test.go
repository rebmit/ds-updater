package config

import (
	"testing"
	"time"

	_ "github.com/rebmit/ds-updater/internal/provider/namesilo"
)

func TestParseValidConfig(t *testing.T) {
	raw := []byte(`{
		"resolver": "tls://9.9.9.9:853",
		"timeout": "10s",
		"providers": {
			"ns": {
				"type": "namesilo",
				"apiKeyPath": "/run/secrets/namesilo"
			}
		},
		"domains": [
			{
				"name": "EXAMPLE.COM.",
				"provider": "ns",
				"digestTypes": [2]
			}
		]
	}`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Resolver != "tls://9.9.9.9:853" {
		t.Fatalf("unexpected resolver: %q", cfg.Resolver)
	}
	if time.Duration(cfg.Timeout) != 10*time.Second {
		t.Fatalf("unexpected timeout: %s", time.Duration(cfg.Timeout))
	}
	if cfg.Domains[0].Name != "example.com" {
		t.Fatalf("domain not normalized: %q", cfg.Domains[0].Name)
	}
	providers, err := cfg.BuildProviders()
	if err != nil {
		t.Fatalf("BuildProviders: %v", err)
	}
	if providers["ns"].Name() != "ns" {
		t.Fatalf("unexpected provider name: %q", providers["ns"].Name())
	}
}

func TestParseRejectsUnknownAndInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "unknown top-level field",
			raw:  `{"unknown": true, "providers": {"ns": {"type": "namesilo"}}, "domains": [{"name": "example.com", "provider": "ns"}]}`,
		},
		{
			name: "missing provider ref",
			raw:  `{"providers": {"ns": {"type": "namesilo"}}, "domains": [{"name": "example.com", "provider": "other"}]}`,
		},
		{
			name: "duplicate domain",
			raw:  `{"providers": {"ns": {"type": "namesilo"}}, "domains": [{"name": "example.com", "provider": "ns"}, {"name": "example.com.", "provider": "ns"}]}`,
		},
		{
			name: "single-label domain",
			raw:  `{"providers": {"ns": {"type": "namesilo"}}, "domains": [{"name": "com", "provider": "ns"}]}`,
		},
		{
			name: "bad resolver",
			raw:  `{"resolver": "1.1.1.1", "providers": {"ns": {"type": "namesilo"}}, "domains": [{"name": "example.com", "provider": "ns"}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
