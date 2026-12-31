# ds-updater

`ds-updater` is a stateless DNSSEC Delegation Signer (DS) updater for domains
whose registry and registrar do not automate [RFC 7344] / [RFC 8078] `CDS`
updates. It verifies each domain's DNSSEC chain of trust end-to-end and
reconciles parent-zone DS records via a pluggable registrar provider interface.

## Features

- **End-to-end DNSSEC validation**: verifies `DNSKEY`, `DS`, and `CDS`
  signatures down the delegation chain over UDP/TCP or DNS-over-TLS (`tls://`).
- **Stateless two-phase rollover**: supports both rollover-only and continuous
  `CDS` publication, adding new DS records first and removing retired ones
  after parent propagation and key retirement.
- **Safety guards**: verifies each `CDS` against an active `DNSKEY`, blocks
  [RFC 8078] delete signals (`0 0 0 00`), and preserves at least one active
  parent-propagated DS record.
- **Pluggable providers**: ships with a NameSilo API v1 backend (`namesilo`)
  behind a `provider.Provider` interface.

## Usage

```sh
# Validate a domain's live DNSSEC chain of trust and CDS records (no config/API key needed)
ds-updater validate example.com [--resolver tls://9.9.9.9:853]

# Run a single reconciliation pass (invoke periodically via systemd.timer or cron)
ds-updater sync --config /etc/ds-updater/config.json [--dry-run] [--debug]
```

## Configuration

JSON configuration (`config.json`):

```json
{
  "resolver": "tls://9.9.9.9:853",
  "timeout": "15s",
  "providers": {
    "namesilo": {
      "type": "namesilo",
      "apiKeyPath": "/run/secrets/namesilo-api-key"
    }
  },
  "domains": [
    {
      "name": "example.com",
      "provider": "namesilo",
      "digestTypes": [2]
    }
  ]
}
```

- `resolver`: optional DNSSEC-capable recursive resolver (`host:port` for UDP
  with TCP fallback, `tcp://host:port`, or `tls://host:port`; default
  `tls://9.9.9.9:853`). `timeout` sets the per-query DNS timeout (default `15s`).
- `providers.<name>`: configures a named registrar backend. For `namesilo`,
  set exactly one of `apiKeyPath` or `apiKeyEnv`. Optional `baseUrl` (defaults
  to `https://www.namesilo.com/api`) and `timeout` (defaults to `30s`) are also
  supported.
- `domains[].name`: delegated DNSSEC-signed zone apex (e.g. `example.com`).
- `domains[].digestTypes`: optional allowlist of managed DS digest types (e.g.
  `[2]` for SHA-256). Digest types outside this list are left untouched; when
  omitted, all digest types published in `CDS` are managed.

## Build & Test

```sh
go build ./cmd/ds-updater
go test -race ./...
```

[RFC 7344]: https://www.rfc-editor.org/rfc/rfc7344
[RFC 8078]: https://www.rfc-editor.org/rfc/rfc8078
