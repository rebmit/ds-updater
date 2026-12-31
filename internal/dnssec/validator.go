// Package dnssec performs independent DNSSEC chain-of-trust validation from
// the IANA Root Trust Anchors down to a target domain's parent DS, DNSKEY,
// and CDS RRsets.
package dnssec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/rebmit/ds-updater/internal/provider"
)

// DefaultRootAnchors contains the official IANA Root Zone KSK trust anchors
// (KSK-2017 key tag 20326 and KSK-2024 key tag 38696).
var DefaultRootAnchors = []provider.DSRecord{
	{
		KeyTag:     20326,
		Algorithm:  dns.RSASHA256,
		DigestType: dns.SHA256,
		Digest:     "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
	},
	{
		KeyTag:     38696,
		Algorithm:  dns.RSASHA256,
		DigestType: dns.SHA256,
		Digest:     "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
	},
}

// Querier executes a DNS query with DNSSEC OK (DO=1) enabled.
type Querier interface {
	Exchange(ctx context.Context, qname string, qtype uint16) (*dns.Msg, error)
}

// ResolverQuerier sends recursive DNSSEC-enabled queries to a single resolver
// over UDP with automatic TCP fallback on truncation.
type ResolverQuerier struct {
	Address string
	Timeout time.Duration
}

// Exchange queries the configured resolver for (qname, qtype) with DO=1.
// Address may be "host:port" (UDP with TCP fallback), "tcp://host:port", or
// "tls://host:port" (DNS-over-TLS).
func (q *ResolverQuerier) Exchange(ctx context.Context, qname string, qtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(qname), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(4096, true)

	timeout := q.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	if addr, ok := strings.CutPrefix(q.Address, "tls://"); ok {
		tlsClient := &dns.Client{Net: "tcp-tls", Timeout: timeout}
		resp, _, err := tlsClient.ExchangeContext(ctx, msg, addr)
		return resp, err
	}
	if addr, ok := strings.CutPrefix(q.Address, "tcp://"); ok {
		tcpClient := &dns.Client{Net: "tcp", Timeout: timeout}
		resp, _, err := tcpClient.ExchangeContext(ctx, msg, addr)
		return resp, err
	}

	udpClient := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := udpClient.ExchangeContext(ctx, msg, q.Address)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: timeout}
		resp, _, err = tcpClient.ExchangeContext(ctx, msg, q.Address)
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// DomainState holds the cryptographically validated DNSSEC state of a domain.
type DomainState struct {
	Domain   string
	ParentDS []provider.DSRecord
	DNSKEYs  []*dns.DNSKEY
	CDS      []provider.DSRecord
}

// Validator verifies the full DNSSEC chain of trust from RootAnchors down to
// a target domain's parent DS, DNSKEY, and CDS records.
type Validator struct {
	Querier     Querier
	RootAnchors []provider.DSRecord
	Now         func() time.Time
	Logger      *slog.Logger
}

// NewValidator returns a Validator backed by a ResolverQuerier using
// DefaultRootAnchors.
func NewValidator(resolverAddr string, timeout time.Duration) *Validator {
	return &Validator{
		Querier: &ResolverQuerier{
			Address: resolverAddr,
			Timeout: timeout,
		},
		RootAnchors: append([]provider.DSRecord(nil), DefaultRootAnchors...),
		Now:         time.Now,
	}
}

// Validate walks the DNSSEC chain of trust from the root zone "." down to
// domain, verifying every DNSKEY and DS RRset signature along the path, and
// then fetches and verifies the domain's CDS RRset (if present).
func (v *Validator) Validate(ctx context.Context, domain string) (*DomainState, error) {
	if v.Querier == nil {
		return nil, errors.New("dnssec: nil querier")
	}
	anchors := v.RootAnchors
	if len(anchors) == 0 {
		anchors = DefaultRootAnchors
	}
	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	fqdn := strings.ToLower(dns.Fqdn(strings.TrimSpace(domain)))
	zones := zoneChain(fqdn)
	if len(zones) < 3 {
		return nil, fmt.Errorf("dnssec: domain %q must have at least two labels", domain)
	}

	trustedDS := anchors
	var parentDS []provider.DSRecord
	var currentKeys []*dns.DNSKEY

	for i, zone := range zones {
		if v.Logger != nil {
			v.Logger.Debug("validating DNSKEY", "zone", zone, "trustedDS", len(trustedDS))
		}
		keys, err := v.fetchAndVerifyDNSKEY(ctx, zone, trustedDS, now)
		if err != nil {
			return nil, fmt.Errorf("dnssec: validate %s DNSKEY: %w", zone, err)
		}
		currentKeys = keys

		if i == len(zones)-1 {
			break
		}

		nextZone := zones[i+1]
		if v.Logger != nil {
			v.Logger.Debug("validating delegation DS", "parent", zone, "child", nextZone)
		}
		nextDS, err := v.fetchAndVerifyDS(ctx, zone, nextZone, currentKeys, now)
		if err != nil {
			return nil, fmt.Errorf("dnssec: validate %s DS (signed by %s): %w", nextZone, zone, err)
		}
		trustedDS = nextDS
		if i == len(zones)-2 {
			parentDS = nextDS
		}
	}

	if v.Logger != nil {
		v.Logger.Debug("validating CDS", "zone", fqdn)
	}
	cds, err := v.fetchAndVerifyCDS(ctx, fqdn, currentKeys, now)
	if err != nil {
		return nil, fmt.Errorf("dnssec: validate %s CDS: %w", fqdn, err)
	}

	return &DomainState{
		Domain:   strings.TrimSuffix(fqdn, "."),
		ParentDS: parentDS,
		DNSKEYs:  currentKeys,
		CDS:      cds,
	}, nil
}

// MatchesDNSKEY reports whether rec matches any non-revoked zone key in keys.
func MatchesDNSKEY(rec provider.DSRecord, keys []*dns.DNSKEY) bool {
	target := rec.Key()
	for _, k := range keys {
		if !isActiveZoneKey(k) {
			continue
		}
		if k.KeyTag() != target.KeyTag || k.Algorithm != target.Algorithm {
			continue
		}
		ds := k.ToDS(target.DigestType)
		if ds == nil {
			continue
		}
		if strings.EqualFold(ds.Digest, target.Digest) {
			return true
		}
	}
	return false
}

func (v *Validator) fetchAndVerifyDNSKEY(ctx context.Context, zone string, trustedDS []provider.DSRecord, now time.Time) ([]*dns.DNSKEY, error) {
	resp, err := v.Querier.Exchange(ctx, zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("unexpected rcode %s", dns.RcodeToString[resp.Rcode])
	}

	var keyRRs []dns.RR
	var keys []*dns.DNSKEY
	var sigs []*dns.RRSIG
	for _, rr := range resp.Answer {
		if !strings.EqualFold(rr.Header().Name, zone) {
			continue
		}
		switch r := rr.(type) {
		case *dns.DNSKEY:
			keyRRs = append(keyRRs, r)
			keys = append(keys, r)
		case *dns.RRSIG:
			if r.TypeCovered == dns.TypeDNSKEY && strings.EqualFold(r.SignerName, zone) {
				sigs = append(sigs, r)
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("empty DNSKEY RRset")
	}
	if len(sigs) == 0 {
		return nil, errors.New("missing RRSIG for DNSKEY RRset")
	}

	// Only keys authenticated by trustedDS may anchor the DNSKEY RRset signature.
	var anchorKeys []*dns.DNSKEY
	for _, k := range keys {
		if !isActiveZoneKey(k) {
			continue
		}
		for _, ds := range trustedDS {
			if MatchesDNSKEY(ds, []*dns.DNSKEY{k}) {
				anchorKeys = append(anchorKeys, k)
				break
			}
		}
	}
	if len(anchorKeys) == 0 {
		return nil, errors.New("no DNSKEY matches trusted parent DS")
	}

	if err := verifyRRset(keyRRs, sigs, anchorKeys, now); err != nil {
		return nil, err
	}
	return keys, nil
}

func (v *Validator) fetchAndVerifyDS(ctx context.Context, parentZone, childZone string, parentKeys []*dns.DNSKEY, now time.Time) ([]provider.DSRecord, error) {
	resp, err := v.Querier.Exchange(ctx, childZone, dns.TypeDS)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("unexpected rcode %s", dns.RcodeToString[resp.Rcode])
	}

	var dsRRs []dns.RR
	var out []provider.DSRecord
	var sigs []*dns.RRSIG
	for _, rr := range resp.Answer {
		if !strings.EqualFold(rr.Header().Name, childZone) {
			continue
		}
		switch r := rr.(type) {
		case *dns.DS:
			dsRRs = append(dsRRs, r)
			out = append(out, provider.DSRecord{
				KeyTag:     r.KeyTag,
				Algorithm:  r.Algorithm,
				DigestType: r.DigestType,
				Digest:     r.Digest,
			}.Normalized())
		case *dns.RRSIG:
			if r.TypeCovered == dns.TypeDS && strings.EqualFold(r.SignerName, parentZone) {
				sigs = append(sigs, r)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty DS RRset (unsigned delegation)")
	}
	if len(sigs) == 0 {
		return nil, errors.New("missing RRSIG for DS RRset")
	}
	if err := verifyRRset(dsRRs, sigs, parentKeys, now); err != nil {
		return nil, err
	}
	return out, nil
}

func (v *Validator) fetchAndVerifyCDS(ctx context.Context, zone string, zoneKeys []*dns.DNSKEY, now time.Time) ([]provider.DSRecord, error) {
	resp, err := v.Querier.Exchange(ctx, zone, dns.TypeCDS)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("unexpected rcode %s", dns.RcodeToString[resp.Rcode])
	}

	var cdsRRs []dns.RR
	var out []provider.DSRecord
	var sigs []*dns.RRSIG
	for _, rr := range resp.Answer {
		if !strings.EqualFold(rr.Header().Name, zone) {
			continue
		}
		switch r := rr.(type) {
		case *dns.CDS:
			cdsRRs = append(cdsRRs, r)
			out = append(out, provider.DSRecord{
				KeyTag:     r.KeyTag,
				Algorithm:  r.Algorithm,
				DigestType: r.DigestType,
				Digest:     r.Digest,
			}.Normalized())
		case *dns.RRSIG:
			if r.TypeCovered == dns.TypeCDS && strings.EqualFold(r.SignerName, zone) {
				sigs = append(sigs, r)
			}
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	if len(sigs) == 0 {
		return nil, errors.New("missing RRSIG for CDS RRset")
	}
	if err := verifyRRset(cdsRRs, sigs, zoneKeys, now); err != nil {
		return nil, err
	}
	return out, nil
}

func verifyRRset(rrset []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, now time.Time) error {
	var lastErr error
	for _, sig := range sigs {
		if !sig.ValidityPeriod(now) {
			lastErr = fmt.Errorf("RRSIG keyTag=%d outside validity window", sig.KeyTag)
			continue
		}
		for _, k := range keys {
			if !isActiveZoneKey(k) {
				continue
			}
			if k.KeyTag() != sig.KeyTag || k.Algorithm != sig.Algorithm {
				continue
			}
			if err := sig.Verify(k, rrset); err == nil {
				return nil
			} else {
				lastErr = fmt.Errorf("RRSIG keyTag=%d verify failed: %w", sig.KeyTag, err)
			}
		}
	}
	if lastErr == nil {
		return errors.New("no matching DNSKEY found for RRSIG")
	}
	return lastErr
}

func isActiveZoneKey(k *dns.DNSKEY) bool {
	return k != nil && k.Protocol == 3 && (k.Flags&dns.ZONE) != 0 && (k.Flags&dns.REVOKE) == 0
}

// zoneChain returns the ordered list of zones from "." down to fqdn, e.g.
// [".", "com.", "example.com."].
func zoneChain(fqdn string) []string {
	labels := dns.SplitDomainName(fqdn)
	zones := make([]string, 0, len(labels)+1)
	zones = append(zones, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		zones = append(zones, strings.ToLower(strings.Join(labels[i:], ".")+"."))
	}
	return zones
}
