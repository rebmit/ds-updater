package reconcile

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"github.com/rebmit/ds-updater/internal/dnssec"
	"github.com/rebmit/ds-updater/internal/provider"
)

func genKey(t *testing.T, owner string) *dns.DNSKEY {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(owner), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	if _, err := k.Generate(256); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func keyDS(k *dns.DNSKEY, digestType uint8) provider.DSRecord {
	d := k.ToDS(digestType)
	return provider.DSRecord{
		KeyTag:     d.KeyTag,
		Algorithm:  d.Algorithm,
		DigestType: d.DigestType,
		Digest:     d.Digest,
	}.Normalized()
}

func TestRolloverLifecycle(t *testing.T) {
	kOld := genKey(t, "example.com.")
	kNew := genKey(t, "example.com.")
	dsOld := keyDS(kOld, dns.SHA256)
	dsNew := keyDS(kNew, dns.SHA256)

	// Stage 1: Steady state (no CDS).
	p, err := ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld},
	}, []provider.DSRecord{dsOld}, Options{})
	if err != nil || p.Changed() {
		t.Fatalf("stage 1: expected no-op, got plan=%+v err=%v", p, err)
	}

	// Stage 2: Rollover submission (CDS=dsNew, DNSKEY={old,new}, Parent/Reg={old}).
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld, kNew},
		CDS:      []provider.DSRecord{dsNew},
	}, []provider.DSRecord{dsOld}, Options{})
	if err != nil {
		t.Fatalf("stage 2: %v", err)
	}
	if len(p.ToAdd) != 1 || !p.ToAdd[0].Equal(dsNew) || len(p.ToDelete) != 0 {
		t.Fatalf("stage 2: expected add dsNew only, got add=%+v del=%+v", p.ToAdd, p.ToDelete)
	}

	// Stage 3: Mid-rollover after restart (dsNew added to registrar & parent, kOld still in DNSKEY).
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld, dsNew},
		DNSKEYs:  []*dns.DNSKEY{kOld, kNew},
		CDS:      []provider.DSRecord{dsNew},
	}, []provider.DSRecord{dsOld, dsNew}, Options{})
	if err != nil || p.Changed() {
		t.Fatalf("stage 3: expected no-op while kOld still in DNSKEY, got plan=%+v err=%v", p, err)
	}

	// Stage 4: Knot finished rollover (CDS empty, kOld removed from DNSKEY, parent & reg have {old,new}).
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld, dsNew},
		DNSKEYs:  []*dns.DNSKEY{kNew},
	}, []provider.DSRecord{dsOld, dsNew}, Options{})
	if err != nil {
		t.Fatalf("stage 4: %v", err)
	}
	if len(p.ToAdd) != 0 || len(p.ToDelete) != 1 || !p.ToDelete[0].Equal(dsOld) {
		t.Fatalf("stage 4: expected delete dsOld only, got add=%+v del=%+v", p.ToAdd, p.ToDelete)
	}
}

func TestAlwaysModeLifecycle(t *testing.T) {
	kOld := genKey(t, "example.com.")
	kNew := genKey(t, "example.com.")
	dsOld := keyDS(kOld, dns.SHA256)
	dsNew := keyDS(kNew, dns.SHA256)

	// Steady state with always-published CDS.
	p, err := ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld},
		CDS:      []provider.DSRecord{dsOld},
	}, []provider.DSRecord{dsOld}, Options{})
	if err != nil || p.Changed() {
		t.Fatalf("always steady: expected no-op, got plan=%+v err=%v", p, err)
	}

	// Rollover complete in always mode: CDS=dsNew, DNSKEY={kNew}, Parent/Reg={old,new}.
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld, dsNew},
		DNSKEYs:  []*dns.DNSKEY{kNew},
		CDS:      []provider.DSRecord{dsNew},
	}, []provider.DSRecord{dsOld, dsNew}, Options{})
	if err != nil {
		t.Fatalf("always cleanup: %v", err)
	}
	if len(p.ToAdd) != 0 || len(p.ToDelete) != 1 || !p.ToDelete[0].Equal(dsOld) {
		t.Fatalf("always cleanup: expected delete dsOld, got add=%+v del=%+v", p.ToAdd, p.ToDelete)
	}

	// Same-key digest upgrade in always mode (SHA-256 -> SHA-384).
	dsNew384 := keyDS(kNew, dns.SHA384)
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsNew, dsNew384},
		DNSKEYs:  []*dns.DNSKEY{kNew},
		CDS:      []provider.DSRecord{dsNew384},
	}, []provider.DSRecord{dsNew, dsNew384}, Options{})
	if err != nil {
		t.Fatalf("digest upgrade: %v", err)
	}
	if len(p.ToDelete) != 1 || !p.ToDelete[0].Equal(dsNew) {
		t.Fatalf("digest upgrade: expected delete old SHA-256 DS, got del=%+v", p.ToDelete)
	}
}

func TestDigestTypesAllowlistPreservesUnmanagedTypes(t *testing.T) {
	kOld := genKey(t, "example.com.")
	kNew := genKey(t, "example.com.")
	dsOld256 := keyDS(kOld, dns.SHA256)
	dsOld384 := keyDS(kOld, dns.SHA384)
	dsNew256 := keyDS(kNew, dns.SHA256)
	dsNew384 := keyDS(kNew, dns.SHA384)

	// Continuous CDS publishes SHA-256 and SHA-384, but config only manages SHA-256 ([2]).
	// Existing SHA-384 at registrar must NOT be deleted as "superseded".
	p, err := ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsNew256, dsNew384},
		DNSKEYs:  []*dns.DNSKEY{kNew},
		CDS:      []provider.DSRecord{dsNew256, dsNew384},
	}, []provider.DSRecord{dsNew256, dsNew384}, Options{DigestTypes: []uint8{dns.SHA256}})
	if err != nil {
		t.Fatalf("allowlist steady: %v", err)
	}
	if p.Changed() {
		t.Fatalf("allowlist steady: expected no changes, got add=%+v del=%+v", p.ToAdd, p.ToDelete)
	}

	// After rollover, only retired SHA-256 should be deleted; unmanaged SHA-384 is left untouched.
	p, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld256, dsOld384, dsNew256},
		DNSKEYs:  []*dns.DNSKEY{kNew},
		CDS:      []provider.DSRecord{dsNew256, dsNew384},
	}, []provider.DSRecord{dsOld256, dsOld384, dsNew256}, Options{DigestTypes: []uint8{dns.SHA256}})
	if err != nil {
		t.Fatalf("allowlist cleanup: %v", err)
	}
	if len(p.ToAdd) != 0 || len(p.ToDelete) != 1 || !p.ToDelete[0].Equal(dsOld256) {
		t.Fatalf("allowlist cleanup: expected delete dsOld256 only, got add=%+v del=%+v", p.ToAdd, p.ToDelete)
	}
}

func TestSafetyGuards(t *testing.T) {
	kOld := genKey(t, "example.com.")
	kNew := genKey(t, "example.com.")
	dsOld := keyDS(kOld, dns.SHA256)
	dsNew := keyDS(kNew, dns.SHA256)

	// Guard 1: Refuse RFC 8078 DELETE signal.
	_, err := ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld},
		CDS:      []provider.DSRecord{{KeyTag: 0, Algorithm: 0, DigestType: 0, Digest: "00"}},
	}, []provider.DSRecord{dsOld}, Options{})
	if err == nil {
		t.Fatal("expected error for RFC 8078 delete signal")
	}

	// Guard 2: Refuse CDS that does not match any active DNSKEY.
	_, err = ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld},
		CDS:      []provider.DSRecord{dsNew},
	}, []provider.DSRecord{dsOld}, Options{})
	if err == nil {
		t.Fatal("expected error when CDS does not match DNSKEY")
	}

	// Guard 3: Refuse deleting dsOld if dsNew is not yet visible in parent DNS.
	p, err := ComputePlan(&dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld}, // dsNew not propagated to parent yet!
		DNSKEYs:  []*dns.DNSKEY{kNew},
	}, []provider.DSRecord{dsOld, dsNew}, Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.ToDelete) != 0 {
		t.Fatalf("expected no deletion until dsNew is in ParentDS, got del=%+v", p.ToDelete)
	}
}

type fakeValidator struct {
	state *dnssec.DomainState
}

func (f *fakeValidator) Validate(_ context.Context, _ string) (*dnssec.DomainState, error) {
	return f.state, nil
}

type memProvider struct {
	records []provider.DSRecord
	added   []provider.DSRecord
	deleted []provider.DSRecord
}

func (m *memProvider) Name() string { return "mem" }
func (m *memProvider) ListDS(_ context.Context, _ string) ([]provider.DSRecord, error) {
	return append([]provider.DSRecord(nil), m.records...), nil
}
func (m *memProvider) AddDS(_ context.Context, _ string, rec provider.DSRecord) error {
	m.added = append(m.added, rec)
	m.records = append(m.records, rec)
	return nil
}
func (m *memProvider) DeleteDS(_ context.Context, _ string, rec provider.DSRecord) error {
	m.deleted = append(m.deleted, rec)
	return nil
}

func TestSyncDryRunAndApply(t *testing.T) {
	kOld := genKey(t, "example.com.")
	kNew := genKey(t, "example.com.")
	dsOld := keyDS(kOld, dns.SHA256)
	dsNew := keyDS(kNew, dns.SHA256)

	v := &fakeValidator{state: &dnssec.DomainState{
		Domain:   "example.com",
		ParentDS: []provider.DSRecord{dsOld},
		DNSKEYs:  []*dns.DNSKEY{kOld, kNew},
		CDS:      []provider.DSRecord{dsNew},
	}}
	prov := &memProvider{records: []provider.DSRecord{dsOld}}
	rec := &Reconciler{Validator: v}

	if _, err := rec.Sync(context.Background(), "example.com", prov, Options{DryRun: true}); err != nil {
		t.Fatalf("Sync dry-run: %v", err)
	}
	if len(prov.added) != 0 {
		t.Fatalf("dry-run should not mutate provider, added=%+v", prov.added)
	}

	if _, err := rec.Sync(context.Background(), "example.com", prov, Options{}); err != nil {
		t.Fatalf("Sync apply: %v", err)
	}
	if len(prov.added) != 1 || !prov.added[0].Equal(dsNew) {
		t.Fatalf("expected dsNew to be added, got %+v", prov.added)
	}
}
