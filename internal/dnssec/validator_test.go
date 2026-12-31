package dnssec

import (
	"context"
	"crypto"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/rebmit/ds-updater/internal/provider"
)

type fakeQuerier struct {
	answers map[string][]dns.RR
}

func (f *fakeQuerier) key(qname string, qtype uint16) string {
	return fmt.Sprintf("%s/%d", strings.ToLower(dns.Fqdn(qname)), qtype)
}

func (f *fakeQuerier) set(qname string, qtype uint16, rrs ...dns.RR) {
	if f.answers == nil {
		f.answers = make(map[string][]dns.RR)
	}
	f.answers[f.key(qname, qtype)] = rrs
}

func (f *fakeQuerier) Exchange(_ context.Context, qname string, qtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(qname), qtype)
	msg.Rcode = dns.RcodeSuccess
	msg.Answer = append([]dns.RR(nil), f.answers[f.key(qname, qtype)]...)
	return msg, nil
}

func newECDSAKey(t *testing.T, owner string, flags uint16) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(owner), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("generate key for %s: %v", owner, err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		t.Fatalf("private key does not implement crypto.Signer")
	}
	return k, signer
}

func signRRset(t *testing.T, signerName string, k *dns.DNSKEY, priv crypto.Signer, rrset []dns.RR, inception, expiration time.Time) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
		TypeCovered: rrset[0].Header().Rrtype,
		Algorithm:   k.Algorithm,
		Labels:      uint8(dns.CountLabel(rrset[0].Header().Name)),
		OrigTtl:     3600,
		Expiration:  uint32(expiration.Unix()),
		Inception:   uint32(inception.Unix()),
		KeyTag:      k.KeyTag(),
		SignerName:  dns.Fqdn(signerName),
	}
	if err := sig.Sign(priv, rrset); err != nil {
		t.Fatalf("sign %s: %v", signerName, err)
	}
	return sig
}

func dsToProvider(d *dns.DS) provider.DSRecord {
	return provider.DSRecord{
		KeyTag:     d.KeyTag,
		Algorithm:  d.Algorithm,
		DigestType: d.DigestType,
		Digest:     d.Digest,
	}.Normalized()
}

type testChain struct {
	now          time.Time
	rootKey      *dns.DNSKEY
	rootPriv     crypto.Signer
	tldKey       *dns.DNSKEY
	tldPriv      crypto.Signer
	childOldKey  *dns.DNSKEY
	childOldPriv crypto.Signer
	childNewKey  *dns.DNSKEY
	childNewPriv crypto.Signer
	querier      *fakeQuerier
	validator    *Validator
}

func buildTestChain(t *testing.T, publishCDS bool) *testChain {
	t.Helper()
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	inc := now.Add(-1 * time.Hour)
	exp := now.Add(24 * time.Hour)

	rootKey, rootPriv := newECDSAKey(t, ".", 257)
	tldKey, tldPriv := newECDSAKey(t, "com.", 257)
	childOldKey, childOldPriv := newECDSAKey(t, "example.com.", 257)
	childNewKey, childNewPriv := newECDSAKey(t, "example.com.", 257)

	q := &fakeQuerier{}

	// Root DNSKEY
	rootRRs := []dns.RR{rootKey}
	q.set(".", dns.TypeDNSKEY, rootKey, signRRset(t, ".", rootKey, rootPriv, rootRRs, inc, exp))

	// com. DS signed by root
	tldDS := tldKey.ToDS(dns.SHA256)
	tldDS.Hdr.Name = "com."
	tldDS.Hdr.Ttl = 3600
	q.set("com.", dns.TypeDS, tldDS, signRRset(t, ".", rootKey, rootPriv, []dns.RR{tldDS}, inc, exp))

	// com. DNSKEY
	tldRRs := []dns.RR{tldKey}
	q.set("com.", dns.TypeDNSKEY, tldKey, signRRset(t, "com.", tldKey, tldPriv, tldRRs, inc, exp))

	// example.com. DS (pointing to childOldKey) signed by com.
	childOldDS := childOldKey.ToDS(dns.SHA256)
	childOldDS.Hdr.Name = "example.com."
	childOldDS.Hdr.Ttl = 3600
	q.set("example.com.", dns.TypeDS, childOldDS, signRRset(t, "com.", tldKey, tldPriv, []dns.RR{childOldDS}, inc, exp))

	// example.com. DNSKEY containing both old and new KSK, signed by childOldKey
	childKeyRRs := []dns.RR{childOldKey, childNewKey}
	q.set("example.com.", dns.TypeDNSKEY, childOldKey, childNewKey, signRRset(t, "example.com.", childOldKey, childOldPriv, childKeyRRs, inc, exp))

	if publishCDS {
		newDS := childNewKey.ToDS(dns.SHA256)
		cds := &dns.CDS{DS: *newDS}
		cds.Hdr = dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCDS, Class: dns.ClassINET, Ttl: 3600}
		q.set("example.com.", dns.TypeCDS, cds, signRRset(t, "example.com.", childOldKey, childOldPriv, []dns.RR{cds}, inc, exp))
	}

	v := &Validator{
		Querier:     q,
		RootAnchors: []provider.DSRecord{dsToProvider(rootKey.ToDS(dns.SHA256))},
		Now:         func() time.Time { return now },
	}

	return &testChain{
		now:          now,
		rootKey:      rootKey,
		rootPriv:     rootPriv,
		tldKey:       tldKey,
		tldPriv:      tldPriv,
		childOldKey:  childOldKey,
		childOldPriv: childOldPriv,
		childNewKey:  childNewKey,
		childNewPriv: childNewPriv,
		querier:      q,
		validator:    v,
	}
}

func TestValidateFullChainWithCDS(t *testing.T) {
	tc := buildTestChain(t, true)
	state, err := tc.validator.Validate(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(state.ParentDS) != 1 || !state.ParentDS[0].Equal(dsToProvider(tc.childOldKey.ToDS(dns.SHA256))) {
		t.Fatalf("unexpected ParentDS: %+v", state.ParentDS)
	}
	if len(state.DNSKEYs) != 2 {
		t.Fatalf("expected 2 DNSKEYs, got %d", len(state.DNSKEYs))
	}
	if len(state.CDS) != 1 || !state.CDS[0].Equal(dsToProvider(tc.childNewKey.ToDS(dns.SHA256))) {
		t.Fatalf("unexpected CDS: %+v", state.CDS)
	}
	if !MatchesDNSKEY(state.CDS[0], state.DNSKEYs) {
		t.Fatal("expected CDS to match validated DNSKEYs")
	}
}

func TestValidateEmptyCDS(t *testing.T) {
	tc := buildTestChain(t, false)
	state, err := tc.validator.Validate(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(state.CDS) != 0 {
		t.Fatalf("expected empty CDS, got %+v", state.CDS)
	}
}

func TestValidateRejectsTamperedCDS(t *testing.T) {
	tc := buildTestChain(t, true)
	// Tamper with the CDS digest without re-signing.
	ans := tc.querier.answers[tc.querier.key("example.com.", dns.TypeCDS)]
	ans[0].(*dns.CDS).Digest = strings.Repeat("AA", 32)

	if _, err := tc.validator.Validate(context.Background(), "example.com"); err == nil {
		t.Fatal("expected error for tampered CDS, got nil")
	}
}

func TestValidateRejectsUntrustedDNSKEY(t *testing.T) {
	tc := buildTestChain(t, true)
	inc := tc.now.Add(-1 * time.Hour)
	exp := tc.now.Add(24 * time.Hour)

	// Sign example.com. DNSKEY only with childNewKey (not anchored in parent DS yet).
	childKeyRRs := []dns.RR{tc.childOldKey, tc.childNewKey}
	tc.querier.set("example.com.", dns.TypeDNSKEY, tc.childOldKey, tc.childNewKey,
		signRRset(t, "example.com.", tc.childNewKey, tc.childNewPriv, childKeyRRs, inc, exp))

	if _, err := tc.validator.Validate(context.Background(), "example.com"); err == nil {
		t.Fatal("expected error when DNSKEY is not signed by parent-DS-anchored key")
	}
}

func TestValidateRejectsExpiredRRSIG(t *testing.T) {
	tc := buildTestChain(t, true)
	// Move clock past RRSIG expiration.
	tc.validator.Now = func() time.Time { return tc.now.Add(48 * time.Hour) }

	if _, err := tc.validator.Validate(context.Background(), "example.com"); err == nil {
		t.Fatal("expected error for expired RRSIG, got nil")
	}
}
