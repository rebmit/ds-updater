// Package reconcile implements the stateless, idempotent DS record
// reconciliation engine supporting both Knot DNS "rollover" and "always"
// CDS publication modes (RFC 7344 / RFC 8078).
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/rebmit/ds-updater/internal/dnssec"
	"github.com/rebmit/ds-updater/internal/provider"
)

// DomainValidator validates a domain's DNSSEC chain of trust and returns its
// verified parent DS, DNSKEY, and CDS records.
type DomainValidator interface {
	Validate(ctx context.Context, domain string) (*dnssec.DomainState, error)
}

// Options controls reconciliation planning for a single domain.
type Options struct {
	// DigestTypes optionally restricts which CDS digest types are managed.
	// When empty, all digest types published in CDS are accepted.
	DigestTypes []uint8
	// DryRun logs planned registrar mutations without executing them.
	DryRun bool
}

// Plan describes the registrar mutations computed for a domain.
type Plan struct {
	Domain      string
	State       *dnssec.DomainState
	RegistrarDS []provider.DSRecord
	ToAdd       []provider.DSRecord
	ToDelete    []provider.DSRecord
}

// Changed reports whether the plan contains any registrar mutations.
func (p *Plan) Changed() bool {
	return len(p.ToAdd) > 0 || len(p.ToDelete) > 0
}

// ComputePlan calculates the safe, stateless set of DS additions and deletions
// from a cryptographically validated DomainState and the registrar's current DS list.
func ComputePlan(state *dnssec.DomainState, registrarDS []provider.DSRecord, opts Options) (*Plan, error) {
	if state == nil {
		return nil, errors.New("reconcile: nil domain state")
	}

	plan := &Plan{
		Domain:      state.Domain,
		State:       state,
		RegistrarDS: normalizeList(registrarDS),
	}

	// Guard 1: Refuse RFC 8078 DNSSEC delete signal (CDS 0 0 0 00).
	for _, cds := range state.CDS {
		if cds.IsDelete() {
			return nil, fmt.Errorf("reconcile %s: refusing RFC 8078 DNSSEC delete signal (%s)", state.Domain, cds)
		}
	}

	// Filter and deduplicate validated CDS records.
	desiredCDS := filterAndDedup(state.CDS, opts.DigestTypes)
	cdsSet := make(map[provider.DSKey]provider.DSRecord, len(desiredCDS))
	cdsByKey := make(map[keyAlg]struct{}, len(desiredCDS))
	for _, cds := range desiredCDS {
		// Guard 2: Every CDS record must match a currently published, active DNSKEY.
		if !dnssec.MatchesDNSKEY(cds, state.DNSKEYs) {
			return nil, fmt.Errorf("reconcile %s: validated CDS (%s) does not match any active DNSKEY", state.Domain, cds)
		}
		cdsSet[cds.Key()] = cds
		cdsByKey[keyAlg{keyTag: cds.KeyTag, algorithm: cds.Algorithm}] = struct{}{}
	}

	regSet := make(map[provider.DSKey]provider.DSRecord, len(plan.RegistrarDS))
	for _, r := range plan.RegistrarDS {
		regSet[r.Key()] = r
	}

	// Phase 1 (Add): Add any validated CDS missing from the registrar.
	for _, cds := range desiredCDS {
		if _, exists := regSet[cds.Key()]; !exists {
			plan.ToAdd = append(plan.ToAdd, cds)
		}
	}
	if len(plan.ToAdd) > 0 {
		// Enforce strict two-phase rollover: never mix Add and Delete in the same run.
		return plan, nil
	}

	parentSet := make(map[provider.DSKey]struct{}, len(state.ParentDS))
	for _, p := range state.ParentDS {
		parentSet[p.Key()] = struct{}{}
	}

	allCDSPropagated := len(desiredCDS) > 0
	for _, cds := range desiredCDS {
		if _, ok := parentSet[cds.Key()]; !ok {
			allCDSPropagated = false
			break
		}
	}

	// Phase 2 (Delete): Identify retired or superseded registrar DS records.
	var candidates []provider.DSRecord
	deleteKeys := make(map[provider.DSKey]struct{})
	for _, r := range plan.RegistrarDS {
		if len(opts.DigestTypes) > 0 && !slices.Contains(opts.DigestTypes, r.DigestType) {
			continue
		}
		if _, wanted := cdsSet[r.Key()]; wanted {
			continue
		}
		matchesKey := dnssec.MatchesDNSKEY(r, state.DNSKEYs)
		// Delete if:
		// (A) The key is no longer present in the validated DNSKEY RRset (works for
		//     both rollover-only mode when CDS is empty and continuous mode after KSK retirement).
		// (B) In continuous mode, all desired CDS records are already live in parent DNS
		//     and this record is a superseded digest type for the same (KeyTag, Algorithm).
		sameKeySuperseded := allCDSPropagated && hasKeyAlg(cdsByKey, r.KeyTag, r.Algorithm)
		if !matchesKey || sameKeySuperseded {
			candidates = append(candidates, r)
			deleteKeys[r.Key()] = struct{}{}
		}
	}
	if len(candidates) == 0 {
		return plan, nil
	}

	// Guard 3: Never delete if doing so would leave zero active DS records that are
	// present in BOTH the registrar and the validated parent DNS, and match DNSKEY.
	remainingValid := 0
	for _, r := range plan.RegistrarDS {
		if _, deleting := deleteKeys[r.Key()]; deleting {
			continue
		}
		if _, inParent := parentSet[r.Key()]; !inParent {
			continue
		}
		if !dnssec.MatchesDNSKEY(r, state.DNSKEYs) {
			continue
		}
		managed := len(opts.DigestTypes) == 0 || slices.Contains(opts.DigestTypes, r.DigestType)
		if managed && len(cdsSet) > 0 {
			if _, inCDS := cdsSet[r.Key()]; !inCDS {
				continue
			}
		}
		remainingValid++
	}
	if remainingValid == 0 {
		return plan, nil
	}

	plan.ToDelete = candidates
	return plan, nil
}

// Reconciler validates DNSSEC state and applies planned DS updates to a provider.
type Reconciler struct {
	Validator DomainValidator
	Logger    *slog.Logger
}

// Inspect validates domain and computes the reconciliation plan without mutating
// any registrar state.
func (r *Reconciler) Inspect(ctx context.Context, domain string, prov provider.Provider, opts Options) (*Plan, error) {
	state, err := r.Validator.Validate(ctx, domain)
	if err != nil {
		return nil, err
	}
	regDS, err := prov.ListDS(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("reconcile %s: list registrar DS: %w", domain, err)
	}
	return ComputePlan(state, regDS, opts)
}

// Sync validates domain, computes the plan, and executes registrar mutations
// (unless opts.DryRun is true).
func (r *Reconciler) Sync(ctx context.Context, domain string, prov provider.Provider, opts Options) (*Plan, error) {
	log := r.Logger
	if log == nil {
		log = slog.Default()
	}

	plan, err := r.Inspect(ctx, domain, prov, opts)
	if err != nil {
		return nil, err
	}

	log.Debug("reconciliation plan computed",
		"domain", plan.Domain,
		"provider", prov.Name(),
		"parentDS", len(plan.State.ParentDS),
		"dnskeys", len(plan.State.DNSKEYs),
		"cds", len(plan.State.CDS),
		"registrarDS", len(plan.RegistrarDS),
		"toAdd", len(plan.ToAdd),
		"toDelete", len(plan.ToDelete),
	)

	if !plan.Changed() {
		log.Info("domain DS records are up to date", "domain", plan.Domain, "provider", prov.Name())
		return plan, nil
	}

	for _, rec := range plan.ToAdd {
		if opts.DryRun {
			log.Info("dry-run: would add DS record", "domain", plan.Domain, "provider", prov.Name(), "ds", rec.String())
			continue
		}
		log.Info("adding DS record", "domain", plan.Domain, "provider", prov.Name(), "ds", rec.String())
		if err := prov.AddDS(ctx, plan.Domain, rec); err != nil {
			return plan, fmt.Errorf("reconcile %s: add DS (%s): %w", plan.Domain, rec, err)
		}
	}

	for _, rec := range plan.ToDelete {
		if opts.DryRun {
			log.Info("dry-run: would delete DS record", "domain", plan.Domain, "provider", prov.Name(), "ds", rec.String())
			continue
		}
		log.Info("deleting retired DS record", "domain", plan.Domain, "provider", prov.Name(), "ds", rec.String())
		if err := prov.DeleteDS(ctx, plan.Domain, rec); err != nil {
			return plan, fmt.Errorf("reconcile %s: delete DS (%s): %w", plan.Domain, rec, err)
		}
	}

	return plan, nil
}

type keyAlg struct {
	keyTag    uint16
	algorithm uint8
}

func hasKeyAlg(m map[keyAlg]struct{}, keyTag uint16, alg uint8) bool {
	_, ok := m[keyAlg{keyTag: keyTag, algorithm: alg}]
	return ok
}

func normalizeList(in []provider.DSRecord) []provider.DSRecord {
	out := make([]provider.DSRecord, 0, len(in))
	for _, r := range in {
		out = append(out, r.Normalized())
	}
	return out
}

func filterAndDedup(in []provider.DSRecord, digestTypes []uint8) []provider.DSRecord {
	seen := make(map[provider.DSKey]struct{}, len(in))
	out := make([]provider.DSRecord, 0, len(in))
	for _, r := range in {
		n := r.Normalized()
		if len(digestTypes) > 0 && !slices.Contains(digestTypes, n.DigestType) {
			continue
		}
		if _, dup := seen[n.Key()]; dup {
			continue
		}
		seen[n.Key()] = struct{}{}
		out = append(out, n)
	}
	return out
}
