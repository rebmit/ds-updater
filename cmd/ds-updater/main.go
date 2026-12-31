// Command ds-updater polls cryptographically validated CDS records (RFC 7344 /
// RFC 8078) and reconciles parent-zone DS records via pluggable registrar APIs.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/rebmit/ds-updater/internal/config"
	"github.com/rebmit/ds-updater/internal/dnssec"
	"github.com/rebmit/ds-updater/internal/provider"
	_ "github.com/rebmit/ds-updater/internal/provider/namesilo"
	"github.com/rebmit/ds-updater/internal/reconcile"
)

// version is optionally set at build time via -ldflags "-X main.version=...".
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev != "" {
		if len(rev) > 12 {
			rev = rev[:12]
		}
		if dirty {
			return rev + "-dirty"
		}
		return rev
	}
	return "dev"
}

type cli struct {
	Version  kong.VersionFlag `short:"V" help:"Print version and exit."`
	Sync     syncCmd          `cmd:"" help:"Run one reconciliation pass across all configured domains."`
	Validate validateCmd      `cmd:"" help:"Validate a domain's live DNSSEC chain of trust and CDS records without a registrar config."`
}

type syncCmd struct {
	Config string `name:"config" required:"" type:"existingfile" help:"Path to the JSON configuration file."`
	DryRun bool   `name:"dry-run" help:"Log planned registrar changes without executing them."`
	Debug  bool   `help:"Enable debug logging."`
}

func (c *syncCmd) Run() error {
	log := newLogger(c.Debug)
	log.Info("starting ds-updater", "version", buildVersion())
	cfg, providers, rec, err := loadRuntime(c.Config, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return runPass(ctx, cfg, providers, rec, c.DryRun, log)
}

type validateCmd struct {
	Domain   string        `arg:"" name:"domain" help:"Delegated zone apex to validate (e.g. example.com)."`
	Resolver string        `name:"resolver" default:"tls://9.9.9.9:853" help:"DNSSEC-capable recursive resolver address ([tls://|tcp://]host:port)."`
	Timeout  time.Duration `name:"timeout" default:"15s" help:"Per-query DNS timeout."`
	Debug    bool          `help:"Enable debug logging."`
}

func (c *validateCmd) Run() error {
	log := newLogger(c.Debug)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	validator := dnssec.NewValidator(c.Resolver, c.Timeout)
	validator.Logger = log
	state, err := validator.Validate(ctx, c.Domain)
	if err != nil {
		return err
	}
	printDomainState(state)
	return nil
}

func newLogger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	return log
}

func loadRuntime(cfgPath string, log *slog.Logger) (*config.Config, map[string]provider.Provider, *reconcile.Reconciler, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, nil, err
	}
	providers, err := cfg.BuildProviders()
	if err != nil {
		return nil, nil, nil, err
	}
	validator := dnssec.NewValidator(cfg.Resolver, time.Duration(cfg.Timeout))
	validator.Logger = log
	rec := &reconcile.Reconciler{
		Validator: validator,
		Logger:    log,
	}
	return cfg, providers, rec, nil
}

func runPass(ctx context.Context, cfg *config.Config, providers map[string]provider.Provider, rec *reconcile.Reconciler, dryRun bool, log *slog.Logger) error {
	var errs []error
	for _, dom := range cfg.Domains {
		prov := providers[dom.Provider]
		if prov == nil {
			err := fmt.Errorf("%s: provider %q is not initialized", dom.Name, dom.Provider)
			log.Error("domain sync failed", "domain", dom.Name, "provider", dom.Provider, "error", err)
			errs = append(errs, err)
			continue
		}
		if _, err := rec.Sync(ctx, dom.Name, prov, reconcile.Options{
			DigestTypes: dom.DigestTypes,
			DryRun:      dryRun,
		}); err != nil {
			log.Error("domain sync failed", "domain", dom.Name, "provider", prov.Name(), "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", dom.Name, err))
		}
	}
	return errors.Join(errs...)
}

func printDomainState(state *dnssec.DomainState) {
	fmt.Printf("Domain: %s (chain of trust: OK)\n", state.Domain)
	fmt.Printf("  Parent DS (validated): %d\n", len(state.ParentDS))
	for _, ds := range state.ParentDS {
		status := "no matching DNSKEY"
		if dnssec.MatchesDNSKEY(ds, state.DNSKEYs) {
			status = "matches DNSKEY"
		}
		fmt.Printf("    %s (%s)\n", ds, status)
	}
	fmt.Printf("  DNSKEY (validated): %d\n", len(state.DNSKEYs))
	for _, k := range state.DNSKEYs {
		fmt.Printf("    keyTag=%d flags=%d alg=%d\n", k.KeyTag(), k.Flags, k.Algorithm)
	}
	fmt.Printf("  CDS (validated): %d\n", len(state.CDS))
	for _, cds := range state.CDS {
		var status string
		switch {
		case cds.IsDelete():
			status = "RFC 8078 DELETE signal"
		case dnssec.MatchesDNSKEY(cds, state.DNSKEYs):
			status = "matches DNSKEY"
		default:
			status = "no matching DNSKEY"
		}
		fmt.Printf("    %s (%s)\n", cds, status)
	}
}

func main() {
	var args cli
	ctx := kong.Parse(&args,
		kong.Name("ds-updater"),
		kong.Description("Automated DNSSEC DS record updater polling validated CDS records (RFC 7344 / RFC 8078)."),
		kong.Vars{"version": buildVersion()},
	)
	if err := ctx.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "ds-updater: %v\n", err)
		os.Exit(1)
	}
}
