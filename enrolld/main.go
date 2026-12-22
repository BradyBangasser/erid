// Command enrolld verifies platform instance identity, allocates canonical
// DNS names, and issues single-use step-ca tokens scoped to those names.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	capi "github.com/hashicorp/consul/api"
	"github.com/rs/zerolog"

	"github.com/bangasser/enrolld/internal/api"
	"github.com/bangasser/enrolld/internal/attest"
	"github.com/bangasser/enrolld/internal/ca"
	"github.com/bangasser/enrolld/internal/naming"
	"github.com/bangasser/enrolld/internal/store"
)

type serveCmd struct {
	Listen       string        `help:"Listen address." default:":8080" env:"ENROLLD_LISTEN"`
	Suffix       string        `help:"DNS suffix below the platform label." default:"infra.bangasser.dev" env:"ENROLLD_SUFFIX"`
	Roles        []string      `help:"Permitted node roles." default:"server,worker,ingress" env:"ENROLLD_ROLES"`
	TokenTTL     time.Duration `help:"Lifetime of issued step-ca tokens." default:"5m" env:"ENROLLD_TOKEN_TTL"`
	ReadTimeout  time.Duration `help:"HTTP read timeout." default:"10s"`
	WriteTimeout time.Duration `help:"HTTP write timeout." default:"30s"`

	ConsulAddr   string `help:"Consul HTTP address." default:"127.0.0.1:8500" env:"CONSUL_HTTP_ADDR"`
	ConsulToken  string `help:"Consul ACL token." env:"CONSUL_HTTP_TOKEN"`
	ConsulPrefix string `help:"Consul KV prefix." default:"enrolld" env:"ENROLLD_CONSUL_PREFIX"`

	CAURL         string `name:"ca-url" help:"step-ca base URL." required:"" env:"ENROLLD_CA_URL"`
	CAProvisioner string `help:"step-ca JWK provisioner name." required:"" env:"ENROLLD_CA_PROVISIONER"`
	CAKeyPath     string `help:"Path to the provisioner private JWK." required:"" type:"existingfile" env:"ENROLLD_CA_KEY"`

	AWSCertDir     string        `help:"Directory of AWS regional public certs (<region>.pem). Omit to disable AWS." type:"existingdir" env:"ENROLLD_AWS_CERT_DIR"`
	AWSMaxAge      time.Duration `help:"Reject AWS documents from instances launched longer ago than this." default:"30m"`
	AWSAccounts    []string      `help:"Permitted AWS account IDs. Empty allows any." env:"ENROLLD_AWS_ACCOUNTS"`
	GCPAudience    string        `help:"Expected audience in GCP identity JWTs. Omit to disable GCP." env:"ENROLLD_GCP_AUDIENCE"`
	GCPProjects    []string      `help:"Permitted GCP project IDs. Empty allows any." env:"ENROLLD_GCP_PROJECTS"`
	OnPremSiteKeys []string      `help:"On-prem site keys as site=secret. Omit to disable on-prem." env:"ENROLLD_ONPREM_KEYS"`
	OnPremMaxAge   time.Duration `help:"Maximum age of an on-prem signed claim." default:"10m"`

	HetznerToken      string        `help:"Read-only Hetzner Cloud API token. Omit to disable Hetzner." env:"ENROLLD_HETZNER_TOKEN"`
	HetznerMaxAge     time.Duration `help:"Reject Hetzner servers created longer ago than this." default:"30m"`
	HetznerLabels     []string      `help:"Required Hetzner server labels as key=value." env:"ENROLLD_HETZNER_LABELS"`
	HetznerPrivateNet bool          `help:"Also accept source addresses from attached Hetzner private networks." default:"false"`

	TrustedProxies []string `help:"CIDRs permitted to set X-Forwarded-For. Empty means the header is never trusted." env:"ENROLLD_TRUSTED_PROXIES"`
}

type cli struct {
	Serve    serveCmd         `cmd:"" help:"Run the enrollment API."`
	LogLevel string           `help:"Log level." default:"info" enum:"trace,debug,info,warn,error" env:"ENROLLD_LOG_LEVEL"`
	LogJSON  bool             `help:"Emit JSON logs instead of console output." default:"true" env:"ENROLLD_LOG_JSON" negatable:""`
	Version  kong.VersionFlag `help:"Print version and exit."`
}

var version = "dev"

func main() {
	var c cli
	kctx := kong.Parse(&c,
		kong.Name("enrolld"),
		kong.Description("Node enrollment, naming and certificate authorisation."),
		kong.UsageOnError(),
		kong.Vars{"version": version},
	)

	log := newLogger(c.LogLevel, c.LogJSON)
	kctx.BindTo(log, (*zerolog.Logger)(nil))

	if err := kctx.Run(&log); err != nil {
		log.Fatal().Err(err).Msg("fatal")
	}
}

func newLogger(level string, asJSON bool) zerolog.Logger {
	lvl, err := zerolog.ParseLevel(level)
	if err != nil {
		lvl = zerolog.InfoLevel
	}
	var l zerolog.Logger
	if asJSON {
		l = zerolog.New(os.Stderr)
	} else {
		l = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})
	}
	return l.Level(lvl).With().Timestamp().Str("service", "enrolld").Logger()
}

func (s *serveCmd) Run(log *zerolog.Logger) error {
	verifiers, err := s.buildVerifiers(log)
	if err != nil {
		return err
	}

	allocator, err := naming.NewAllocator(s.Suffix, s.Roles)
	if err != nil {
		return err
	}

	consulCfg := capi.DefaultConfig()
	consulCfg.Address = s.ConsulAddr
	if s.ConsulToken != "" {
		consulCfg.Token = s.ConsulToken
	}
	st, err := store.NewConsul(consulCfg, s.ConsulPrefix)
	if err != nil {
		return err
	}

	minter, err := ca.NewMinter(s.CAKeyPath, s.CAURL, s.CAProvisioner, s.TokenTTL)
	if err != nil {
		return err
	}

	proxies, err := api.NewTrustedProxies(s.TrustedProxies)
	if err != nil {
		return fmt.Errorf("trusted proxies: %w", err)
	}
	if len(s.TrustedProxies) == 0 && s.HetznerToken != "" {
		// Not fatal: correct when enrolld is reached directly. Wrong, and
		// silently so, when it sits behind Traefik.
		log.Warn().Msg("hetzner enabled with no trusted proxies: " +
			"source IP will be the direct peer, so do not run behind a proxy without setting --trusted-proxies")
	}

	srv := &api.Server{
		Attest:     attest.NewRegistry(verifiers...),
		Naming:     allocator,
		Store:      st,
		Minter:     minter,
		Proxies:    proxies,
		Datacenter: datacenterFor,
		Log:        *log,
	}

	httpSrv := &http.Server{
		Addr:              s.Listen,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       s.ReadTimeout,
		WriteTimeout:      s.WriteTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Info().
			Str("listen", s.Listen).
			Str("suffix", s.Suffix).
			Strs("platforms", srv.Attest.Platforms()).
			Strs("roles", s.Roles).
			Msg("enrolld listening")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info().Msg("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return api.Shutdown(shutdownCtx, httpSrv)
	}
}

// buildVerifiers enables only the platforms that are actually configured, so a
// missing GCP audience means GCP enrollment is off rather than broken.
func (s *serveCmd) buildVerifiers(log *zerolog.Logger) ([]attest.Verifier, error) {
	var vs []attest.Verifier

	if s.AWSCertDir != "" {
		v, err := attest.NewAWS(s.AWSCertDir, s.AWSMaxAge, s.AWSAccounts)
		if err != nil {
			return nil, fmt.Errorf("aws verifier: %w", err)
		}
		vs = append(vs, v)
		log.Info().Dur("max_launch_age", s.AWSMaxAge).Msg("aws verifier enabled")
	}

	if s.GCPAudience != "" {
		vs = append(vs, attest.NewGCP(s.GCPAudience, s.GCPProjects))
		log.Info().Str("audience", s.GCPAudience).Msg("gcp verifier enabled")
	}

	if len(s.OnPremSiteKeys) > 0 {
		keys := make(map[string]string, len(s.OnPremSiteKeys))
		for _, kvp := range s.OnPremSiteKeys {
			site, secret, ok := strings.Cut(kvp, "=")
			if !ok {
				return nil, fmt.Errorf("onprem site key %q must be site=secret", kvp)
			}
			keys[site] = secret
		}
		v, err := attest.NewOnPrem(keys, s.OnPremMaxAge)
		if err != nil {
			return nil, fmt.Errorf("onprem verifier: %w", err)
		}
		vs = append(vs, v)
		log.Warn().Int("sites", len(keys)).
			Msg("onprem verifier enabled: pre-shared keys are weaker than cloud attestation")
	}

	if s.HetznerToken != "" {
		labels := make(map[string]string, len(s.HetznerLabels))
		for _, kvp := range s.HetznerLabels {
			k, v, ok := strings.Cut(kvp, "=")
			if !ok {
				return nil, fmt.Errorf("hetzner label %q must be key=value", kvp)
			}
			labels[k] = v
		}
		v, err := attest.NewHetzner(s.HetznerToken, s.HetznerMaxAge, labels, s.HetznerPrivateNet)
		if err != nil {
			return nil, fmt.Errorf("hetzner verifier: %w", err)
		}
		vs = append(vs, v)
		log.Warn().
			Bool("private_net", s.HetznerPrivateNet).
			Msg("hetzner verifier enabled: no signed identity document exists, " +
				"proof is control of the server's source address")
	}

	if len(vs) == 0 {
		return nil, errors.New("no platform verifiers configured; enable at least one")
	}
	return vs, nil
}

// datacenterFor maps a verified platform and region onto a Consul datacenter.
// Keep raft quorums inside one of these; federate across them.
func datacenterFor(platform, region string) string {
	return fmt.Sprintf("%s-%s", platform, region)
}
