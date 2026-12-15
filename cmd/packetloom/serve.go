package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/packetloom/packetloom/internal/agentops"
	"github.com/packetloom/packetloom/internal/api"
	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/config"
	plcontext "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/ratelimit"
	storepkg "github.com/packetloom/packetloom/internal/store"
	log "github.com/sirupsen/logrus"
)

// runServe composes the full service from a single configuration file. No
// module logic is duplicated here: only startup order, readiness, signals and
// shutdown.
func runServe(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "optional path to the JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("serve: unexpected positional arguments: %v", fs.Args())
	}

	cfg, auth, err := config.LoadServe(strings.TrimSpace(*configPath))
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	log.SetFormatter(&log.JSONFormatter{})
	log.SetOutput(stderr)
	nonLoopback := !config.AddrIsLoopback(cfg.ProxyAddr) || !config.AddrIsLoopback(cfg.APIAddr)
	if !cfg.HasFeature(config.FeatureAuth) && nonLoopback {
		logger.Warn("authentication disabled (feature auth off); proxy/API are open on non-loopback listeners; restrict access with a firewall or trusted network")
	}
	if cfg.HasFeature(config.FeatureAuth) && !cfg.TLSConfigured() && nonLoopback {
		logger.Warn("auth enabled on non-loopback listeners without TLS; tokens and captured credentials travel in clear text; enable tls or terminate TLS at a trusted proxy")
	}
	logger.Info("packetloom starting",
		"features", cfg.FeatureFlags().Names(),
		"version", version,
		"proxy_addr", cfg.ProxyAddr,
		"api_addr", cfg.APIAddr,
		"data_dir", cfg.DataDir,
	)

	rootCtx, cancelRoot := context.WithCancel(context.Background())

	store, err := openStore(rootCtx, cfg)
	if err != nil {
		cancelRoot()
		return fmt.Errorf("store: %w", err)
	}

	// Retention runs only when the limits feature is enabled.
	retentionDone := make(chan struct{})
	if cfg.HasFeature(config.FeatureLimits) && cfg.Limits.Retention > 0 {
		go runRetention(rootCtx, store, cfg.Limits.Retention.Std(), logger, retentionDone)
	} else {
		close(retentionDone)
	}
	defer func() {
		cancelRoot()
		<-retentionDone
		if err := store.Close(); err != nil {
			logger.Error("store close", "error", err)
		}
	}()

	var authLimiter *ratelimit.Limiter
	if cfg.HasFeature(config.FeatureAuth) {
		authLimiter = ratelimit.New(ratelimit.Options{})
	}
	captureOpts := capture.OptionsFromConfig(cfg, auth, store, logger)
	captureOpts.AuthLimiter = authLimiter
	if cfg.TLSConfigured() {
		proxyTLS, tlsErr := cfg.ServerTLSConfig([]string{"http/1.1"})
		if tlsErr != nil {
			return fmt.Errorf("proxy TLS: %w", tlsErr)
		}
		captureOpts.TLSConfig = proxyTLS
	}
	captureManager, err := capture.New(captureOpts)
	if err != nil {
		return fmt.Errorf("capture: %w", err)
	}

	// Full-text search: indexes only when the search feature is enabled.
	indexerDone := make(chan struct{})
	if cfg.HasFeature(config.FeatureSearch) {
		go func() {
			defer close(indexerDone)
			store.RunIndexer(rootCtx, storepkg.IndexerOptions{
				MaxBytesPerSide: cfg.EffectiveSearchMaxBytesPerSide(),
				Logger:          logger,
			})
		}()
	} else {
		close(indexerDone)
	}
	defer func() {
		cancelRoot()
		<-indexerDone
	}()

	ready := &readiness{store: store, capture: captureManager}
	agentBackend := &agentops.Backend{
		Store:          store,
		Capture:        captureManager,
		Ready:          ready.Ready,
		Version:        version,
		SearchMaxBytes: cfg.EffectiveSearchMaxBytesPerSide(),
	}
	var tokenAdmin *agentops.TokenAdmin
	if cfg.HasFeature(config.FeatureAuth) {
		tokenAdmin = &agentops.TokenAdmin{Store: store, Auth: auth, Logger: logger}
		if n, err := tokenAdmin.Load(rootCtx); err != nil {
			return fmt.Errorf("tokens: %w", err)
		} else if n > 0 {
			logger.Info("dynamic tokens loaded", "count", n)
		}
		auth.OnRevoke(captureManager.CloseConnectionsForToken)
		go runDynamicTokenExpiry(rootCtx, auth, captureManager.CloseConnectionsForToken, logger)
	}
	var activeEngine *agentops.Active
	if cfg.HasFeature(config.FeatureActive) {
		activeEngine = &agentops.Active{
			Store:       store,
			Auth:        auth,
			CA:          captureManager,
			ProxyAddr:   cfg.ProxyAddr,
			RPS:         cfg.Limits.ActiveRPS,
			Burst:       cfg.Limits.ActiveBurst,
			Concurrency: cfg.Limits.ActiveConcurrency,
			Unlimited:   !cfg.HasFeature(config.FeatureLimits),
			Logger:      logger,
			Backend:     agentBackend,
		}
		if cfg.TLSConfigured() {
			pemBytes, host, tlsErr := cfg.InternalProxyTLS()
			if tlsErr != nil {
				return fmt.Errorf("internal proxy TLS: %w", tlsErr)
			}
			activeEngine.ProxyTLSCAPEM = pemBytes
			activeEngine.ProxyTLSHost = host
		}
	}

	var contextBuilder model.ContextBuilder
	if cfg.HasFeature(config.FeatureContext) {
		correlationKey, err := plcontext.LoadOrCreateCorrelationKey(filepath.Join(cfg.DataDir, "correlation.hmac.key"))
		if err != nil {
			return fmt.Errorf("context correlation key: %w", err)
		}
		contextBuilder = plcontext.NewBuilder(store,
			plcontext.WithDefaultMaxBytes(cfg.EffectiveContextMaxBytes()),
			plcontext.WithVersion(version),
			plcontext.WithCorrelationKey(correlationKey),
		)
	}

	chosenHosts := cfg.APIAllowedHosts
	if len(chosenHosts) == 0 {
		chosenHosts = allowedAPIHosts(cfg.APIAddr)
	}
	if !cfg.HasFeature(config.FeatureNetworkGuard) {
		chosenHosts = nil
	}

	if !cfg.HasFeature(config.FeatureAuth) {
		auth.SetOpenAccess(config.OpenAccessPrincipal(cfg.AnonymousProjectID(), cfg.FeatureFlags()))
		logger.Info("authentication disabled (feature auth off): open access", "project", cfg.AnonymousProjectID())
	}

	if cfg.HasFeature(config.FeatureRedaction) {
		plcontext.SetRedactionDisabled(false)
		config.SetRawForReaders(false)
	} else {
		plcontext.SetRedactionDisabled(true)
		config.SetRawForReaders(false)
		logger.Warn("redaction disabled (feature redaction off): views expose raw evidence")
	}

	apiServer, err := api.New(api.Config{
		Reader:             store,
		ContextBuilder:     contextBuilder,
		Auth:               auth,
		Ready:              ready,
		CA:                 captureManager,
		Logger:             logger,
		Version:            version,
		AllowedHosts:       chosenHosts,
		Agent:              agentBackend,
		Tokens:             tokenAdmin,
		Active:             activeEngine,
		AllowedClients:     cfg.AllowedClientPrefixes(),
		AuthLimiter:        authLimiter,
		RemoteMode:         cfg.HasFeature(config.FeatureAuth),
		OwnerKeyConfigured: cfg.OwnerKeyConfigured,
		Features:           cfg.FeatureFlags(),
		DefaultProjectID:   cfg.AnonymousProjectID(),
	})
	if err != nil {
		return fmt.Errorf("api: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.APIAddr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	// Ordered startup: the store already validated schema/lock/recovery;
	// capture admission and API listener open before readiness.
	if err := captureManager.Start(); err != nil {
		return fmt.Errorf("capture start: %w", err)
	}

	apiListener, err := net.Listen("tcp", cfg.APIAddr)
	if err != nil {
		shutdownAll(cfg, logger, captureManager, httpServer)
		return fmt.Errorf("api listen %s: %w", cfg.APIAddr, err)
	}
	apiErr := make(chan error, 1)
	go func() {
		var serveErr error
		if cfg.TLSConfigured() {
			httpServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			serveErr = httpServer.ServeTLS(apiListener, cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			serveErr = httpServer.Serve(apiListener)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			apiErr <- serveErr
			return
		}
		apiErr <- nil
	}()

	logger.Info("packetloom ready")

	signalCtx, stopSignals := signal.NotifyContext(rootCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var serveErr error
	select {
	case <-signalCtx.Done():
		logger.Info("packetloom stopping", "reason", "signal")
	case err := <-apiErr:
		if err != nil {
			logger.Error("api server stopped unexpectedly", "error", err)
			serveErr = fmt.Errorf("api serve: %w", err)
		}
	}

	// Stopping retention before closing modules avoids concurrent deletes
	// during drain; the defer waits for its exit before closing the store.
	cancelRoot()
	shutdownAll(cfg, logger, captureManager, httpServer)
	return serveErr
}

// shutdownAll applies the documented shutdown order and bounds everything to
// the configured shutdown_timeout. It is safe to call after a partial startup.
// Closing the store is left to the defer in runServe, so it always happens at
// the end.
func shutdownAll(
	cfg *config.Config,
	logger *slog.Logger,
	captureManager *capture.Manager,
	httpServer *http.Server,
) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.Std())
	defer cancel()

	logger.Info("packetloom shutdown")

	// 1. Close admissions and drain captures.
	if err := captureManager.Shutdown(ctx); err != nil {
		logger.Error("capture shutdown", "error", err)
	}
	// 2. Stop serving REST/MCP.
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("api shutdown", "error", err)
		_ = httpServer.Close()
	}
}

// readiness combines store persistence/admission with capture admission.
type readiness struct {
	store   model.Store
	capture *capture.Manager
}

func (r *readiness) Ready(ctx context.Context) error {
	if err := r.store.Ready(ctx); err != nil {
		return err
	}
	if err := r.capture.Ready(); err != nil {
		return err
	}
	return nil
}

// allowedAPIHosts derives the Host allowlist for the API. For wildcard binds the
// allowlist is left empty, which the api module restricts to loopback; for a
// concrete host, exactly that host:port is required.
func allowedAPIHosts(addr string) []string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "", "0.0.0.0", "::":
		return nil
	default:
		return []string{addr}
	}
}
