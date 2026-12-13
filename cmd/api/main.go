package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/meetsoni15/mailsentinel/adapters/cache/redis"
	"github.com/meetsoni15/mailsentinel/adapters/rdap"
	"github.com/meetsoni15/mailsentinel/adapters/reputation"
	"github.com/meetsoni15/mailsentinel/internal/api"
	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	"github.com/meetsoni15/mailsentinel/internal/storage/postgres"
	"github.com/meetsoni15/mailsentinel/internal/ui"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfgPath := os.Getenv("MAILSENTINEL_CONFIG")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Handle `mailsentinel-api migrate up|down`
	if len(os.Args) >= 3 && os.Args[1] == "migrate" {
		if cfg.Database.DSN == "" {
			logger.Error("MAILSENTINEL_DATABASE_DSN is required for migrations")
			os.Exit(1)
		}
		pool, err := postgres.NewPool(ctx, cfg.Database.DSN, cfg.Database.MaxConns, cfg.Database.MinConns, cfg.Database.MaxConnLifetime)
		if err != nil {
			logger.Error("postgres connect failed", "err", err)
			os.Exit(1)
		}
		defer pool.Close()

		switch os.Args[2] {
		case "up":
			if err := postgres.MigrateUp(ctx, pool); err != nil {
				logger.Error("migrate up failed", "err", err)
				os.Exit(1)
			}
			logger.Info("migrations applied successfully")
		case "down":
			if err := postgres.MigrateDown(ctx, pool); err != nil {
				logger.Error("migrate down failed", "err", err)
				os.Exit(1)
			}
			logger.Info("last migration rolled back successfully")
		default:
			logger.Error("unknown migrate direction (expected up or down)")
			os.Exit(1)
		}
		return
	}

	// Storage initialization
	var store storage.Store
	if cfg.Database.DSN != "" {
		pool, err := postgres.NewPool(ctx, cfg.Database.DSN, cfg.Database.MaxConns, cfg.Database.MinConns, cfg.Database.MaxConnLifetime)
		if err != nil {
			logger.Error("postgres connect failed", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		if cfg.Database.RunMigrations {
			if err := postgres.MigrateUp(ctx, pool); err != nil {
				logger.Error("auto-migration failed", "err", err)
				os.Exit(1)
			}
		}
		store = postgres.NewStore(pool)
		logger.Info("storage initialized", "backend", "postgres")
	} else {
		store = memory.NewStore()
		logger.Warn("MAILSENTINEL_DATABASE_DSN not set; using ephemeral in-memory storage")
	}

	// Optional Redis cache & distributed rate limiter
	var serverOpts []api.ServerOption
	serverOpts = append(serverOpts, api.WithLogger(logger))

	scannerOpts := []ms.Option{
		ms.WithTimeout(cfg.DNS.Timeout),
		ms.WithDNSSEC(cfg.DNS.CheckDNSSEC),
	}
	if cfg.DNS.Resolver != "" {
		scannerOpts = append(scannerOpts, ms.WithDNSResolver(cfg.DNS.Resolver))
	}

	var redisCache *redis.Cache
	if cfg.Redis.Enabled {
		redisCache = redis.NewCache(cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB, "mailsentinel:")
		if err := redisCache.Ping(ctx); err != nil {
			logger.Warn("redis ping failed; falling back to in-memory cache/limiter", "err", err)
			_ = redisCache.Close()
		} else {
			defer func() { _ = redisCache.Close() }()
			scannerOpts = append(scannerOpts, ms.WithCache(redisCache))
			serverOpts = append(serverOpts, api.WithRateLimiter(redisCache))
			logger.Info("redis cache enabled", "addr", cfg.Redis.Addr)
		}
	}

	if cfg.DNS.EnableRDAP {
		rdapOpts := []rdap.Option{rdap.WithTimeout(cfg.DNS.Timeout)}
		if redisCache != nil {
			rdapOpts = append(rdapOpts, rdap.WithCache(redisCache, 6*time.Hour))
		}
		scannerOpts = append(scannerOpts, ms.WithRDAPClient(rdap.NewClient(rdapOpts...)))
	}

	if providers := buildProviders(cfg); len(providers) > 0 {
		scannerOpts = append(scannerOpts, ms.WithProviders(providers...), ms.WithReputationChecks(true))
	}

	scanner, err := ms.New(scannerOpts...)
	if err != nil {
		logger.Error("failed to initialize scanner", "err", err)
		os.Exit(1)
	}
	defer func() { _ = scanner.Close() }()

	jwtMgr, err := auth.NewJWTManager(cfg.Auth.JWTSecret, cfg.Auth.JWTIssuer, cfg.Auth.AccessTokenTTL, cfg.Auth.RefreshTokenTTL)
	if err != nil {
		logger.Error("failed to initialize JWT manager", "err", err)
		os.Exit(1)
	}

	srv := api.NewServer(cfg, scanner, store, jwtMgr, serverOpts...)
	uiHandler, err := ui.NewHandler(cfg, scanner, store, jwtMgr)
	if err != nil {
		logger.Error("failed to initialize web UI", "err", err)
		os.Exit(1)
	}
	srv.MountExtra(uiHandler.Mount)
	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	httpSrv := &http.Server{
		Addr:         addr,
		Handler:      srv.Router(),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("MailSentinel API server listening", "addr", addr, "env", cfg.Environment)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer cancel()
		if err := httpSrv.Shutdown(shutCtx); err != nil {
			logger.Error("http shutdown error", "err", err)
		}
	case err := <-errCh:
		if err != nil {
			logger.Error("server exited with error", "err", err)
			os.Exit(1)
		}
	}
}

func buildProviders(cfg *config.Config) []ms.ReputationProvider {
	var out []ms.ReputationProvider
	wrap := func(p ms.ReputationProvider) ms.ReputationProvider {
		return reputation.WrapResilient(p, reputation.ResilientConfig{CacheTTL: 15 * time.Minute})
	}
	if cfg.Providers.AbuseIPDBKey != "" {
		out = append(out, wrap(reputation.NewAbuseIPDB(cfg.Providers.AbuseIPDBKey, cfg.DNS.Timeout)))
	}
	if cfg.Providers.VirusTotalKey != "" {
		out = append(out, wrap(reputation.NewVirusTotal(cfg.Providers.VirusTotalKey, cfg.DNS.Timeout)))
	}
	if cfg.Providers.SafeBrowsingKey != "" {
		out = append(out, wrap(reputation.NewSafeBrowsing(cfg.Providers.SafeBrowsingKey, cfg.DNS.Timeout)))
	}
	if cfg.Providers.URLhausKey != "" {
		out = append(out, wrap(reputation.NewURLhaus(cfg.Providers.URLhausKey, cfg.DNS.Timeout)))
	}
	if cfg.Providers.SpamhausDQSKey != "" {
		out = append(out, wrap(reputation.NewSpamhausDQS(cfg.Providers.SpamhausDQSKey, ms.NewDefaultResolver())))
	}
	return out
}
