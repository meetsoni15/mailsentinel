package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/meetsoni15/mailsentinel/adapters/cache/redis"
	"github.com/meetsoni15/mailsentinel/adapters/rdap"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/monitoring"
	"github.com/meetsoni15/mailsentinel/internal/notifications"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	"github.com/meetsoni15/mailsentinel/internal/storage/memory"
	"github.com/meetsoni15/mailsentinel/internal/storage/postgres"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(os.Getenv("MAILSENTINEL_CONFIG"))
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var store storage.Store
	if cfg.Database.DSN != "" {
		pool, err := postgres.NewPool(ctx, cfg.Database.DSN, cfg.Database.MaxConns, cfg.Database.MinConns, cfg.Database.MaxConnLifetime)
		if err != nil {
			logger.Error("postgres connect failed", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		store = postgres.NewStore(pool)
	} else {
		store = memory.NewStore()
		logger.Warn("MAILSENTINEL_DATABASE_DSN unset; running worker with in-memory store")
	}

	scannerOpts := []ms.Option{
		ms.WithTimeout(cfg.DNS.Timeout),
		ms.WithDNSSEC(cfg.DNS.CheckDNSSEC),
	}
	if cfg.DNS.Resolver != "" {
		scannerOpts = append(scannerOpts, ms.WithDNSResolver(cfg.DNS.Resolver))
	}
	if cfg.Redis.Enabled {
		rc := redis.NewCache(cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB, "mailsentinel:")
		if rc.Ping(ctx) == nil {
			defer func() { _ = rc.Close() }()
			scannerOpts = append(scannerOpts, ms.WithCache(rc))
		} else {
			_ = rc.Close()
		}
	}
	if cfg.DNS.EnableRDAP {
		scannerOpts = append(scannerOpts, ms.WithRDAPClient(rdap.NewClient(rdap.WithTimeout(cfg.DNS.Timeout))))
	}

	scanner, err := ms.New(scannerOpts...)
	if err != nil {
		logger.Error("scanner init failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = scanner.Close() }()

	dispatcher := notifications.NewDispatcher(store, logger, time.Hour)
	engine := monitoring.NewEngine(scanner, store, dispatcher, logger, 4)

	// Worker health endpoint
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	healthMux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		if err := store.Ping(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	workerPort := os.Getenv("MAILSENTINEL_WORKER_ADDR")
	if workerPort == "" {
		workerPort = ":8081"
	}
	healthSrv := &http.Server{
		Addr:              workerPort,
		Handler:           healthMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Warn("worker health server stopped", "err", err)
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	logger.Info("MailSentinel background worker started", "health_addr", workerPort)
	for {
		if n, err := engine.ProcessDueJobs(ctx, 25); err != nil {
			logger.Error("process monitoring jobs error", "err", err)
		} else if n > 0 {
			logger.Info("processed due monitoring jobs", "count", n)
		}

		select {
		case <-ctx.Done():
			logger.Info("worker shutting down")
			shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = healthSrv.Shutdown(shutCtx)
			cancel()
			return
		case <-ticker.C:
		}
	}
}
