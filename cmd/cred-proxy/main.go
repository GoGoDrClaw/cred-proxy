// Command cred-proxy starts the credential-injecting reverse proxy.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/GoGoDrClaw/cred-proxy/internal/adminapi"
	"github.com/GoGoDrClaw/cred-proxy/internal/audit"
	"github.com/GoGoDrClaw/cred-proxy/internal/config"
	"github.com/GoGoDrClaw/cred-proxy/internal/injector"
	"github.com/GoGoDrClaw/cred-proxy/internal/oauth"
	"github.com/GoGoDrClaw/cred-proxy/internal/proxy"
	"github.com/GoGoDrClaw/cred-proxy/internal/store"
	vaultclient "github.com/hashicorp/vault-client-go"
)

func main() {
	if err := run(); err != nil {
		slog.Error("startup failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Connect to PostgreSQL.
	pg, err := store.NewPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect to postgres: %w", err)
	}
	defer pg.Close()

	// Connect to Vault.
	vc, err := vaultclient.New(
		vaultclient.WithAddress(cfg.VaultAddr),
		vaultclient.WithRequestTimeout(10*time.Second),
	)
	if err != nil {
		return fmt.Errorf("create vault client: %w", err)
	}
	vc.SetToken(cfg.VaultToken)

	// Build shared components.
	oauthCache := oauth.NewCache()
	auditWriter := audit.NewWriter(pg)
	defer auditWriter.Close()

	inj := injector.New(vc, cfg.VaultTransitKey, oauthCache)

	// Build proxy handler.
	proxyHandler := proxy.NewHandler(pg, inj, auditWriter, cfg.RequestTimeout, cfg.AllowPrivateTargets)

	proxyRouter := chi.NewRouter()
	proxyRouter.Use(middleware.RequestID)
	proxyRouter.Use(middleware.RealIP)
	proxyRouter.Use(middleware.Recoverer)
	proxyRouter.HandleFunc("/s/{secretID}/*", proxyHandler.ServeHTTP)
	proxyRouter.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Build admin handler.
	adminHandler := adminapi.NewHandler(pg, vc, cfg.VaultTransitKey, cfg.AdminKey)

	// Start servers.
	proxySrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.ProxyPort),
		Handler:      proxyRouter,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 0, // no write timeout — responses may stream indefinitely
		IdleTimeout:  120 * time.Second,
	}

	adminSrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.AdminPort),
		Handler:      adminHandler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	errCh := make(chan error, 2)

	go func() {
		slog.Info("proxy listening", "addr", proxySrv.Addr)
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("proxy: %w", err)
		}
	}()

	go func() {
		slog.Info("admin API listening", "addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("admin: %w", err)
		}
	}()

	// Wait for signal or startup error.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case <-quit:
		slog.Info("shutting down")
	}

	// Graceful shutdown with a timeout.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()

	if err := proxySrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("proxy shutdown", "err", err)
	}
	if err := adminSrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("admin shutdown", "err", err)
	}

	return nil
}
