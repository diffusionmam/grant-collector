// Command grantwatch runs the monitor on your own machine or server.
// The same code runs on Vercel through the functions in /api.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"grantwatch/core"
)

func main() {
	cfgPath := flag.String("config", "", "config file (default: the built-in core/config.json)")
	once := flag.Bool("once", false, "check every source once, then exit (for cron or testing)")
	diagnose := flag.Bool("diagnose", false, "test every source from this network, explain any failures, then exit")
	serve := flag.String("serve", "", "also serve /api/status and /api/slack on this address, e.g. :8080")
	verbose := flag.Bool("v", false, "debug logging")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *diagnose {
		dctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		fmt.Printf("Testing %d sources from this network as %q …\n\n", len(cfg.Sources), cfg.UserAgentString())
		core.PrintDiagnosis(os.Stdout, core.Diagnose(dctx, cfg))
		return
	}

	backend := core.BackendFromEnv(cfg)
	store, err := core.OpenStore(ctx, backend)
	if err != nil {
		fmt.Fprintln(os.Stderr, "state:", err)
		os.Exit(2)
	}

	if *serve != "" {
		srv := &core.Server{Config: cfg, Backend: backend, Logger: log}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/status", srv.Status)
		mux.HandleFunc("/api/slack", srv.Slack)
		// /api/cron is not exposed here: the built-in hourly loop already runs.
		hs := &http.Server{Addr: *serve, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			log.Info("serving", "addr", *serve)
			if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("http server", "err", err)
			}
		}()
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = hs.Shutdown(sctx)
		}()
	}

	reports := core.Run(ctx, cfg, store, backend, core.RunOptions{Once: *once, Logger: log})
	failed := 0
	for _, r := range reports {
		if r.Status == "failed" {
			failed++
		}
	}
	if failed > 0 {
		log.Warn("some sources failed; run with -diagnose to see why", "failed", failed)
	}
	log.Info("grantwatch stopped")
}
