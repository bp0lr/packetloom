package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/packetloom/packetloom/internal/config"
)

// runMigrate opens the store (migrations, compaction and VACUUM) and closes it.
// It is meant to migrate a large volume before starting the service, without
// competing with the healthcheck or the container start_period.
func runMigrate(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadOffline(strings.TrimSpace(*configPath))
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	slog.Info("packetloom migrate starting", "data_dir", cfg.DataDir)
	st, err := openStore(context.Background(), cfg)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := st.Close(); err != nil {
		return fmt.Errorf("store close: %w", err)
	}
	slog.Info("packetloom migrate done")
	return nil
}
