package main

import (
	"context"
	"errors"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/store"
)

// openStore opens the durable volume with the configured limits.
// Recovery of active captures and expired leases happens inside Open; from
// here on the store is the only writer to the volume.
func openStore(ctx context.Context, cfg *config.Config) (*store.Store, error) {
	if cfg == nil {
		return nil, errors.New("config nil")
	}
	st, err := store.Open(ctx, store.Options{
		DataDir:     cfg.DataDir,
		ReaderLimit: cfg.EffectiveAPIReaders(),
		QuotaBytes:  cfg.Limits.QuotaBytes,
		Durability:  cfg.Durability,
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}
