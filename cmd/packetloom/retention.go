package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/packetloom/packetloom/internal/store"
)

// retentionInterval is the cadence recommended by the store to apply
// limits.retention. An initial pass runs at startup.
const retentionInterval = 15 * time.Minute

// runRetention applies retention periodically and stops when ctx is canceled.
// It does not block readiness or shutdown: the caller waits for retentionDone
// before closing the store.
func runRetention(ctx context.Context, st *store.Store, maxAge time.Duration, logger *slog.Logger, done chan<- struct{}) {
	defer close(done)

	ticker := time.NewTicker(retentionInterval)
	defer ticker.Stop()

	for {
		_, err := st.EnforceRetention(ctx, store.RetentionPolicy{
			MaxAge: maxAge,
			Now:    time.Now().UTC(),
		})
		if err != nil {
			logger.Error("retention failed", "error", err)
		} else {
			logger.Debug("retention applied")
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
