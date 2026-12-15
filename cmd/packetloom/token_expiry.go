package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/packetloom/packetloom/internal/config"
)

// dynamicTokenExpiryInterval bounds how long an established proxy connection
// can outlive its dynamic token's expiry.
const dynamicTokenExpiryInterval = 30 * time.Second

func runDynamicTokenExpiry(ctx context.Context, auth *config.Authenticator, closeConnections func(string), logger *slog.Logger) {
	ticker := time.NewTicker(dynamicTokenExpiryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			for _, tokenID := range auth.RemoveExpiredDynamic(now) {
				closeConnections(tokenID)
				if logger != nil {
					logger.Info("dynamic token expired", "token_id", tokenID)
				}
			}
		}
	}
}
