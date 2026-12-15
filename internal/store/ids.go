package store

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

func newOpaqueID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: generate id: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
