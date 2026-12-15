package capture

import (
	"context"
	"errors"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

// Regression (2026-11-19): a single store timeout left capture permanently
// degraded and /readyz at 503 until the process restarted, even though
// persistence was already working. A subsequent successful write must declare
// recovery.
func TestDegradedClearsAfterSuccessfulStoreWrite(t *testing.T) {
	store := &fakeStore{beginErr: errors.New("store: context deadline exceeded")}
	m := testManager(t, store, nil)
	m.started = true

	f := newFlow("GET", "https://allowed.test/x")
	if _, err := m.beginCapture(context.Background(), f, model.Capture{ProjectID: "proj"}); err == nil {
		t.Fatal("beginCapture must fail while the store fails")
	}
	m.degrade(errors.New("begin capture: store: context deadline exceeded"))
	if err := m.Ready(); err == nil {
		t.Fatal("readiness must report the degradation")
	}

	store.mu.Lock()
	store.beginErr = nil
	store.mu.Unlock()

	f2 := newFlow("GET", "https://allowed.test/y")
	if _, err := m.beginCapture(context.Background(), f2, model.Capture{ProjectID: "proj"}); err != nil {
		t.Fatalf("beginCapture after recovery: %v", err)
	}
	if err := m.Ready(); err != nil {
		t.Fatalf("readiness must recover after a successful store write, got %v", err)
	}
	if m.LastError() != nil {
		t.Fatal("LastError must be cleared after recovery")
	}
}

// A write that started before the last failure proves nothing about the
// subsequent state: it must not clear the degradation.
func TestDegradedNotClearedByWriteStartedBeforeFailure(t *testing.T) {
	m := testManager(t, &fakeStore{}, nil)
	m.started = true

	before := m.storeOpStart()
	m.degrade(errors.New("finalize capture: timeout"))

	m.recoverIfHealthy(before)
	if m.Ready() == nil {
		t.Fatal("a write started before the failure must not clear degradation")
	}

	m.recoverIfHealthy(m.storeOpStart())
	if err := m.Ready(); err != nil {
		t.Fatalf("a write started after the failure must clear degradation, got %v", err)
	}
}
