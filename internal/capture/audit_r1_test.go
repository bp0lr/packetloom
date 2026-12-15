package capture

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// blockingBeginStore blocks BeginCapture until the test releases it.
type blockingBeginStore struct {
	*fakeStore
	entered chan struct{}
	release chan struct{}
	fail    error
}

func (s *blockingBeginStore) BeginCapture(ctx context.Context, c model.Capture) (model.Capture, error) {
	close(s.entered)
	<-s.release
	if s.fail != nil {
		return model.Capture{}, s.fail
	}
	return s.fakeStore.BeginCapture(ctx, c)
}

func waitActiveZero(t *testing.T, m *Manager) {
	t.Helper()
	done := make(chan struct{})
	go func() { m.active.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("active WaitGroup never reached zero")
	}
}

// Regression: if shutdown finalized a flow with BeginCapture in flight and
// then BeginCapture failed, active.Done/lim.release ran twice (panic "negative
// WaitGroup counter") and FinalizeCapture was called without an ID.
func TestShutdownFinalizeRacingFailedBegin(t *testing.T) {
	inner := &fakeStore{}
	store := &blockingBeginStore{fakeStore: inner, entered: make(chan struct{}), release: make(chan struct{}), fail: errors.New("boom")}
	m := testManager(t, store, nil)
	f := newFlow("GET", "https://allowed.test/x")

	errCh := make(chan error, 1)
	go func() {
		_, err := m.beginCapture(context.Background(), f, model.Capture{ProjectID: "proj"})
		errCh <- err
	}()
	<-store.entered
	m.finalizeLeftovers("shutdown deadline: capture did not finish")
	close(store.release)
	if err := <-errCh; err == nil {
		t.Fatal("beginCapture must report the store error")
	}
	waitActiveZero(t, m)
	if got := len(m.lim.slots); got != 0 {
		t.Fatalf("admission slots in use = %d, want 0", got)
	}
	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.finalized) != 0 {
		t.Fatalf("FinalizeCapture called %d times for a never-admitted capture", len(inner.finalized))
	}
}

// If BeginCapture succeeds after shutdown finalized the flow, the capture does
// not remain capturing: beginCapture closes it as interrupted.
func TestShutdownFinalizeRacingSuccessfulBegin(t *testing.T) {
	inner := &fakeStore{}
	store := &blockingBeginStore{fakeStore: inner, entered: make(chan struct{}), release: make(chan struct{})}
	m := testManager(t, store, nil)
	f := newFlow("GET", "https://allowed.test/x")

	errCh := make(chan error, 1)
	go func() {
		_, err := m.beginCapture(context.Background(), f, model.Capture{ProjectID: "proj"})
		errCh <- err
	}()
	<-store.entered
	m.finalizeLeftovers("shutdown deadline: capture did not finish")
	close(store.release)
	if err := <-errCh; !errors.Is(err, ErrDraining) {
		t.Fatalf("beginCapture err = %v, want ErrDraining", err)
	}
	waitActiveZero(t, m)
	if got := len(m.lim.slots); got != 0 {
		t.Fatalf("admission slots in use = %d, want 0", got)
	}
	if st := m.flowState(f); st != nil {
		t.Fatal("flow still registered")
	}
	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.finalized) != 1 || inner.finalized[0].State != model.CaptureStateInterrupted || inner.finalized[0].ID == "" {
		t.Fatalf("finalized = %+v, want one interrupted capture with ID", inner.finalized)
	}
}

// persistUpdate does not commit metadata identical to the last persisted one
// (each longTimer tick of a long WS generated a commit and a version).
func TestPersistUpdateSkipsUnchangedMetadata(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	a := &captureAddon{m: m}
	f := newFlow("GET", "https://allowed.test/x")
	st := startedState(m, f)

	a.persistUpdate(st)
	a.persistUpdate(st)
	store.mu.Lock()
	got := store.updates
	store.mu.Unlock()
	if got != 1 {
		t.Fatalf("updates after two identical persists = %d, want 1", got)
	}
	st.mu.Lock()
	st.capture.Response = &model.Response{Status: 200}
	st.mu.Unlock()
	a.persistUpdate(st)
	store.mu.Lock()
	got = store.updates
	store.mu.Unlock()
	if got != 2 {
		t.Fatalf("updates after a change = %d, want 2", got)
	}
}
