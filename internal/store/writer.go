package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Group commit for the capture hot path.
//
// BeginCapture/UpdateCapture/FinalizeCapture queue their transactional work
// in a single writer. The writer takes the first operation, drains those already
// queued (without waiting for a window: under low load it adds no latency) and
// executes them in ONE transaction, each inside its SAVEPOINT. An error
// reverts only that operation; a COMMIT failure is reported to all. The
// fixed commit cost (WAL frames, checkpoints) is amortized across captures.
//
// Each operation runs with a writer context (not the caller's): in
// SQLite, interrupting a statement inside an explicit transaction
// reverts the whole transaction, which would affect other captures in the batch.
// The caller can only cancel while its operation waits in the queue.

const (
	writeQueueSize = 4096
	maxBatchOps    = 128
	writeOpTimeout = 30 * time.Second
	batchSavepoint = "pl_op"
)

type writeOp struct {
	ctx  context.Context // caller's: only checked before executing
	fn   func(ctx context.Context, tx *sql.Tx) error
	done chan error
}

type groupWriter struct {
	ops  chan *writeOp
	stop chan struct{}
	quit chan struct{}
}

func (s *Store) startWriter() {
	s.gw = &groupWriter{
		ops:  make(chan *writeOp, writeQueueSize),
		stop: make(chan struct{}),
		quit: make(chan struct{}),
	}
	go s.writerLoop()
}

func (s *Store) stopWriter() {
	if s.gw == nil {
		return
	}
	close(s.gw.stop)
	<-s.gw.quit
}

// runWrite executes fn in the grouped writer and waits for its result.
func (s *Store) runWrite(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if s.gw == nil {
		return errors.New("store: writer not started")
	}
	op := &writeOp{ctx: ctx, fn: fn, done: make(chan error, 1)}
	select {
	case s.gw.ops <- op:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.gw.stop:
		return fmt.Errorf("store: closed")
	}
	select {
	case err := <-op.done:
		return err
	case <-s.gw.quit:
		// The writer finished: the result was already delivered or the op
		// was discarded during the final drain.
		select {
		case err := <-op.done:
			return err
		default:
			return fmt.Errorf("store: closed")
		}
	}
}

func (s *Store) writerLoop() {
	defer close(s.gw.quit)
	batch := make([]*writeOp, 0, maxBatchOps)
	for {
		select {
		case <-s.gw.stop:
			s.drainOnStop()
			return
		case op := <-s.gw.ops:
			batch = append(batch[:0], op)
		}
	collect:
		for len(batch) < maxBatchOps {
			select {
			case op := <-s.gw.ops:
				batch = append(batch, op)
			default:
				break collect
			}
		}
		s.commitBatch(batch)
	}
}

// drainOnStop executes what was already queued before closing: an admitted
// capture must not lose its Finalize due to stop order.
func (s *Store) drainOnStop() {
	for {
		batch := make([]*writeOp, 0, maxBatchOps)
	collect:
		for len(batch) < maxBatchOps {
			select {
			case op := <-s.gw.ops:
				batch = append(batch, op)
			default:
				break collect
			}
		}
		if len(batch) == 0 {
			return
		}
		s.commitBatch(batch)
	}
}

func (s *Store) commitBatch(batch []*writeOp) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), writeOpTimeout)
	defer cancel()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		err = fmt.Errorf("store: begin batch: %w", err)
		for _, op := range batch {
			op.done <- err
		}
		return
	}
	results := make([]error, len(batch))
	applied := 0
	for i, op := range batch {
		if err := op.ctx.Err(); err != nil {
			results[i] = err
			continue
		}
		if _, err := tx.ExecContext(ctx, "SAVEPOINT "+batchSavepoint); err != nil {
			results[i] = fmt.Errorf("store: savepoint: %w", err)
			continue
		}
		if err := op.fn(ctx, tx); err != nil {
			results[i] = err
			if _, rbErr := tx.ExecContext(ctx, "ROLLBACK TO "+batchSavepoint); rbErr != nil {
				// Without being able to revert the op, the entire batch becomes invalid.
				_ = tx.Rollback()
				failAll(batch, fmt.Errorf("store: revert batch op: %w (cause: %v)", rbErr, err))
				return
			}
			_, _ = tx.ExecContext(ctx, "RELEASE "+batchSavepoint)
			continue
		}
		if _, err := tx.ExecContext(ctx, "RELEASE "+batchSavepoint); err != nil {
			_ = tx.Rollback()
			failAll(batch, fmt.Errorf("store: release savepoint: %w", err))
			return
		}
		applied++
	}
	if err := tx.Commit(); err != nil {
		failAll(batch, fmt.Errorf("store: commit batch: %w", err))
		return
	}
	if applied > 0 {
		s.metrics.observeBatch(start, applied)
	}
	for i, op := range batch {
		op.done <- results[i]
	}
}

func failAll(batch []*writeOp, err error) {
	for _, op := range batch {
		op.done <- err
	}
}
