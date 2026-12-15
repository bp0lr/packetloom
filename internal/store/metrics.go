package store

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// commitBuckets are the upper bounds (seconds) of the capture commit
// latency histogram.
var commitBuckets = []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5}

// storeMetrics accumulates cheap (atomic) counters for /metrics.
type storeMetrics struct {
	commits     atomic.Int64
	commitNanos atomic.Int64
	buckets     [8]atomic.Int64
	batches     atomic.Int64
	batchedOps  atomic.Int64
}

// observeBatch records a grouped commit of n operations.
func (m *storeMetrics) observeBatch(start time.Time, n int) {
	m.batches.Add(1)
	m.batchedOps.Add(int64(n))
	m.observeCommit(start)
}

func (m *storeMetrics) observeCommit(start time.Time) {
	d := time.Since(start)
	m.commits.Add(1)
	m.commitNanos.Add(int64(d))
	sec := d.Seconds()
	for i, le := range commitBuckets {
		if sec <= le {
			m.buckets[i].Add(1)
		}
	}
}

// CommitHistogram is a view of the capture commit histogram.
type CommitHistogram struct {
	Batches    int64
	BatchedOps int64
	Count      int64
	SumSeconds float64
	Buckets    []float64 // upper bounds
	Cumulative []int64   // cumulative count per bound
}

// CommitStats returns the cumulative capture commit histogram.
func (s *Store) CommitStats() CommitHistogram {
	h := CommitHistogram{
		Batches:    s.metrics.batches.Load(),
		BatchedOps: s.metrics.batchedOps.Load(),
		Count:      s.metrics.commits.Load(),
		SumSeconds: time.Duration(s.metrics.commitNanos.Load()).Seconds(),
		Buckets:    append([]float64(nil), commitBuckets...),
		Cumulative: make([]int64, len(commitBuckets)),
	}
	for i := range commitBuckets {
		h.Cumulative[i] = s.metrics.buckets[i].Load()
	}
	return h
}

// RuntimeStats are size metrics intended for /v1/status and /metrics.
// They are cheap: they do not scan large tables.
type RuntimeStats struct {
	DBBytes      int64
	WALBytes     int64
	FTSBytes     int64
	QuotaBytes   int64
	BlobBytes    int64
	BlobCapacity int64
	IndexerLag   int64
	Degraded     string
}

// RuntimeStats gathers DB/WAL/FTS size, quota, and state.
func (s *Store) RuntimeStats(ctx context.Context) (RuntimeStats, error) {
	var st RuntimeStats
	if err := s.ensureOpen(); err != nil {
		return st, err
	}
	dbPath := filepath.Join(s.opts.DataDir, databaseName)
	if info, err := os.Stat(dbPath); err == nil {
		st.DBBytes = info.Size()
	}
	if info, err := os.Stat(dbPath + "-wal"); err == nil {
		st.WALBytes = info.Size()
	}
	st.QuotaBytes = s.opts.QuotaBytes
	st.BlobBytes = s.blobs.used.Load()
	st.BlobCapacity = s.blobs.capacity
	st.FTSBytes = s.ftsBytes(ctx)
	st.IndexerLag = s.indexerLag(ctx)
	s.degradedMu.Lock()
	if s.degraded != nil {
		st.Degraded = s.degraded.Error()
	}
	s.degradedMu.Unlock()
	return st, nil
}
