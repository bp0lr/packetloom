// Package agentops implements the surface for agents that is not pure corpus
// reading: search, site map, status/metrics, dynamic tokens, and active
// capability (replay and probes). The API consumes it through interfaces; cmd
// composes it with the store, the Authenticator, and the capture.Manager.
package agentops

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/store"
)

// Backend brings together store and proxy for agent views.
type Backend struct {
	Store   *store.Store
	Capture *capture.Manager
	Ready   func(ctx context.Context) error
	Version string
	// SearchMaxBytes bounds the text read for snippets.
	SearchMaxBytes int64

	replays atomic.Int64
	probes  atomic.Int64
}

// Search delegates to the FTS index.
func (b *Backend) Search(ctx context.Context, projectID string, q model.SearchQuery) ([]model.SearchHit, int64, error) {
	return b.Store.Search(ctx, projectID, q)
}

// SearchSnippet returns the field and snippet around the term.
func (b *Backend) SearchSnippet(ctx context.Context, c model.Capture, needle string) (string, string) {
	return b.Store.SearchSnippet(ctx, c, needle, b.SearchMaxBytes)
}

// IndexLag is the number of captures pending indexing.
func (b *Backend) IndexLag(ctx context.Context) int64 {
	st, err := b.Store.RuntimeStats(ctx)
	if err != nil {
		return -1
	}
	return st.IndexerLag
}

// Sessions lists sessions with counts.
func (b *Backend) Sessions(ctx context.Context, projectID string) ([]model.SessionSummary, error) {
	return b.Store.Sessions(ctx, projectID)
}

// Hosts builds the site map.
func (b *Backend) Hosts(ctx context.Context, projectID string, f model.HostFilter) ([]model.HostSummary, error) {
	return b.Store.Hosts(ctx, projectID, f)
}

// Status gathers readiness, proxy, quota, and index.
func (b *Backend) Status(ctx context.Context) (model.ServiceStatus, error) {
	// Any read credential from any project sees Status: Degraded
	// is a fixed reason, never err.Error() (blob paths, SQL, etc.). The
	// detail stays in /readyz and store logs.
	out := model.ServiceStatus{Version: b.Version, Ready: true}
	if b.Ready != nil {
		if err := b.Ready(ctx); err != nil {
			out.Ready = false
			out.Degraded = "persistence_or_admission"
		}
	}
	rs, err := b.Store.RuntimeStats(ctx)
	if err != nil {
		return out, err
	}
	if rs.Degraded != "" && out.Degraded == "" {
		out.Degraded = "store_degraded"
	}
	out.DBBytes, out.WALBytes, out.FTSBytes = rs.DBBytes, rs.WALBytes, rs.FTSBytes
	out.BlobBytes, out.BlobCapacity, out.QuotaBytes = rs.BlobBytes, rs.BlobCapacity, rs.QuotaBytes
	out.IndexLag = rs.IndexerLag
	if b.Capture != nil {
		cs := b.Capture.Stats()
		out.InflightCaptures = cs.Inflight
		out.MaxConcurrent = cs.MaxConcurrent
		out.AdmissionWaiting = cs.Waiting
		out.AdmissionRejected = cs.AdmissionRejected
	}
	return out, nil
}

// Metrics returns the status in Prometheus exposition format (text).
func (b *Backend) Metrics(ctx context.Context) (string, error) {
	st, err := b.Status(ctx)
	if err != nil {
		return "", err
	}
	var w strings.Builder
	gauge := func(name, help string, v any) {
		fmt.Fprintf(&w, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, v)
	}
	counter := func(name, help string, v any) {
		fmt.Fprintf(&w, "# HELP %s %s\n# TYPE %s counter\n%s %v\n", name, help, name, name, v)
	}
	ready := 0
	if st.Ready {
		ready = 1
	}
	gauge("packetloom_ready", "1 if persistence and admission are operational.", ready)
	gauge("packetloom_inflight_captures", "Captures currently open.", st.InflightCaptures)
	gauge("packetloom_max_concurrent_captures", "Admission slots.", st.MaxConcurrent)
	gauge("packetloom_admission_waiting", "Requests waiting for an admission slot.", st.AdmissionWaiting)
	counter("packetloom_admission_rejected_total", "Requests rejected because admission was saturated.", st.AdmissionRejected)
	gauge("packetloom_db_bytes", "SQLite main file size.", st.DBBytes)
	gauge("packetloom_wal_bytes", "SQLite WAL size.", st.WALBytes)
	gauge("packetloom_fts_bytes", "Full-text index size.", st.FTSBytes)
	gauge("packetloom_blob_bytes", "Stored body bytes.", st.BlobBytes)
	gauge("packetloom_blob_capacity_bytes", "Body byte capacity.", st.BlobCapacity)
	gauge("packetloom_search_index_lag", "Captures pending full-text indexing.", st.IndexLag)

	h := b.Store.CommitStats()
	fmt.Fprintf(&w, "# HELP packetloom_store_commit_seconds Group-commit batch latency.\n# TYPE packetloom_store_commit_seconds histogram\n")
	for i, le := range h.Buckets {
		fmt.Fprintf(&w, "packetloom_store_commit_seconds_bucket{le=\"%g\"} %d\n", le, h.Cumulative[i])
	}
	fmt.Fprintf(&w, "packetloom_store_commit_seconds_bucket{le=\"+Inf\"} %d\n", h.Count)
	fmt.Fprintf(&w, "packetloom_store_commit_seconds_sum %g\npacketloom_store_commit_seconds_count %d\n", h.SumSeconds, h.Count)
	counter("packetloom_store_batched_ops_total", "Capture write operations committed in batches.", h.BatchedOps)
	counter("packetloom_replay_total", "Replays executed.", b.replays.Load())
	counter("packetloom_probe_total", "Probe templates executed.", b.probes.Load())
	return w.String(), nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
