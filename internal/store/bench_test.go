package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func openBenchStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(context.Background(), Options{
		DataDir:           b.TempDir(),
		ReaderLimit:       8,
		QuotaBytes:        8 << 30,
		StateReserveBytes: 64 << 20,
	})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	b.Cleanup(func() { _ = s.Close() })
	return s
}

func benchHeaders(n int) []model.Header {
	h := make([]model.Header, n)
	for i := range h {
		h[i] = model.Header{Name: fmt.Sprintf("X-Header-%d", i), Value: "value-value-value"}
	}
	return h
}

// captureLifecycle is the writer cost of a normal HTTP capture:
// Begin + Finalize, realistic headers.
func captureLifecycle(b *testing.B, s *Store, i int) {
	c := newHTTPCapture("bench", fmt.Sprintf("http://bench.test/api/item/%d?q=1", i), time.Now())
	c.Request.Headers = benchHeaders(10)
	c.Session = "bench"
	got, err := s.BeginCapture(context.Background(), c)
	if err != nil {
		b.Fatalf("Begin: %v", err)
	}
	got.State = model.CaptureStateComplete
	now := time.Now()
	got.CompletedAt = &now
	got.Response = &model.Response{
		Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: benchHeaders(12)},
		Status:  200,
	}
	if err := s.FinalizeCapture(context.Background(), got); err != nil {
		b.Fatalf("Finalize: %v", err)
	}
}

func BenchmarkCaptureLifecycle(b *testing.B) {
	s := openBenchStore(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		captureLifecycle(b, s, i)
	}
}

func BenchmarkCaptureLifecycleParallel(b *testing.B) {
	s := openBenchStore(b)
	var n int64
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n++
			captureLifecycle(b, s, int(n))
		}
	})
}

// BenchmarkListCaptures100k measures a 50-item page over 100k captures.
func BenchmarkListCaptures100k(b *testing.B) {
	if testing.Short() {
		b.Skip("corpus grande")
	}
	s := openBenchStore(b)
	total := 100_000
	if v := os.Getenv("PL_BENCH_TOTAL"); v != "" {
		total, _ = strconv.Atoi(v)
	}
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < total; i += 16 {
				captureLifecycle(b, s, i)
			}
		}(w)
	}
	wg.Wait()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		page, err := s.ListCaptures(context.Background(), "bench", model.CaptureFilter{CaptureQuery: model.CaptureQuery{}, Limit: 50})
		if err != nil {
			b.Fatal(err)
		}
		if len(page.Items) != 50 {
			b.Fatalf("items=%d", len(page.Items))
		}
	}
}
