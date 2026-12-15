package store

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func TestUnlimitedQuotaAndBodyWriter(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, Options{DataDir: t.TempDir(), ReaderLimit: 2, QuotaBytes: 0})
	if err != nil {
		t.Fatalf("Open unlimited: %v", err)
	}
	defer s.Close()
	body := bytes.Repeat([]byte("a"), 2<<20)
	bw, err := s.NewBodyWriter(ctx, "default", 0)
	if err != nil {
		t.Fatalf("NewBodyWriter unlimited: %v", err)
	}
	if _, err := bw.Write(body); err != nil {
		t.Fatalf("Write: %v", err)
	}
	ref, err := bw.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if ref.ObservedBytes != int64(len(body)) || ref.StoredBytes != int64(len(body)) || ref.Truncated {
		t.Fatalf("ref = %+v", ref)
	}
}

func TestQuotaReservesInFlightBodyWrites(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 256<<10, nil)
	chunk := bytes.Repeat([]byte("a"), 100<<10)
	w1, err := s.NewBodyWriter(ctx, "default", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Write(chunk); err != nil {
		t.Fatalf("first writer write: %v", err)
	}
	w2, err := s.NewBodyWriter(ctx, "default", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(chunk); !errors.Is(err, model.ErrQuotaExceeded) {
		t.Fatalf("second concurrent write err = %v, want quota exceeded", err)
	}
	_ = w2.Abort()
	if _, err := w1.Finish(); err != nil {
		t.Fatalf("first writer finish: %v", err)
	}
}

func TestHeaderTextCapsBytes(t *testing.T) {
	headers := []model.Header{
		{Name: "X-One", Value: strings.Repeat("a", 80)},
		{Name: "X-Two", Value: strings.Repeat("b", 80)},
	}
	got := headerText(headers, 64)
	if len(got) > 64 || !strings.HasPrefix(got, "X-One: ") {
		t.Fatalf("headerText len=%d prefix=%q", len(got), got)
	}
}
