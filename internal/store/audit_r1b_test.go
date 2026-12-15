package store

import (
	"context"
	"errors"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func TestRawSearchCannotEscapeFieldFilter(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	for _, q := range []string{`a) OR (b`, `{url} : x`, `url:x`, `(a`, `"a`} {
		_, _, err := s.Search(context.Background(), "p", model.SearchQuery{Q: q, Raw: true, Fields: []string{"resp_body"}})
		if !errors.Is(err, model.ErrInvalidArgument) {
			t.Fatalf("raw %q: err = %v, want invalid argument", q, err)
		}
	}
	if _, _, err := s.Search(context.Background(), "p", model.SearchQuery{Q: `(a OR b) AND c*`, Raw: true}); err != nil {
		t.Fatalf("valid raw query rejected: %v", err)
	}
}
