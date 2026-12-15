package api

import (
	"net/url"
	"testing"
)

func FuzzParseCaptureQuery(f *testing.F) {
	for _, seed := range []string{
		"limit=50&status_class=2xx",
		"host=example.test&method=GET",
		"snapshot_seq=1&cursor=abc",
		"url_contains=%00%ff&header=X-Test:value",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		values, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		query, err := parseCaptureQuery(values)
		if err != nil {
			return
		}
		_ = query
	})
}
