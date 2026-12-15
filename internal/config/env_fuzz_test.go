package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func FuzzParseOwnerKey(f *testing.F) {
	f.Add([]byte(strings.Repeat("ab", 32)))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))))
	f.Add([]byte("short"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		key, err := parseOwnerKey(raw)
		if err != nil {
			return
		}
		if len(key) == 0 || len(key) > maxOwnerKeyFileBytes {
			t.Fatalf("accepted key with invalid length %d", len(key))
		}
	})
}
