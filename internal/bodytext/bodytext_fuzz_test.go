package bodytext

import (
	"bytes"
	"testing"
)

func FuzzDecode(f *testing.F) {
	f.Add([]byte("hello"), "identity", int64(1024))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00}, "gzip", int64(1024))
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd}, "zstd", int64(1024))
	f.Add([]byte{}, "br", int64(1024))
	f.Fuzz(func(t *testing.T, data []byte, encoding string, max int64) {
		if max < 0 {
			max = 0
		}
		if max > 1<<20 {
			max = 1 << 20
		}
		out, ok := Decode(bytes.NewReader(data), encoding, max)
		if ok && int64(len(out)) > max {
			t.Fatalf("decoded %d bytes exceeds max %d", len(out), max)
		}
	})
}
