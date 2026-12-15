package bodytext

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const sample = `{"message":"hello world","n":1}`

func compress(t *testing.T, enc string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w interface {
		Write([]byte) (int, error)
		Close() error
	}
	switch enc {
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "zlib":
		w = zlib.NewWriter(&buf)
	case "rawdeflate":
		fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		w = fw
	case "br":
		w = brotli.NewWriter(&buf)
	case "zstd":
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		w = zw
	default:
		t.Fatalf("unknown encoding %s", enc)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeEncodings(t *testing.T) {
	cases := []struct{ header, kind string }{
		{"gzip", "gzip"},
		{"x-gzip", "gzip"},
		// Regression: HTTP "deflate" is zlib (RFC 9110) and used to fail.
		{"deflate", "zlib"},
		{"deflate", "rawdeflate"},
		{"br", "br"},
		{"zstd", "zstd"},
	}
	for _, tc := range cases {
		got, ok := Decode(bytes.NewReader(compress(t, tc.kind, []byte(sample))), tc.header, 1<<20)
		if !ok || string(got) != sample {
			t.Fatalf("%s/%s: ok=%v got=%q", tc.header, tc.kind, ok, got)
		}
	}
	got, ok := Decode(strings.NewReader(sample), " Identity ", 1<<20)
	if !ok || string(got) != sample {
		t.Fatalf("identity: %q", got)
	}
	if _, ok := Decode(strings.NewReader(sample), "compress", 1<<20); ok {
		t.Fatal("unsupported encoding must report ok=false")
	}
	if _, ok := Decode(strings.NewReader("not gzip"), "gzip", 1<<20); ok {
		t.Fatal("invalid stream must report ok=false")
	}
}

func TestDecodeIsBounded(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 1<<20)
	for _, kind := range []string{"gzip", "zstd", "br"} {
		got, ok := Decode(bytes.NewReader(compress(t, kind, big)), kind, 100)
		if !ok || len(got) != 100 {
			t.Fatalf("%s: len=%d ok=%v, want exactly 100 bytes", kind, len(got), ok)
		}
	}
	// Truncated prefix of a compressed stream: what was decoded is still
	// useful.
	gz := compress(t, "gzip", big)
	got, ok := Decode(bytes.NewReader(gz[:len(gz)/2]), "gzip", 1<<21)
	if !ok || len(got) == 0 {
		t.Fatalf("truncated gzip: len=%d ok=%v", len(got), ok)
	}
}

func TestIsText(t *testing.T) {
	if IsText(nil) || IsText([]byte{0x00, 'a'}) || IsText([]byte{0xff, 0xfe, 0xfd, 0xfc, 'a'}) {
		t.Fatal("binary/empty must not be text")
	}
	// A multibyte rune cut at the end of the 4096-byte prefix is tolerated.
	text := strings.Repeat("a", 4095) + "€" // '€' is 3 bytes: it is cut
	if !IsText([]byte(text)) {
		t.Fatal("rune cut at the sample boundary must still be text")
	}
	if !IsText([]byte("汉字"[:len("汉字")-1])) {
		t.Fatal("rune cut at the end must still be text")
	}
}

func TestMinified(t *testing.T) {
	if Minified([]byte("short")) {
		t.Fatal("short input is never minified")
	}
	if !Minified(bytes.Repeat([]byte("x"), 5000)) {
		t.Fatal("one long line must be minified")
	}
	if Minified([]byte(strings.Repeat(strings.Repeat("y", 80)+"\n", 100))) {
		t.Fatal("normal lines are not minified")
	}
}

func TestSearchableAndTextual(t *testing.T) {
	for ct, want := range map[string]bool{
		"application/json; charset=utf-8": true, "text/html": true, "": true,
		"application/javascript": false, "text/css": false, "image/png": false, "application/octet-stream": false,
	} {
		if got := Searchable(ct); got != want {
			t.Fatalf("Searchable(%q) = %v", ct, got)
		}
	}
}

func TestSnippet(t *testing.T) {
	if got := Snippet("Hello World", "WORLD", 200); got != "Hello World" {
		t.Fatalf("snippet = %q", got)
	}
	if Snippet("abc", "zzz", 10) != "" || Snippet("", "a", 10) != "" || Snippet("a", "", 10) != "" {
		t.Fatal("no match must be empty")
	}
	long := strings.Repeat("x ", 200) + "needle" + strings.Repeat(" y", 200)
	got := Snippet(long, "needle", 40)
	if !strings.Contains(got, "needle") || !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "…") {
		t.Fatalf("windowed snippet = %q", got)
	}
}

// Regression: strings.ToLower changes the byte length of some runes
// ('İ' 2→3 bytes, Kelvin sign 3→1); the index must map back to the original.
func TestSnippetUnicodeLengthChanges(t *testing.T) {
	prefix := strings.Repeat("İ", 100) // 200 bytes, 300 lowercased
	text := prefix + " secret-marker tail"
	got := Snippet(text, "SECRET-MARKER", 20)
	if !strings.Contains(got, "secret-marker") {
		t.Fatalf("snippet = %q, want it to contain the match", got)
	}
	kelvin := strings.Repeat("K", 100) + " needle here" // K: 3 bytes → 'k' 1 byte
	if got := Snippet(kelvin, "needle", 12); !strings.Contains(got, "needle") {
		t.Fatalf("kelvin snippet = %q", got)
	}
	// The match may also include runes that change length.
	if got := Snippet("abc Key def", "key", 50); !strings.Contains(got, "Key") {
		t.Fatalf("folded match = %q", got)
	}
}
