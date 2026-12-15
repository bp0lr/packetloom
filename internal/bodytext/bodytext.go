// Package bodytext decodes captured bodies to bounded text for search,
// snippets and replay responses. It never reads more than requested:
// decompression goes through a LimitReader.
package bodytext

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Searchable reports whether a Content-Type is worth indexing: documents and
// textual data, not minified code, styles, fonts or binaries.
func Searchable(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct == "" {
		return true // decided by content (IsText)
	}
	switch {
	case strings.Contains(ct, "javascript"), strings.Contains(ct, "ecmascript"),
		ct == "text/css", strings.HasPrefix(ct, "font/"), strings.HasPrefix(ct, "image/"),
		strings.HasPrefix(ct, "audio/"), strings.HasPrefix(ct, "video/"):
		return false
	case strings.HasPrefix(ct, "text/"),
		strings.Contains(ct, "json"), strings.Contains(ct, "xml"),
		strings.Contains(ct, "html"), strings.Contains(ct, "graphql"),
		ct == "application/x-www-form-urlencoded", strings.Contains(ct, "yaml"):
		return true
	}
	return false
}

// Decode returns up to max bytes of the body decoded according to the
// Content-Encoding. ok=false if the encoding is unsupported or the stream is
// invalid from the start.
func Decode(r io.Reader, encoding string, max int64) ([]byte, bool) {
	if max <= 0 {
		return nil, true
	}
	var dec io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		dec = r
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		dec = zr
	case "deflate":
		// RFC 9110: "deflate" is zlib (RFC 1950), but some servers send raw
		// deflate (RFC 1951). It is distinguished by the zlib header.
		br := bufio.NewReader(r)
		if head, err := br.Peek(2); err == nil && isZlibHeader(head[0], head[1]) {
			zr, err := zlib.NewReader(br)
			if err != nil {
				return nil, false
			}
			defer zr.Close()
			dec = zr
		} else {
			fr := flate.NewReader(br)
			defer fr.Close()
			dec = fr
		}
	case "br":
		dec = brotli.NewReader(r)
	case "zstd":
		// One goroutine and bounded window (RFC 8878 recommends <= 8 MiB for
		// HTTP): a hostile frame does not reserve hundreds of MiB.
		zr, err := zstd.NewReader(r,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(8<<20),
			zstd.WithDecoderMaxMemory(uint64(max)+(8<<20)))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		dec = zr
	default:
		return nil, false
	}
	var buf bytes.Buffer
	_, err := io.Copy(&buf, io.LimitReader(dec, max))
	if err != nil && buf.Len() == 0 {
		return nil, false
	}
	// A truncated prefix of a compressed stream ends in error; what was
	// already decoded is still useful.
	return buf.Bytes(), true
}

// isZlibHeader validates RFC 1950 CMF/FLG: method 8 (deflate), window <= 32
// KiB and FCHECK checksum.
func isZlibHeader(cmf, flg byte) bool {
	return cmf&0x0f == 8 && cmf>>4 <= 7 && (uint16(cmf)<<8|uint16(flg))%31 == 0
}

// IsText reports whether the bytes look like text (mostly valid UTF-8, no NUL).
func IsText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	// Tolerate a rune cut at the end of the prefix.
	for i := 0; i < 3 && !utf8.Valid(sample) && len(sample) > 0; i++ {
		sample = sample[:len(sample)-1]
	}
	return utf8.Valid(sample)
}

// Minified reports whether more than half of the text lives in lines longer
// than 2000 characters (bundles/minified), which adds nothing to search.
func Minified(b []byte) bool {
	if len(b) < 4000 {
		return false
	}
	long := 0
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		if len(line) > 2000 {
			long += len(line)
		}
	}
	return long*2 > len(b)
}

// Snippet returns up to width bytes around the first (case-insensitive)
// occurrence of needle. Empty if not found.
func Snippet(text, needle string, width int) string {
	if needle == "" || text == "" {
		return ""
	}
	idx, matchEnd := indexFold(text, needle)
	if idx < 0 {
		return ""
	}
	// Window centered on the full match.
	start := idx - (width-(matchEnd-idx))/2
	if start > idx {
		start = idx
	}
	if start < 0 {
		start = 0
	}
	end := start + width
	if end > len(text) {
		end = len(text)
	}
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	out := strings.Join(strings.Fields(text[start:end]), " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(text) {
		out += "…"
	}
	return out
}

// indexFold is a case-insensitive strings.Index that returns the offsets
// [start, end) of the match in the ORIGINAL text. strings.ToLower can change
// the byte length of some runes (e.g. 'İ' 2→3 bytes, Kelvin sign 3→1), so an
// index over the lowercased version cannot trim the original.
func indexFold(text, needle string) (int, int) {
	lowerNeedle := lowerRunes(needle)
	var lowered strings.Builder
	lowered.Grow(len(text))
	offsets := make([]int, 0, len(text)+1) // offsets[i] = original byte offset of lowered byte i
	for i, r := range text {
		before := lowered.Len()
		lowered.WriteRune(unicode.ToLower(r))
		for j := before; j < lowered.Len(); j++ {
			offsets = append(offsets, i)
		}
	}
	offsets = append(offsets, len(text)) // sentinel: end of text
	idx := strings.Index(lowered.String(), lowerNeedle)
	if idx < 0 {
		return -1, -1
	}
	// unicode.ToLower is rune→rune and UTF-8 is self-synchronizing: the match
	// starts and ends on rune boundaries of the lowered text.
	return offsets[idx], offsets[idx+len(lowerNeedle)]
}

func lowerRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
