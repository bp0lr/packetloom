// Command reference-gate checks git index blobs (default), working-tree files
// (--worktree), or git history (--history) for forbidden references from an
// external denylist and/or a hashed token list. It prints only file/line and an
// opaque rule label, never the matched term.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

type rule struct {
	label   string
	literal string
	re      *regexp.Regexp
	hash    [sha256.Size]byte
	hasHash bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reference-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	denylist := fs.String("denylist", "", "external denylist file (literal lines, re:regex, sha256:hex)")
	hashes := fs.String("hashes", "", "file containing sha256:<hex> hashed lowercase tokens")
	history := fs.Bool("history", false, "scan git history instead of the index")
	worktree := fs.Bool("worktree", false, "scan working-tree files instead of index blobs")
	root := fs.String("root", ".", "repository root")
	maxBytes := fs.Int64("max-bytes", 8<<20, "maximum bytes allowed per scanned file/blob (larger fails closed)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "reference-gate: unexpected positional arguments")
		return 2
	}
	if *history && *worktree {
		fmt.Fprintln(stderr, "reference-gate: --history and --worktree are mutually exclusive")
		return 2
	}
	if *denylist == "" {
		*denylist = strings.TrimSpace(os.Getenv("REFERENCE_GATE_DENYLIST"))
	}
	if *maxBytes <= 0 {
		fmt.Fprintln(stderr, "reference-gate: --max-bytes must be positive")
		return 2
	}
	rules, err := loadRules(*denylist, *hashes)
	if err != nil {
		fmt.Fprintln(stderr, "reference-gate:", err)
		return 2
	}
	if len(rules) == 0 {
		fmt.Fprintln(stderr, "reference-gate: no rules configured (provide --denylist and/or --hashes)")
		return 2
	}
	var matches []string
	switch {
	case *history:
		matches, err = scanHistory(*root, rules)
	case *worktree:
		matches, err = scanWorktree(*root, rules, *maxBytes)
	default:
		matches, err = scanIndex(*root, rules, *maxBytes)
	}
	if err != nil {
		fmt.Fprintln(stderr, "reference-gate:", err)
		return 2
	}
	for _, m := range matches {
		fmt.Fprintln(stdout, m)
	}
	if len(matches) > 0 {
		fmt.Fprintf(stderr, "reference-gate: %d match(es)\n", len(matches))
		return 1
	}
	return 0
}

func loadRules(denylistPath, hashesPath string) ([]rule, error) {
	var rules []rule
	if denylistPath != "" {
		parsed, err := parseDenylist(denylistPath)
		if err != nil {
			return nil, err
		}
		if len(parsed) == 0 {
			return nil, errors.New("denylist file contains no rules")
		}
		rules = append(rules, parsed...)
	}
	if hashesPath != "" {
		parsed, err := parseHashes(hashesPath)
		if err != nil {
			return nil, err
		}
		if len(parsed) == 0 {
			return nil, errors.New("hash list contains no rules")
		}
		rules = append(rules, parsed...)
	}
	return rules, nil
}

func parseDenylist(path string) ([]rule, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied denylist path
	if err != nil {
		return nil, fmt.Errorf("read denylist: %w", err)
	}
	var rules []rule
	index := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		index++
		switch {
		case strings.HasPrefix(line, "sha256:"):
			hash, err := parseHash(strings.TrimPrefix(line, "sha256:"))
			if err != nil {
				return nil, fmt.Errorf("denylist line %d: invalid hash", index)
			}
			rules = append(rules, rule{label: fmt.Sprintf("hash-%s", hex.EncodeToString(hash[:4])), hasHash: true, hash: hash})
		case strings.HasPrefix(line, "re:"):
			pattern := strings.TrimPrefix(line, "re:")
			re, err := regexp.Compile("(?i)" + pattern)
			if err != nil {
				// Do not echo the pattern (it may contain the forbidden term).
				return nil, fmt.Errorf("denylist line %d: invalid regex", index)
			}
			rules = append(rules, rule{label: fmt.Sprintf("regex-%d", index), re: re})
		default:
			rules = append(rules, rule{label: fmt.Sprintf("literal-%d", index), literal: strings.ToLower(line)})
		}
	}
	return rules, nil
}

func parseHashes(path string) ([]rule, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied denylist path
	if err != nil {
		return nil, fmt.Errorf("read hashes: %w", err)
	}
	var rules []rule
	index := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		index++
		value := strings.TrimPrefix(line, "sha256:")
		hash, err := parseHash(value)
		if err != nil {
			return nil, fmt.Errorf("hashes line %d: invalid hash", index)
		}
		rules = append(rules, rule{label: "hash-" + hex.EncodeToString(hash[:4]), hasHash: true, hash: hash})
	}
	return rules, nil
}

func parseHash(value string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	raw, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil || len(raw) != sha256.Size {
		return out, errors.New("invalid sha256")
	}
	copy(out[:], raw)
	return out, nil
}

type indexEntry struct {
	mode  string
	hash  string
	stage string
	path  string
}

func parseIndexEntries(root string) ([]indexEntry, error) {
	cmd := exec.Command("git", "ls-files", "-s", "-z")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	var entries []indexEntry
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		meta, path, ok := strings.Cut(string(raw), "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			continue
		}
		entries = append(entries, indexEntry{mode: fields[0], hash: fields[1], stage: fields[2], path: filepath.ToSlash(path)})
	}
	return entries, nil
}

func gitBlob(root, hash string, maxBytes int64) ([]byte, error) {
	sizeCmd := exec.Command("git", "cat-file", "-s", hash) // #nosec G204 -- fixed git argv, no shell
	sizeCmd.Dir = root
	sizeOut, err := sizeCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file -s: %w", err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(sizeOut)), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("git cat-file size parse: %w", err)
	}
	if size > maxBytes {
		return nil, fmt.Errorf("blob %s exceeds max-bytes %d (refusing to truncate)", hash, maxBytes)
	}
	cmd := exec.Command("git", "cat-file", "blob", hash) // #nosec G204 -- fixed git argv, no shell
	cmd.Dir = root
	data, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file blob: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("blob %s exceeds max-bytes %d", hash, maxBytes)
	}
	return data, nil
}

func scanIndex(root string, rules []rule, maxBytes int64) ([]string, error) {
	entries, err := parseIndexEntries(root)
	if err != nil {
		return nil, err
	}
	var matches []string
	for _, entry := range entries {
		checkText(entry.path+" [path]", entry.path, rules, &matches)
		if entry.mode == "160000" {
			continue // gitlink/submodule: path already scanned
		}
		data, err := gitBlob(root, entry.hash, maxBytes)
		if err != nil {
			return nil, err
		}
		checkText(entry.path, decodeText(data), rules, &matches)
	}
	return matches, nil
}

func scanWorktree(root string, rules []rule, maxBytes int64) ([]string, error) {
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard") // #nosec G204 -- fixed git argv, no shell
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	var matches []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		rel := filepath.ToSlash(string(raw))
		path := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("stat %s: %w", rel, err)
		}
		checkText(rel+" [path]", rel, rules, &matches)
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return nil, fmt.Errorf("readlink %s: %w", rel, err)
			}
			checkText(rel, target, rules, &matches)
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("%s exceeds max-bytes %d (refusing to truncate)", rel, maxBytes)
		}
		data, err := os.ReadFile(path) // #nosec G304 -- path comes from git ls-files/untracked under --root
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", rel, err)
		}
		checkText(rel, decodeText(data), rules, &matches)
	}
	return matches, nil
}

func scanHistory(root string, rules []rule) ([]string, error) {
	cmd := exec.Command("git", "log", "--all", "--patch", "--cc", "--binary", "--no-color",
		"--format=commit %H%nAuthor: %an <%ae>%nCommitter: %cn <%ce>%nSubject: %s%n%b")
	cmd.Dir = root
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git log: %w", err)
	}
	var matches []string
	reader := bufio.NewReaderSize(stdout, 64<<10)
	lineNo := 0
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			lineNo++
			checkText(fmt.Sprintf("git-history:%d", lineNo), strings.TrimSuffix(line, "\n"), rules, &matches)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git log: %w", readErr)
		}
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git log: %w", err)
	}
	return matches, nil
}

func decodeText(data []byte) string {
	if len(data) >= 2 {
		switch {
		case data[0] == 0xff && data[1] == 0xfe:
			return decodeUTF16(data[2:], binary.LittleEndian)
		case data[0] == 0xfe && data[1] == 0xff:
			return decodeUTF16(data[2:], binary.BigEndian)
		}
	}
	return string(data)
}

func decodeUTF16(data []byte, order binary.ByteOrder) string {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		units = append(units, order.Uint16(data[i:i+2]))
	}
	return string(utf16.Decode(units))
}

func checkText(label, text string, rules []rule, matches *[]string) {
	lines := strings.Split(text, "\n")
	matchedRule := make(map[string]bool, len(rules))
	for lineNo, line := range lines {
		lineLabel := fmt.Sprintf("%s:%d", label, lineNo+1)
		normalized := normalizeText(line)
		lower := strings.ToLower(normalized)
		tokens := tokenize(normalized)
		tokenHashes := make(map[[sha256.Size]byte]bool, len(tokens))
		for _, token := range tokens {
			tokenHashes[sha256.Sum256([]byte(token))] = true
		}
		for _, r := range rules {
			matched := false
			switch {
			case r.hasHash:
				for h := range tokenHashes {
					if h == r.hash {
						matched = true
						break
					}
				}
			case r.re != nil:
				matched = r.re.MatchString(normalized)
			default:
				matched = strings.Contains(lower, r.literal)
			}
			if matched {
				*matches = append(*matches, lineLabel+":"+r.label)
				matchedRule[r.label] = true
			}
		}
	}
	// Also match literal/regex rules over the full text for terms split across
	// lines. Hashed rules remain token-based (documented in CONTRIBUTING).
	fullNormalized := normalizeText(text)
	for _, r := range rules {
		if r.hasHash || matchedRule[r.label] {
			continue
		}
		matched := false
		if r.re != nil {
			matched = r.re.MatchString(fullNormalized)
		} else {
			matched = strings.Contains(strings.ToLower(fullNormalized), r.literal)
		}
		if matched {
			*matches = append(*matches, label+":1:"+r.label)
		}
	}
}

func normalizeText(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\ufeff':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func tokenize(value string) []string {
	lower := strings.ToLower(value)
	var tokens []string
	start := -1
	for i, r := range lower {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			tokens = append(tokens, lower[start:i])
			start = -1
		}
	}
	if start >= 0 {
		tokens = append(tokens, lower[start:])
	}
	return tokens
}
