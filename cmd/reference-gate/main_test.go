package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.invalid"},
		{"config", "user.name", "test"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	return dir
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTreeLiteralRegexAndHashRules(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "clean.txt", "nothing interesting here\n")
	writeFile(t, dir, "dirty.txt", "this contains forbiddenfixture and matchxxterm\n")
	writeFile(t, dir, "hash.txt", "another secretfixture value\n")
	if out, err := exec.Command("git", "-C", dir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	denylist := filepath.Join(t.TempDir(), "denylist.txt")
	if err := os.WriteFile(denylist, []byte("forbiddenfixture\nre:match[a-z]+term\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("secretfixture"))
	hashFile := filepath.Join(t.TempDir(), "hashes.txt")
	if err := os.WriteFile(hashFile, []byte("sha256:"+hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"--root", dir, "--denylist", denylist, "--hashes", hashFile}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	got := out.String()
	if !strings.Contains(got, "dirty.txt:1:literal-1") || !strings.Contains(got, "dirty.txt:1:regex-2") || !strings.Contains(got, "hash.txt:1:hash-") {
		t.Fatalf("unexpected matches:\n%s", got)
	}
	if strings.Contains(got, "forbiddenfixture") || strings.Contains(got, "secretfixture") {
		t.Fatalf("output leaked term: %q", got)
	}
	if strings.Contains(got, "clean.txt") {
		t.Fatalf("clean file matched: %q", got)
	}
}

func TestMissingRulesFailsClosed(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"--root", t.TempDir()}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "no rules configured") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestMissingDenylistFileFails(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"--root", t.TempDir(), "--denylist", filepath.Join(t.TempDir(), "missing")}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestCleanTreePasses(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "ok.md", "clean documentation\n")
	if out, err := exec.Command("git", "-C", dir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	hashFile := filepath.Join(t.TempDir(), "hashes.txt")
	sum := sha256.Sum256([]byte("forbiddenfixture"))
	if err := os.WriteFile(hashFile, []byte("sha256:"+hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"--root", dir, "--hashes", hashFile}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestDefaultScansIndexNotWorktree(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "doc.txt", "clean staged content\n")
	if out, err := exec.Command("git", "-C", dir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	writeFile(t, dir, "doc.txt", "forbiddenfixture in worktree only\n")
	denylist := filepath.Join(t.TempDir(), "denylist.txt")
	if err := os.WriteFile(denylist, []byte("forbiddenfixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--root", dir, "--denylist", denylist}, &out, &errOut); code != 0 {
		t.Fatalf("index scan exit = %d; stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--root", dir, "--worktree", "--denylist", denylist}, &out, &errOut); code != 1 {
		t.Fatalf("worktree scan exit = %d, want 1; stdout=%q", code, out.String())
	}
}

func TestEmptyDenylistFailsClosed(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "ok.txt", "clean\n")
	denylist := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(denylist, []byte("# only comments\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--root", dir, "--denylist", denylist}, &out, &errOut); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestOversizedTrackedFileFailsClosed(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "big.txt", "0123456789abcdef\n")
	if out, err := exec.Command("git", "-C", dir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	hashFile := filepath.Join(t.TempDir(), "hashes.txt")
	sum := sha256.Sum256([]byte("forbiddenfixture"))
	if err := os.WriteFile(hashFile, []byte("sha256:"+hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--root", dir, "--max-bytes", "4", "--hashes", hashFile}, &out, &errOut); code != 2 {
		t.Fatalf("exit = %d, want 2; stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestPathNameIsScanned(t *testing.T) {
	dir := gitRepo(t)
	writeFile(t, dir, "forbiddenfixture.txt", "clean content\n")
	if out, err := exec.Command("git", "-C", dir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	denylist := filepath.Join(t.TempDir(), "denylist.txt")
	if err := os.WriteFile(denylist, []byte("forbiddenfixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--root", dir, "--denylist", denylist}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1; stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
