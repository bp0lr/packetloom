package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRunKeygenOutputsValidHexKey(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runKeygen(nil, &out, &errOut); err != nil {
		t.Fatalf("runKeygen: %v", err)
	}
	value := strings.TrimSpace(out.String())
	if len(value) != 64 {
		t.Fatalf("key length = %d, want 64", len(value))
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 32 {
		t.Fatalf("key is not 32 hex bytes: len=%d err=%v", len(raw), err)
	}
}

func TestRunKeygenRejectsArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runKeygen([]string{"extra"}, &out, &errOut); err == nil {
		t.Fatal("positional args must fail")
	}
}
