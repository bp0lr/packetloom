package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

func writeRecoverConfig(t *testing.T) (string, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(tokenPath, []byte("token-abcdef1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"features":   []string{"auth", "scope", "active", "context", "search"},
		"data_dir":   dataDir,
		"proxy_addr": "127.0.0.1:18093",
		"api_addr":   "127.0.0.1:18793",
		"identities": []any{
			map[string]any{
				"agent_id":    "agent-a",
				"project_id":  "proj",
				"token_file":  tokenPath,
				"permissions": []string{"capture", "read"},
			},
		},
		"projects":         []any{map[string]any{"id": "proj", "allow_private": true}},
		"shutdown_timeout": "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	return cfgPath, cfg
}

func TestRunRecoverAbandonsAndAudits(t *testing.T) {
	cfgPath, cfg := writeRecoverConfig(t)
	ctx := context.Background()
	st, err := openStore(ctx, cfg)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	resv, err := st.ReserveAction(ctx, model.ActionReservation{
		ProjectID:     "proj",
		Action:        model.ActionKindReplay,
		OperationID:   "op-cli",
		CommandSHA256: "digest-cli",
		AgentID:       "agent-a",
		CaptureID:     "cap_x",
		Variants:      []model.ActionVariantReservation{{VariantIndex: 0, VariantSHA256: "v0"}},
	})
	if err != nil {
		t.Fatalf("ReserveAction: %v", err)
	}
	if err := st.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := st.MarkActionVariantUnresolved(ctx, resv.Action.ID, 0, "timeout"); err != nil {
		t.Fatalf("MarkUnresolved: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if err := runRecover([]string{
		"--config", cfgPath, "--project", "proj", "--abandon", resv.Action.ID, "--reason", "manual",
	}, &out, &errOut); err != nil {
		t.Fatalf("runRecover: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "abandoned: action_id="+resv.Action.ID) {
		t.Fatalf("output = %q", out.String())
	}
	st2, err := openStore(ctx, cfg)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	rec, ok, err := st2.GetAction(ctx, "proj", model.ActionKindReplay, "op-cli")
	if err != nil || !ok || rec.State != model.ActionStateAbandoned {
		t.Fatalf("action after recover = %+v ok=%v err=%v", rec, ok, err)
	}
}

func TestRunRecoverRejectsRunningService(t *testing.T) {
	cfgPath, cfg := writeRecoverConfig(t)
	ctx := context.Background()
	st, err := openStore(ctx, cfg)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	var out, errOut bytes.Buffer
	err = runRecover([]string{"--config", cfgPath}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "volume is in use") {
		t.Fatalf("err = %v, want clear lock error", err)
	}
}
