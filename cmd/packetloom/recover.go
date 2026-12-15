package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/packetloom/packetloom/internal/config"
	storepkg "github.com/packetloom/packetloom/internal/store"
)

// runRecover opens the store with an exclusive lock (requires the service to be
// stopped), reconciles replay/probe actions and optionally abandons an action
// with audit. The summary does not include secrets or bodies.
func runRecover(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON configuration file")
	projectID := fs.String("project", "", "project of the action to abandon (optional)")
	abandon := fs.String("abandon", "", "action id to abandon (optional)")
	reason := fs.String("reason", "", "abandonment reason (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	cfg, err := config.LoadOffline(strings.TrimSpace(*configPath))
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, cfg)
	if err != nil {
		if errors.Is(err, storepkg.ErrVolumeLocked) {
			return fmt.Errorf("volume is in use (stop the service before recover): %w", err)
		}
		return fmt.Errorf("store: %w", err)
	}
	defer func() { _ = st.Close() }()

	report, err := st.RecoverActions(ctx)
	if err != nil {
		return fmt.Errorf("recover actions: %w", err)
	}
	fmt.Fprintf(stdout, "recover: reserved_closed=%d dispatching_recovered=%d unresolved_recovered=%d remaining_unresolved=%d\n",
		report.ReservedClosed, report.DispatchingRecovered, report.UnresolvedRecovered, report.RemainingUnresolved)

	if abandonID := strings.TrimSpace(*abandon); abandonID != "" {
		rec, err := st.AbandonAction(ctx, strings.TrimSpace(*projectID), abandonID, "operator", *reason)
		if err != nil {
			return fmt.Errorf("abandon %s: %w", abandonID, err)
		}
		fmt.Fprintf(stdout, "abandoned: action_id=%s project_id=%s state=%s\n", rec.ID, rec.ProjectID, rec.State)
	}
	return nil
}
