package main

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/hostunit"
	"github.com/andornaut/faramir/internal/vault"
)

func newVaultMigrateAgeCmd() *cobra.Command {
	var dryRun, finalize, asJSON bool
	c := &cobra.Command{
		Use:   "migrate-age",
		Short: "Migrate the installed keeper and its vaults to hybrid age keys",
		Args:  noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if dryRun && finalize {
				return errors.New("--dry-run and --finalize are mutually exclusive")
			}
			if !requireRoot("vault migrate-age") {
				return codeErr(1)
			}
			cfg, err := loadResolved(socketDefault())
			if err != nil {
				return err
			}
			dir := filepath.Dir(cfg.Path)
			report, err := vault.MigrateAge(dir, cfg.Secret.Patterns, dryRun, finalize, offlineKeeper)
			if err != nil {
				return err
			}
			if asJSON {
				return codeErr(printJSON("vault migrate-age", report))
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "%s (%d vaults)\n", report.Status, len(report.Vaults))
			return err
		},
	}
	c.Flags().BoolVar(&dryRun, "dry-run", false, "inspect the install without writing")
	c.Flags().BoolVar(&finalize, "finalize", false, "remove the recovery snapshot after verifying the restarted keeper")
	c.Flags().BoolVar(&asJSON, "json", false, "print the migration status as JSON")
	return c
}

func offlineKeeper() error {
	for _, unit := range []string{hostunit.KeeperUnit, "faramir-keeper.socket"} {
		state, ok := hostunit.State(unit)
		if !ok || state != "inactive" && state != "failed" {
			return fmt.Errorf("stop %s before migrating vaults", unit)
		}
	}
	return nil
}
