package main

import (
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
				return usagef("--dry-run and --finalize are mutually exclusive")
			}
			if !requireRoot("vault migrate-age") {
				return codeErr(1)
			}
			// Contacting the broker can activate it and start the keeper while
			// an operator is trying to keep the installation offline.
			cfg, err := loadDaemonConfig()
			if err != nil {
				return migrationCommandError(c, err)
			}
			dir := filepath.Dir(cfg.Path)
			report, err := vault.MigrateAge(dir, cfg.Secret.Patterns, dryRun, finalize, offlineVault)
			if err != nil {
				return migrationCommandError(c, err)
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

func migrationCommandError(c *cobra.Command, err error) error {
	c.PrintErrf("faramir vault migrate-age: %v\n", err)
	return codeErr(1)
}

func offlineVault() error {
	for _, unit := range []string{"faramir-broker.socket", hostunit.BrokerUnit, "faramir-keeper.socket", hostunit.KeeperUnit} {
		state, ok := hostunit.State(unit)
		if !ok || state != "inactive" && state != "failed" {
			return fmt.Errorf("stop %s before migrating vaults", unit)
		}
	}
	return nil
}
