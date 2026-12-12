package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestVaultMigrationReportsAnOperationalFailure(t *testing.T) {
	root := newRootCmd()
	command, _, err := root.Find([]string{"vault", "migrate-age"})
	if err != nil || command.Name() != "migrate-age" {
		t.Fatalf("migration command unavailable: %v", err)
	}
	command.RunE = func(c *cobra.Command, _ []string) error {
		return migrationCommandError(c, errors.New("keeper still active"))
	}
	var stderr bytes.Buffer
	root.SetErr(&stderr)
	code := runCommand(root, []string{"vault", "migrate-age", "--json"})
	if code != 1 || strings.TrimSpace(stderr.String()) != "faramir vault migrate-age: keeper still active" {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
}
