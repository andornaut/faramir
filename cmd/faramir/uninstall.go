package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/install"
)

func newUninstallCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "uninstall",
		Short:   "Unenrol every tree and remove the install, keeping the age key, the secrets and the log",
		GroupID: groupOperator,
		Args:    noArgs,
		RunE:    func(c *cobra.Command, args []string) error { return codeErr(runUninstall()) },
	}
	return c
}

func runUninstall() int {
	if !requireRoot("uninstall") {
		return 1
	}
	configFile, err := uninstallConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir uninstall: %v\n", err)
		return 1
	}
	report, err := install.Uninstall(configFile)
	return reportUninstall(report, err)
}

// A partial uninstall can remove the units before the binaries. Allow a
// retry in that case, but stop if discovery failed to read the install.
func uninstallConfigFile(socketPath string) (string, error) {
	configFile, err := resolveConfigFile(socketPath)
	if errors.Is(err, errNoInstall) {
		fmt.Fprintln(os.Stderr, "faramir uninstall: no install found; removing the default paths under "+
			hostlayout.DefaultConfigDir)
		return "", nil
	}
	return configFile, err
}

func reportUninstall(report install.UninstallReport, err error) int {
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir uninstall: %v\n", err)
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
	}
	for _, dir := range report.Unenrolled {
		fmt.Fprintf(os.Stderr, "unenrolled %s\n", dir)
	}
	fmt.Fprintln(os.Stderr, "kept:")
	for _, item := range report.Kept {
		fmt.Fprintf(os.Stderr, "  %s\n", item)
	}
	if err != nil {
		return 1
	}
	return 0
}

func newReloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "reload",
		Short:   "Stop the daemons; restart with current configuration on the next request",
		GroupID: groupOperator,
		Args:    noArgs,
		RunE:    func(c *cobra.Command, args []string) error { return codeErr(runReload()) },
	}
}

func runReload() int {

	if !requireRoot("reload") {
		return 1
	}
	if err := install.Reload(); err != nil {
		fmt.Fprintf(os.Stderr, "faramir reload: %v\n", err)
		return 1
	}
	return 0
}
