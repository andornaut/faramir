package main

// `faramir vault edit` changes a managed sops file once the secrets directory belongs
// to the secrets group and the operator does not. It runs sops itself rather
// than asking the keeper, which has no operation that returns key material;
// under sudo this process is already root.
//
// Over running sops by hand it adds: plaintext that is 0600 root in a tmpfs
// rather than readable by the uid the agent runs as; an editor held to
// resolveEditor's check, so what runs as root over the decrypted value is a
// binary no account but root can write, replace or hand an argument to; a path
// argument that cannot leave the managed set; and an audit record.

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/audit"
	"github.com/andornaut/faramir/internal/auditview"
	"github.com/andornaut/faramir/internal/brokerclient"
	"github.com/andornaut/faramir/internal/keeper"
	"github.com/andornaut/faramir/internal/vault"
)

type editFlags struct {
	editor string
}

// editorUsage is the --editor flag's help on vault add and vault edit.
var editorUsage = "absolute path of the editor (default: $VISUAL, $EDITOR, then the first of " +
	strings.Join(vault.Editors, ", ") + " that only root can write)"

func newEditCmd() *cobra.Command {
	var f editFlags
	c := &cobra.Command{
		Use:   "edit [flags] FILE",
		Short: "Edit an encrypted secret file",
		Long: "Decrypts FILE to a tmpfs, opens it in an editor and re-encrypts it on save.\n" +
			"An edit that cannot be re-encrypted or written back is discarded.",
		Args: exactlyOneArg("file"),
		RunE: func(c *cobra.Command, args []string) error { return codeErr(runEdit(f, args)) },
	}
	c.Flags().StringVar(&f.editor, "editor", "", editorUsage)
	return c
}

func runEdit(f editFlags, args []string) int {

	// Blocked rather than attempted: the bare permission error on the age key
	// does not say what to do.
	if !requireRoot("vault edit") {
		return 1
	}

	cfg, err := loadResolved(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir vault edit: %v\n", err)
		return 1
	}

	// Expanded here, the managed store holding globs and this process being root,
	// so a file dropped into the secrets directory is editable at once. Both
	// kinds of failure together: this is printed when the named file is not among
	// the managed ones, and the operator wants every reason.
	managed, failures, absent := keeper.Resolve(cfg.Secret.Patterns)
	unresolvable := slices.Concat(failures, absent)
	target, err := vault.Resolve(managed, args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir vault edit: %v\n", err)
		printUnresolved(unresolvable)
		return 1
	}

	editorPath, err := vault.ResolveEditor(f.editor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir vault edit: %v\n", err)
		return 1
	}

	keyPath := vault.AgeKeyPath(cfg)
	if _, err := os.Stat(keyPath); err != nil {
		fmt.Fprintf(os.Stderr, "faramir vault edit: %v\n", err)
		return 1
	}

	// The install's own rules, named rather than left to sops to find: see
	// runSops. The same file `reseal` reads, so the two agree about what governs
	// a managed file.
	rulePath := sopsRulePath(cfg)

	changed, err := vault.Edit(keyPath, rulePath, editorPath, target)
	record := map[string]any{
		"op": auditview.OpEdit,
		// "log_id", the spelling the broker writes and the only one `faramir logs`
		// reads: it is what the record is looked up and sorted by.
		"log_id": audit.NewLogID(),
		"file":   target,
		"editor": editorPath,
		"uid":    os.Getuid(),
		"sudo":   os.Getenv("SUDO_USER"),
	}
	if err != nil {
		record["error"] = err.Error()
	} else {
		record["changed"] = changed
	}
	// The file and whether it changed, never what is in it.
	writeAudit("vault edit", audit.NewLog(cfg.Audit), record)

	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir vault edit: %v\n", err)
		return 1
	}
	if !changed {
		fmt.Fprintln(os.Stderr, "unchanged")
		return 0
	}
	warnUnlessReloaded(brokerclient.Refresh(socketDefault()))
	return 0
}
