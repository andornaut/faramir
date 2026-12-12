package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/install"
	"github.com/andornaut/faramir/internal/secretlink"
	"github.com/andornaut/faramir/internal/secretref"
	"github.com/andornaut/faramir/internal/termui"
)

// newLinkCmd groups what is done to a linked secret: one a tool of yours owns,
// read where that tool keeps it rather than copied into the managed store.
//
// The store's own commands are `faramir vault`. Two nouns rather than one, and
// deliberately: what they share is a ref namespace, not a mechanism.
func newLinkCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "link",
		Short:   "Manage secrets read from files another tool maintains",
		GroupID: groupOperator,
		Args:    requiresSubcommand,
		RunE:    func(c *cobra.Command, args []string) error { return nil },
	}
	c.AddCommand(newLinkAddCmd(), newLinkRemoveCmd(), newLinkListCmd())
	return c
}

type linkFlags struct {
	kind   string
	key    string
	dryRun bool
	json   bool
	when   string
	// strict refuses every command naming the file, not only the ones that
	// would read it. On add alone: rm takes the entry out either way.
	strict bool
}

func newLinkAddCmd() *cobra.Command {
	var f linkFlags
	c := &cobra.Command{
		Use:   "add [flags] REF FILE",
		Short: "Add a secret read from a file another tool maintains",
		Long: "Adds a [[secret.link]] entry, blocks the file from the agent and reloads\n" +
			"the daemons. The file must be readable by the broker's group and not\n" +
			"world-readable; nothing is granted. A symlink is resolved and blocked at\n" +
			"both names.",
		Args: exactlyArgs(2, "a ref and a file"),
		RunE: func(c *cobra.Command, args []string) error {
			return codeErr(runLinkAdd(f, secretref.Bare(args[0]), args[1]))
		},
	}
	c.Flags().StringVar(&f.kind, "type", "", "file format: "+strings.Join(secretlink.Kinds(), ", "))
	c.Flags().StringVar(&f.key, "key", "", "entry to select from the file")
	c.Flags().BoolVar(&f.strict, "strict", false,
		"refuse every brokered command naming the file, not only one that would print it")
	f.registerEdit(c)
	return c
}

// registerEdit is on add and rm and not on ls: the flags an edit takes and a
// listing does not.
func (f *linkFlags) registerEdit(c *cobra.Command) {
	c.Flags().BoolVar(&f.dryRun, "dry-run", false, "report what would change and write nothing")
	c.Flags().BoolVar(&f.json, "json", false, "print the report as JSON")
}

func runLinkAdd(f linkFlags, ref, path string) int {
	if !requireRoot("link add") {
		return 1
	}
	configFile, err := resolveConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link add: %v\n", err)
		return 1
	}
	link := config.Link{Ref: ref, Path: path, Type: f.kind, Key: f.key,
		Strict: f.strict}
	report, added, err := install.AddLink(installOptions(f.dryRun, configFile), link)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link add: %v\n", err)
	}
	if code := reportDocument(f.json, "link add", report); code != 0 {
		return code
	}
	if err != nil {
		return 1
	}
	// Reloaded here rather than left to the operator: the daemons read the config
	// once at startup, so an entry written and not reloaded is a link that exists
	// in the file and in nothing else.
	//
	// Only when something changed. A re-assert that found the host as it should
	// be has nothing new for a daemon to read, and reloading would restart them
	// under whatever brokered command is running.
	//
	// A run that reported a linked file needing repair changes nothing either,
	// this command not altering a file it does not own, so it does not reload.
	// The broker fingerprints a linked file by mtime and size and a chgrp changes
	// neither, so a repair is followed by a restart the operator makes; `faramir
	// doctor` says so where it reports one.
	if report.Changed && !f.dryRun {
		if err := install.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "faramir link add: %s written but daemons not reloaded: %v\n", ref, err)
			return 1
		}
	}
	if f.json {
		return 0
	}
	if added {
		fmt.Fprintf(os.Stderr, "%s %s\n", wouldOr(f.dryRun, "added", "add"), ref)
	} else {
		fmt.Fprintf(os.Stderr, "%s already reads %s\n", ref, path)
	}
	printWarnings(report)
	return 0
}

func newLinkRemoveCmd() *cobra.Command {
	var f linkFlags
	c := &cobra.Command{
		Use:   "rm [flags] REF",
		Short: "Remove a linked secret",
		Long: "Removes the entry and the rules faramir rendered from it. The broker's\n" +
			"read access to the file is not undone.",
		Args: exactlyOneArg("ref"),
		RunE: func(c *cobra.Command, args []string) error {
			return codeErr(runLinkRemove(f, secretref.Bare(args[0])))
		},
	}
	f.registerEdit(c)
	return c
}

func runLinkRemove(f linkFlags, ref string) int {
	if !requireRoot("link rm") {
		return 1
	}
	configFile, err := resolveConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link rm: %v\n", err)
		return 1
	}
	report, removed, err := install.RemoveLink(installOptions(f.dryRun, configFile), ref)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link rm: %v\n", err)
	}
	if code := reportDocument(f.json, "link rm", report); code != 0 {
		return code
	}
	if err != nil {
		return 1
	}
	// Only what changed reaches a daemon, as in link add.
	if report.Changed && !f.dryRun {
		if err := install.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "faramir link rm: %s removed but daemons not reloaded: %v\n", ref, err)
			return 1
		}
	}
	if f.json {
		return 0
	}
	if removed.Ref == "" {
		fmt.Fprintf(os.Stderr, "no link %s\n", ref)
		printWarnings(report)
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s %s\n", wouldOr(f.dryRun, "removed", "remove"), removed.Ref)
	printWarnings(report)
	if f.dryRun {
		return 0
	}
	// What was granted and is still granted, so the operator decides rather than
	// discovering it later.
	fmt.Fprintf(os.Stderr, "%s is still group-readable: chmod g-r %s\n", removed.Path, removed.Path)
	return 0
}

func newLinkListCmd() *cobra.Command {
	var f linkFlags
	c := &cobra.Command{
		Use:   useLs,
		Short: "List the linked secrets",
		Args:  noArgs,
		RunE:  func(c *cobra.Command, args []string) error { return codeErr(runLinkList(f)) },
	}
	c.Flags().BoolVar(&f.json, "json", false, "print the entries as JSON")
	addColorFlag(c, &f.when)
	return c
}

func runLinkList(f linkFlags) int {
	paint, bad := termui.PaletteFor("link ls", f.when)
	if bad != 0 {
		return bad
	}
	configFile, err := installedConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link ls: %v\n", err)
		return 1
	}
	links, err := install.Links(configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir link ls: %v\n", err)
		return 1
	}
	// By ref, so a listing is the same twice running and two hosts diff against
	// each other. Config order is whatever they were added in, which is a
	// history rather than an order anybody reads by.
	slices.SortFunc(links, func(a, b config.Link) int {
		return strings.Compare(a.Ref, b.Ref)
	})
	if f.json {
		// An empty install prints [], not null: a nil slice marshals to null, and a
		// caller iterating the document would break on the one answer it is most
		// likely to get from a host that declares none.
		if links == nil {
			links = []config.Link{}
		}
		return printJSON("link ls", links)
	}
	if len(links) == 0 {
		fmt.Fprintln(os.Stderr, "no linked secrets")
		return 0
	}
	// Whether the file is there, which is the state that changes without anybody
	// touching the config: a credential removed, or a home not mounted. Whether
	// the broker can read it is doctor's question, that one needing to be asked as
	// the broker.
	table := [][]termui.Cell{{
		termui.Painted("REF", paint.Key), termui.Painted("TYPE", paint.Key),
		termui.Painted("KEY", paint.Key), termui.Painted("FILE", paint.Key),
		termui.Painted("STATE", paint.Key),
	}}
	for _, link := range links {
		// Only a missing file is "not there". Any other error, permission denied
		// on a parent above all, says nothing about the file, and this runs
		// unprivileged.
		state, colour := "present", paint.OK
		if present, known := hostfs.Probe(link.Path); !known {
			state, colour = "unknown", paint.Dim
		} else if !present {
			state, colour = "not there", paint.Bad
		}
		key := link.Key
		if key == "" {
			key = "-"
		}
		// The ref takes the colour `faramir logs` gives one, the two listings
		// being read by the same operator. The path and the key are the
		// operator's own and stay unpainted.
		table = append(table, []termui.Cell{
			termui.Painted(link.Ref, paint.Ref), termui.Painted(link.Type, paint.Dim),
			termui.Value(key), termui.Value(link.Path), termui.Painted(state, colour),
		})
	}
	termui.PrintTable(os.Stdout, table)
	return 0
}

// installOptions is the install this command acts on, at the directory the
// caller has already resolved. Shared by `link` and `block`, which act on the
// same install in the same way. dryRun is init's: every step computes its
// answer and writes nothing, so the report says what a real run would change.
func installOptions(dryRun bool, configFile string) install.Options {
	return install.Options{
		ConfigFile: configFile,
		DryRun:     dryRun,
		// What [server] agent_user records, for the reason recordedOperator gives:
		// these re-render the agent's rule files, and the account those are
		// rendered against is not theirs to choose.
		AgentUser: recordedOperator(configFile),
		// No per-step log: these commands are asked one question -- did the thing
		// I named happen -- and the answer is the line they print. The steps are in
		// the --json document for a caller that wants them.
		Log: nil,
	}
}

// reportDocument prints the whole report under --json and nothing otherwise. A
// non-zero return is a document that would not marshal, which is fatal on its
// own.
//
// Shared by `link` and `block`, their reports being the same document and their
// callers the same shape.
func reportDocument(asJSON bool, label string, report install.Report) int {
	if !asJSON {
		return 0
	}
	return printJSON(label, report)
}

// wouldOr is the verb an edit's outcome line opens with: what it did, or under
// --dry-run "would" and the bare verb, the form `reader` prints.
func wouldOr(dryRun bool, done, verb string) string {
	if dryRun {
		return "would " + verb
	}
	return done
}

// printWarnings puts a run's warnings out, and is called after the outcome
// rather than before it: each one is about a file, and a warning read ahead of
// the outcome is read as the outcome.
func printWarnings(report install.Report) {
	for _, warning := range report.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
	}
}
