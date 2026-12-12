package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/install"
	"github.com/andornaut/faramir/internal/termui"
)

// newBlockCmd groups what is done to a path the agent's file tools are blocked
// and faramir never reads.
//
// Its own noun rather than a mode of `faramir link`, because the two differ in
// everything but the rule they render: a link grants the broker read, regroups
// the file so a brokered command is refused it, and puts the value in the
// redactor. This writes a rule. Naming that difference is the point.
func newBlockCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "block",
		Short:   "Block paths and commands from the agent",
		GroupID: groupOperator,
		Args:    requiresSubcommand,
		RunE:    func(c *cobra.Command, args []string) error { return nil },
	}
	c.AddCommand(newBlockAddCmd(), newBlockRemoveCmd(), newBlockListCmd())
	return c
}

type blockFlags struct {
	paths    []string
	commands []string
	declared bool
	builtIn  bool
	dryRun   bool
	json     bool
	when     string
	// strict tightens every path this invocation names. On add alone: rm takes
	// the entry out whichever strictness it carried.
	strict bool
}

// entries is the refusals a command was asked for: every --path and --command
// given, each one entry, in that order.
//
// Any number of either, and the two mix. One entry is a path or a command and
// never both, which the loader holds each of these to; an invocation is a list,
// so nothing here has to choose between the forms. A dozen paths in one command
// is what a first run pastes and what a converge hands over, and it costs one
// config rewrite rather than a dozen.
func (f *blockFlags) entries(args []string) ([]config.BlockedPath, error) {
	// A positional argument is refused rather than read as a path. The two forms
	// block different things and neither is the obvious one: an operator who
	// means a command and types the argument gets a rule about a file, which is
	// not what they asked for and looks like it worked.
	if len(args) > 0 {
		return nil, usagef("%q: pass --path or --command", args[0])
	}
	// With no path to ride on, --strict would change nothing, and the loader
	// refuses a command entry carrying it for the same reason.
	if f.strict && len(f.paths) == 0 && len(f.commands) > 0 {
		return nil, usagef("--strict applies to --path only")
	}
	out := make([]config.BlockedPath, 0, len(f.paths)+len(f.commands))
	// --strict rides on every path the command names, and on no command entry:
	// one invocation is one strictness, which is the only reading that does not
	// need an operator to remember which flag bound to which.
	for _, path := range f.paths {
		out = append(out, config.BlockedPath{Path: path, Strict: f.strict})
	}
	for _, command := range f.commands {
		out = append(out, config.BlockedPath{Command: command})
	}
	if len(out) == 0 {
		return nil, usagef("nothing given: pass --path or --command")
	}
	return out, nil
}

// registerForms is on add and rm and not on ls, which takes none of them. Each
// form is a flag, including the path: two things are blocked here and a
// positional argument would make one of them the default. --dry-run and --json
// ride with them, being what an edit takes and a listing does not.
func (f *blockFlags) registerForms(c *cobra.Command) {
	c.Flags().StringArrayVar(&f.paths, "path", nil, "absolute path; repeatable")
	c.Flags().StringArrayVar(&f.commands, "command", nil,
		"command as typed (\"op read\"), matched literally at the start of a command line; repeatable")
	c.Flags().BoolVar(&f.dryRun, "dry-run", false, "report what would change and write nothing")
	c.Flags().BoolVar(&f.json, "json", false, "print the report as JSON")
}

func newBlockAddCmd() *cobra.Command {
	var f blockFlags
	c := &cobra.Command{
		Use:   "add [flags] (--path PATH | --command COMMAND)...",
		Short: "Block paths or commands from the agent",
		Long: "Adds a [[secret.block]] entry per --path and --command, re-renders the\n" +
			"agent's deny rules and reloads the daemons. A symlink is blocked at both\n" +
			"names, and `block rm` on the link removes both.",
		Args: cobra.ArbitraryArgs,
		// A wrong invocation is refused before root is asked for.
		RunE: func(c *cobra.Command, args []string) error {
			blocked, err := f.entries(args)
			if err != nil {
				return err
			}
			return codeErr(runBlockAdd(f, blocked))
		},
	}
	f.registerForms(c)
	c.Flags().BoolVar(&f.strict, "strict", false,
		"refuse every brokered command naming the path, not only one that would print it")
	return c
}

func runBlockAdd(f blockFlags, blocked []config.BlockedPath) int {
	if !requireRoot("block add") {
		return 1
	}
	configFile, err := resolveConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir block add: %v\n", err)
		return 1
	}
	report, added, err := install.AddBlockedPaths(installOptions(f.dryRun, configFile), blocked)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir block add: %v\n", err)
	}
	if code := reportDocument(f.json, "block add", report); code != 0 {
		return code
	}
	if err != nil {
		return 1
	}
	// The broker holds these entries itself and compiles them once, at start, so
	// an entry added into a running install is not refused until it reloads.
	// Only when something changed: a re-assert that found the host as it should
	// be has nothing new for a daemon to read, and reloading would restart them
	// under whatever brokered command is running.
	if report.Changed && !f.dryRun {
		if err := install.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "faramir block add: written but daemons not reloaded: %v\n", err)
			return 1
		}
	}
	if f.json {
		return 0
	}
	// A line each, in the order they were given: a list where some were already
	// there and some were not is the ordinary case for a converge, and a count
	// would not say which was which.
	for i, entry := range blocked {
		if added[i] {
			fmt.Fprintf(os.Stderr, "%s %s\n", wouldOr(f.dryRun, "blocked", "block"),
				config.Shown(entry.Blocks()))
			continue
		}
		fmt.Fprintf(os.Stderr, "already blocked %s\n", config.Shown(entry.Blocks()))
	}
	printWarnings(report)
	return 0
}

func newBlockRemoveCmd() *cobra.Command {
	var f blockFlags
	c := &cobra.Command{
		Use:   "rm [flags] (--path PATH | --command COMMAND)...",
		Short: "Unblock paths or commands",
		Long: "Removes the entries and the rules faramir rendered from them. A rule\n" +
			"rendered from the install layout cannot be removed.",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			asked, err := f.entries(args)
			if err != nil {
				return err
			}
			return codeErr(runBlockRemove(f, asked))
		},
	}
	f.registerForms(c)
	return c
}

func runBlockRemove(f blockFlags, asked []config.BlockedPath) int {
	// Before root, not after: these can never be granted, so making the operator
	// find sudo to be told so is a round trip for nothing. It reads the config,
	// which needs no root either, because an entry the install declares is
	// removable whatever else refuses the same file. Every one of them, so a list
	// carrying a built-in is refused whole rather than halfway through.
	configFile, err := resolveConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir block rm: %v\n", err)
		return 1
	}
	for _, entry := range asked {
		if err := install.BuiltInRuleError(configFile, entry); err != nil {
			fmt.Fprintf(os.Stderr, "faramir block rm: %v\n", err)
			return 1
		}
	}
	if !requireRoot("block rm") {
		return 1
	}
	report, removed, err := install.RemoveBlockedPaths(installOptions(f.dryRun, configFile), asked)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir block rm: %v\n", err)
	}
	if code := reportDocument(f.json, "block rm", report); code != 0 {
		return code
	}
	if err != nil {
		return 1
	}
	// The other direction of the same staleness: until the broker reloads it goes
	// on refusing a path the operator has just undeclared.
	if report.Changed && !f.dryRun {
		if err := install.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "faramir block rm: removed but daemons not reloaded: %v\n", err)
			return 1
		}
	}
	if f.json {
		return 0
	}
	// The outcome first and on its own: it is the answer to what was asked, and
	// an operator who has to find it under a dozen paths has been told nothing.
	for i, entry := range removed {
		if entry.Blocks() == "" {
			fmt.Fprintf(os.Stderr, "not blocked %s\n", config.Shown(asked[i].Blocks()))
			continue
		}
		fmt.Fprintf(os.Stderr, "%s %s\n", wouldOr(f.dryRun, "unblocked", "unblock"),
			config.Shown(entry.Blocks()))
	}
	printWarnings(report)
	return 0
}

func newBlockListCmd() *cobra.Command {
	var f blockFlags
	c := &cobra.Command{
		Use:   useLs,
		Short: "List the blocked paths and commands",
		Long: "Lists the declared [[secret.block]] entries, then the rules rendered from\n" +
			"the install layout. --json adds a `source` field per row.",
		Args: noArgs,
		RunE: func(c *cobra.Command, args []string) error {
			// Both halves is the default, so naming both narrows to everything and
			// says nothing. Refused rather than answered, a caller that wrote both
			// having meant one of them.
			if f.declared && f.builtIn {
				return usagef("--declared and --built-in are exclusive")
			}
			return codeErr(runBlockList(f))
		},
	}
	c.Flags().BoolVar(&f.declared, "declared", false, "only the declared entries")
	c.Flags().BoolVar(&f.builtIn, "built-in", false, "only the rules rendered from the install layout")
	c.Flags().BoolVar(&f.json, "json", false, "print the entries as JSON")
	addColorFlag(c, &f.when)
	return c
}

func runBlockList(f blockFlags) int {
	paint, bad := termui.PaletteFor("block ls", f.when)
	if bad != 0 {
		return bad
	}
	configFile, err := installedConfigFile(socketDefault())
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir block ls: %v\n", err)
		return 1
	}
	// 1 once the config could not be read, whatever is listed: the built-in half
	// alone is not the whole answer.
	status := 0
	declared, err := install.BlockedPaths(configFile)
	if err != nil {
		status = 1
		// The built-in rules are compiled in and hold whatever the config says, so
		// they are still worth printing where it could not be read. --declared
		// asked for the half that is missing, so that form fails.
		if f.declared {
			fmt.Fprintf(os.Stderr, "faramir block ls: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "faramir block ls: %v; listing the built-in rules only\n", err)
	}
	if f.builtIn {
		declared = nil
	}
	rows := blockRows(configFile, declared, !f.declared)
	if f.json {
		// [] rather than null, for the reason `link ls` gives.
		if rows == nil {
			rows = []blockRow{}
		}
		if code := printJSON("block ls", rows); code != 0 {
			return code
		}
		return status
	}
	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, "no [[secret.block]] entries")
		return status
	}
	// The table is what this host declared. The built-ins go under it, by kind:
	// the command rules are regular expressions, one long enough that a cell
	// holding it would take the alignment of every other row with it, and the
	// paths are faramir's own rather than an entry anybody can remove.
	var builtIn []blockRow
	table := [][]termui.Cell{{
		termui.Painted("KIND", paint.Key), termui.Painted("ENTRY", paint.Key),
	}}
	for _, row := range rows {
		if row.belowTable() {
			builtIn = append(builtIn, row)
			continue
		}
		// The entry is unpainted: it is what the operator wrote, and the colour
		// stops where faramir's own words stop.
		//
		// Strictness rides in the kind cell rather than in a column of its own:
		// it is the difference between a refusal a reader expected and one they
		// did not, and a column that is empty on most rows costs the width of its
		// heading on all of them.
		kind := row.Kind
		if row.Strict {
			kind += " (strict)"
		}
		// Said in the table as well as in the JSON: the operator did not write
		// this row, and a listing that showed it as one they did leaves them
		// looking for an entry they never added.
		if row.Source == sourceDerived {
			kind += " (derived)"
		}
		table = append(table, []termui.Cell{
			termui.Painted(kind, paint.Bold), termui.Value(row.Entry),
		})
	}
	declaredTable := len(table) > 1
	if declaredTable {
		termui.PrintTable(os.Stdout, table)
	}
	printBuiltIn(paint, builtIn, declaredTable)
	return status
}

// errReason is why a stat failed, in the few words a table cell has room for.
func errReason(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return "no permission to look"
	}
	return "stat failed"
}
