package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andornaut/faramir/internal/cli"
	"github.com/andornaut/faramir/internal/version"
)

// The three kinds of subcommand, in the order the help lists them. A command
// without a group is listed under "Additional Commands", which is how a new one
// announces that nobody decided who runs it.
const (
	groupAgent    = "agent"
	groupOperator = "operator"
	groupInternal = "internal"
)

// usageError marks a wrong invocation: an unknown command, an unknown flag, or
// an argument a command does not take. faramir exits 2 for these and 1 for a
// command that ran and failed, so a script can tell them apart.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }

func (e usageError) Unwrap() error { return e.err }

// usagef reports a wrong invocation, as an argument validator does.
func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

// exitCodeError carries a status a command has already explained on its own
// stderr: a brokered command's exit status, or the 127 that says a program
// could not be started. Its message is never printed.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// codeErr turns a subcommand's status into the error a RunE returns; nil for
// success.
func codeErr(code int) error {
	if code == 0 {
		return nil
	}
	return &exitCodeError{code}
}

// exitCode returns the status faramir should exit with for the given error.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if e, ok := errors.AsType[*exitCodeError](err); ok {
		return e.code
	}
	if _, ok := errors.AsType[usageError](err); ok {
		return 2
	}
	return 1
}

// runCommand executes c against args and returns the status to exit with. c is
// the root, or a subcommand on its own, which is how the tests reach one
// without going through the root.
//
// A usage error the command returned is printed here, once, under its label.
// Cobra prints one refused before the command ran; one returned after
// PersistentPreRunE silenced the command is this function's to print, as cobra
// itself decides it: from SilenceErrors on the command that ran and on c.
func runCommand(c *cobra.Command, args []string) int {
	c.SetArgs(args)
	ran, err := c.ExecuteC()
	if _, ok := errors.AsType[usageError](err); ok && (ran.SilenceErrors || c.SilenceErrors) {
		fmt.Fprintf(os.Stderr, "%s: %v\n", ran.CommandPath(), err)
	}
	return exitCode(err)
}

// newRootCmd assembles every subcommand. The groups organise the help, and
// cli.Operator and cli.Internal name the same set for the guard; a test holds
// the two together.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "faramir",
		Short: "A secrets broker for AI coding agents",
		Long: "A secrets broker for AI coding agents. It runs the commands that need\n" +
			"credentials and keeps the values out of the agent's context.\n\n" +
			"The broker socket is $FARAMIR_SOCKET, or " + defaultSocket + " when unset.",
		Version: version.Version,
		// A wrong invocation is cobra's to print, and is refused before
		// PersistentPreRunE runs; what comes after it is silenced there.
		SilenceErrors: false,
		// Naming a command is how anything happens and --help is how help is asked
		// for, so a bare `faramir` is a wrong invocation.
		Args: func(c *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usagef("unknown command %q for %q", args[0], c.CommandPath())
			}
			return usagef("%s requires a command", c.CommandPath())
		},
		// Never reached, the arguments never validating, but a command cobra does
		// not consider runnable has its arguments ignored altogether.
		RunE: func(c *cobra.Command, args []string) error { return nil },
		// Runs once the arguments have been accepted, which is where a failure
		// stops being a wrong invocation worth printing usage for. A RunE past this
		// point returns exitCodeError, which the command has already explained on
		// its own stderr, or a usageError, which runCommand prints under the
		// command's label; cobra printing either would add "Error: ..." and the
		// usage block to what the caller is reading.
		PersistentPreRunE: func(c *cobra.Command, args []string) error {
			c.SilenceUsage = true
			c.SilenceErrors = true
			return nil
		},
	}

	root.AddGroup(
		&cobra.Group{ID: groupAgent, Title: "Commands:"},
		&cobra.Group{ID: groupOperator, Title: operatorGroupTitle()},
		&cobra.Group{ID: groupInternal, Title: "Internal commands (run by systemd, PAM, faramir itself and the coding agent):"},
	)

	root.SetVersionTemplate("faramir {{.Version}}\n")
	// Every group is listed alphabetically, which is cobra's default sorting: a
	// reader looking one up has a name in mind, and no group is short enough to
	// read through. The three AddCommand calls stay grouped so the source says
	// which listing a command lands in.
	root.AddCommand(
		newRedactCmd(),
		newRefsCmd(),
		newRunCmd(),
		newStatusCmd(),
		// `faramir version` as well as --version, the subcommand being what the
		// docs name.
		&cobra.Command{
			Use:     "version",
			Short:   "Print the version and exit",
			GroupID: groupAgent,
			Args:    noArgs,
			RunE: func(c *cobra.Command, args []string) error {
				fmt.Println("faramir " + version.Version)
				return nil
			},
		},
	)
	root.AddCommand(
		newBlockCmd(),
		newDoctorCmd(),
		newEnrolCmd(),
		newInitCmd(),
		newLinkCmd(),
		newLogsCmd(),
		newReaderCmd(),
		newReloadCmd(),
		newShareCmd(),
		newSudoCmd(),
		newUnenrolCmd(),
		newUninstallCmd(),
		newVaultCmd(),
	)
	root.AddCommand(
		newAccessCmd(),
		newBrokerCmd(),
		newExecCmd(),
		newGuardCmd(),
		newKeeperCmd(),
		newPamEscalateRootCmd(),
		newReadLinkCmd(),
	)

	// Registered here so that cobra does not add it with a "-v" shorthand of its
	// own.
	root.Flags().Bool("version", false, "print the version and exit")
	// help and completion are cobra's, and land under "Additional Commands"
	// unless they are told which group they belong to. The group is set before
	// the help command exists, because cobra reads it at creation.
	root.SetHelpCommandGroupID(groupAgent)
	root.SetCompletionCommandGroupID(groupAgent)
	// cobra's help command is kept, for its completion of command names. Its
	// wording is replaced, and a topic that names no command is refused.
	root.InitDefaultHelpCmd()
	for _, c := range root.Commands() {
		if c.Name() == "help" {
			c.Short = "Show help for a command"
			c.Long = "Shows the help for a command. Without a command, shows this listing."
			// Left alone, cobra shows the nearest command it did find and exits 0.
			c.Args = func(c *cobra.Command, args []string) error {
				found, rest, err := c.Root().Find(args)
				if err == nil && len(rest) > 0 {
					return usagef("unknown command %q for %q", rest[0], found.CommandPath())
				}
				return nil
			}
		}
	}
	// A flag cobra could not parse is a wrong invocation, and exits 2 like one.
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return usageError{err} })
	// The generated completion command is in none of the three groups, and still
	// works unlisted.
	root.CompletionOptions.HiddenDefaultCmd = true
	// Out is deliberately unset: cobra writes a usage block through OutOrStderr,
	// so pointing Out at stdout would send the usage that follows a wrong
	// invocation to a caller reading the command's output. Help still reaches
	// stdout, which cobra writes through OutOrStdout.
	return root
}

// operatorGroupTitle names the commands that need no root from cli.ReadOnly,
// the list the guard leaves open to the agent for the same reason.
func operatorGroupTitle() string {
	// Whole commands before subcommands, each in the list's own order.
	var names, grouped []string
	for _, name := range cli.ReadOnly {
		if strings.Contains(name, " ") {
			grouped = append(grouped, name)
			continue
		}
		names = append(names, name)
	}
	names = append(names, grouped...)
	last := len(names) - 1
	return "Operator commands (need root, except " +
		strings.Join(names[:last], ", ") + " and " + names[last] + "):"
}

// noArgs refuses operands. cobra.NoArgs reports them as an unknown command,
// which misdescribes a command that takes no operands at all rather than one
// that was misspelled.
func noArgs(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usagef("%s takes no arguments, but got %q", c.CommandPath(), args[0])
	}
	return nil
}

// atMostOneArg refuses a second operand, naming what the first one is for.
func atMostOneArg(what string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) > 1 {
			return usagef("%s takes at most one %s", c.CommandPath(), what)
		}
		return nil
	}
}

// exactlyOneArg requires one operand, naming what it is for. Cobra's own
// message ("accepts 1 arg(s), received 0") names neither the command nor what
// it wanted.
func exactlyOneArg(what string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) != 1 {
			return usagef("%s requires one %s", c.CommandPath(), what)
		}
		return nil
	}
}

// exactlyArgs is exactlyOneArg for a command taking more than one, naming what
// the operands are together rather than counting them.
func exactlyArgs(n int, what string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) != n {
			return usagef("%s requires %s", c.CommandPath(), what)
		}
		return nil
	}
}

// firstArg returns the first operand, or "" when there is none. A command
// whose operand is optional reads it through this rather than indexing.
func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// requiresSubcommand is the argument check a grouping command takes: naming a
// subcommand is how anything happens, so a bare parent is a wrong invocation.
// The same rule the root command follows.
func requiresSubcommand(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usagef("unknown command %q for %q", args[0], c.CommandPath())
	}
	return usagef("%s requires a command", c.CommandPath())
}
