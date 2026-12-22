// Command faramir runs a credential-bearing command through the secrets broker.
//
// Secrets are injected as environment variables only; they are never
// substituted into the command line.
package main

import (
	"fmt"
	"os"

	"github.com/andornaut/faramir/internal/config"
)

const defaultSocket = config.DefaultBrokerSocket

// socketDefault is where every subcommand looks for the broker, and
// FARAMIR_SOCKET is the only way to move it: no subcommand takes a socket
// flag, an install writing `[server] socket_path` from a fixed run directory
// and one variable moving the lot rather than a flag per command.
func socketDefault() string {
	if v := os.Getenv("FARAMIR_SOCKET"); v != "" {
		return v
	}
	return defaultSocket
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int { return runCommand(newRootCmd(), args) }

// requireRoot refuses a command that must run as root, naming how to re-run it.
// The escalation commands use requireRootToAnswer instead: they must not
// suggest sudo, a warm sudo timestamp being what their check exists to keep out
// of the agent's reach.
func requireRoot(command string) bool {
	if os.Geteuid() == 0 {
		return true
	}
	fmt.Fprintf(os.Stderr, "faramir %s: must run as root\n", command)
	return false
}

// reportErr prints err on stderr under the command's label. The errors it is
// given never carry the label themselves.
func reportErr(command string, err error) {
	fmt.Fprintf(os.Stderr, "faramir %s: %v\n", command, err)
}

// useLs is the Use line every ls subcommand shares. Spelled once: several
// commands take it, and the one an operator types at any of them has to read
// the same as the rest.
const useLs = "ls [flags]"
