package main

import (
	"strings"

	"github.com/spf13/cobra"
)

// newRefsCmd is what the broker is serving, which is not the same question as
// what is in the directory. Top level rather than under `vault`, beside `run`,
// `redact` and `status`: it is one of the four an agent may run, and a group
// split across the two would need the deny rule to carve one leaf out by
// name.
func newRefsCmd() *cobra.Command {
	var o brokerOptions
	c := &cobra.Command{
		Use:     "refs [flags]",
		Short:   "List the secret names you can inject; values are never shown",
		GroupID: groupAgent,
		Long: "Asks the broker for the refs it serves, so this lists what a brokered\n" +
			"command can name. `faramir vault ls` lists what is in the secrets directory.",
		Args: noArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return codeErr(send("refs", socketDefault(), map[string]any{"op": "refs"},
				o.json, true))
		},
	}
	o.add(c)
	return c
}

// refLines is the plain form of the broker's refs array: one faramir:// URI
// per line, each line ended.
func refLines(refs []string) string {
	var lines strings.Builder
	for _, ref := range refs {
		lines.WriteString("faramir://" + ref + "\n")
	}
	return lines.String()
}
