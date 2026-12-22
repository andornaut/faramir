package main

import (
	"fmt"
	"os"

	"github.com/andornaut/faramir/internal/brokerclient"
)

// reReadNote is what a command that wrote the store says about the broker. It
// stands next to "wrote the file", so it has to say whether the value is
// covered yet rather than leaving that to be assumed.
func reReadNote(answer string) string {
	switch answer {
	case brokerclient.RefreshOK:
		return "broker reloaded"
	case "":
		return "broker did not answer; it reloads within one refresh interval"
	}
	return "broker refused to reload (" + answer + "); it reloads within one refresh interval"
}

// warnUnlessReloaded is the one line a write to the store prints on success,
// and only when the broker did not take the change at once.
func warnUnlessReloaded(answer string) {
	if answer != brokerclient.RefreshOK {
		fmt.Fprintf(os.Stderr, "warning: %s\n", reReadNote(answer))
	}
}
