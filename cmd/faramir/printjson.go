package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// printJSON writes the command's JSON report. A marshal or write failure returns
// a nonzero status so automation can distinguish missing output from success.
func printJSON(label string, v any) int {
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: %v\n", label, err)
		return 1
	}
	if _, err := fmt.Fprintln(os.Stdout, string(body)); err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: writing output: %v\n", label, err)
		return 1
	}
	return 0
}
