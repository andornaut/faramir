package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/andornaut/faramir/internal/brokerclient"
)

// send performs one request/response round trip. prog is the subcommand the
// caller typed, so a diagnostic reads `faramir <cmd>:` like the rest.
// Everything on this side of the socket has already been redacted.
func send(prog, socketPath string, request map[string]any, asJSON, quiet bool) int {
	conn, err := brokerclient.Dial(socketPath, brokerclient.DialWait, 1<<26)
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: %v\n", prog, err)
		return brokerclient.FailureCode(err)
	}
	defer conn.Close()
	line, err := conn.Exchange(request, brokerclient.ResponseWait(request))
	if err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: %v\n", prog, err)
		return brokerclient.FailureCode(err)
	}

	var response brokerResponse
	if err := json.Unmarshal(line, &response); err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: malformed response: %v\n", prog, err)
		return 1
	}

	if asJSON {
		return printRawResponse(prog, line, request, response)
	}

	if response.Error != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: %s: %s\n", prog, response.Error.Code, response.Error.Message)
		if response.LogID != "" {
			fmt.Fprintf(os.Stderr, "faramir %s: log_id=%s\n", prog, response.LogID)
		}
		if response.Error.Code != "audit_failed" {
			return brokerclient.ExitFor(response.Error.Code)
		}
	}

	output := response.Output
	if request["op"] == "refs" {
		output = refLines(response.Refs)
	}
	// A failed write to stdout is an error, not something to discard: a broken
	// pipe means the caller never received the output.
	if _, err := io.WriteString(os.Stdout, output); err != nil {
		fmt.Fprintf(os.Stderr, "faramir %s: writing output: %v\n", prog, err)
		return 1
	}

	if response.Warning != "" {
		fmt.Fprintf(os.Stderr, "faramir %s: %s\n", prog, response.Warning)
	}

	// Outside --quiet, which suppresses the redaction summary rather than this:
	// `faramir run --quiet` is how an agent runs a command, and suppressing this
	// would leave it with sudo's authentication failure and nothing else.
	if response.EscalationCode != "" {
		fmt.Fprintf(os.Stderr, "faramir %s: escalation %s: %s\n",
			prog, response.EscalationCode, response.Escalation)
	}

	notes := summaryNotes(response, quiet)
	if len(notes) > 0 {
		fmt.Fprintf(os.Stderr, "faramir %s: %s\n", prog, strings.Join(notes, "; "))
	}

	if response.Error != nil {
		return brokerclient.ExitFor(response.Error.Code)
	}
	if response.ExitCode != nil {
		return *response.ExitCode
	}
	return 0
}

// brokerResponse is the fields of a reply that send reads.
type brokerResponse struct {
	ExitCode     *int   `json:"exit_code"`
	Output       string `json:"output"`
	Truncated    bool   `json:"truncated"`
	TimedOut     bool   `json:"timed_out"`
	LogID        string `json:"log_id"`
	InvalidBytes int    `json:"invalid_bytes"`
	// The exit code is a stand-in: the executor did not report a status though
	// the command had already run, so the code is non-zero to avoid reading as
	// a success rather than the status itself.
	StatusUnknown bool `json:"status_unknown"`
	// Why a sudo inside the command was turned down, where one was: sudo
	// reports a refusal and an expiry alike, as its own authentication
	// failure.
	Escalation     string `json:"escalation"`
	EscalationCode string `json:"escalation_code"`
	// Why a response that still carries its list is not the whole answer:
	// refs on a degraded store.
	Warning string `json:"warning"`
	// What refs answers with in place of output: the bare names, printed one
	// faramir:// URI per line.
	Refs       []string `json:"refs"`
	Redactions []struct {
		Token string `json:"token"`
		Count int    `json:"count"`
	} `json:"redactions"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// printRawResponse is --json: the reply as the broker sent it, and the status
// the plain form exits with.
func printRawResponse(prog string, line []byte, request map[string]any, response brokerResponse) int {
	// Re-encoded for readability; the round trip changes nothing but the one
	// field below.
	var raw map[string]any
	if err := json.Unmarshal(line, &raw); err == nil {
		if request["op"] == brokerclient.OpStatus {
			embedDocument(raw)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		// The round trip cannot fail on the encoding; an error here is the
		// write to stdout, which is not something to discard.
		if err := enc.Encode(raw); err != nil {
			fmt.Fprintf(os.Stderr, "faramir %s: writing output: %v\n", prog, err)
			return 1
		}
	}
	if response.Error != nil {
		return brokerclient.ExitFor(response.Error.Code)
	}
	// The same status the plain form exits with. Without this a converge run
	// reading --json cannot tell a broker with a degraded ref from a healthy
	// one, and a brokered command's own exit status is lost the same way.
	if response.ExitCode != nil {
		return *response.ExitCode
	}
	return 0
}

// summaryNotes is what stderr says about a reply after its output.
//
// The redaction count is a summary of a command that ran as asked, and is
// what --quiet suppresses. Everything after it says the output is not what
// the command produced, so a caller reading it as the command's own would be
// reading something else: those are reported either way. `faramir run
// --quiet` is how an agent runs a command, and an agent that is not told
// cannot ask.
func summaryNotes(response brokerResponse, quiet bool) []string {
	var notes []string
	if !quiet && len(response.Redactions) > 0 {
		parts := make([]string, 0, len(response.Redactions))
		for _, r := range response.Redactions {
			parts = append(parts, fmt.Sprintf("%s×%d", r.Token, r.Count))
		}
		notes = append(notes, "redacted "+strings.Join(parts, ", "))
	}
	if response.Truncated {
		notes = append(notes, "output truncated")
	}
	// Output that was not text does not survive redaction. Only when a byte was
	// actually replaced, stripping colour being ordinary.
	if response.InvalidBytes > 0 {
		notes = append(notes,
			fmt.Sprintf("%d non-text byte(s) replaced", response.InvalidBytes))
	}
	if response.TimedOut {
		notes = append(notes, "timed out")
	}
	// The command ran but the broker never got its exit status, so the code is
	// a non-zero stand-in rather than the command's own or a signal kill.
	if response.StatusUnknown {
		notes = append(notes, "exit status unknown")
	}
	if !quiet && response.LogID != "" && response.Error == nil {
		notes = append(notes, "log_id="+response.LogID)
	}
	return notes
}

// embedDocument replaces status's output, itself a JSON document, with the
// decoded document, so --json embeds it as one rather than as a string holding
// one. Only status: a brokered command's output is text, whatever it happens to
// look like.
func embedDocument(raw map[string]any) {
	text, ok := raw["output"].(string)
	if !ok {
		return
	}
	var document any
	if json.Unmarshal([]byte(text), &document) == nil {
		raw["output"] = document
	}
}
