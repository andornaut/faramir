package auditview

// The one-line summary and the outcome column.

import (
	"regexp"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/escalation"
	"github.com/andornaut/faramir/internal/termuitest"
)

func TestSummariseReportsWhatRanAndHowItEnded(t *testing.T) {
	line := summarise(rec(t, `{"log_id":"w5vq7dbf00a91f","op":"run",`+
		`"cmd":["ansible-playbook","msmtp.yml"],"exit_code":0,"duration_sec":1.5,`+
		`"redactions":[{"token":"«SECRET:a»","count":2}]}`), termuitest.Plain(t))
	// The whole id, which is what a lookup takes: asserting on its tail would
	// pass a row that printed only the tail.
	for _, want := range []string{"w5vq7dbf00a91f", "run", "exit 0", "1.50s", "2 redacted",
		"ansible-playbook msmtp.yml"} {
		if !strings.Contains(line, want) {
			t.Errorf("summary is missing %q: %s", want, line)
		}
	}
}

// A redact runs no command, so it has no exit code, but the row still has to
// say something.
func TestSummariseSaysSomethingForARedact(t *testing.T) {
	line := summarise(rec(t, `{"log_id":"w5vq7dbf00b1c2","op":"redact","input_bytes":1447,`+
		`"redactions":[{"token":"«SECRET:a»","count":1}]}`), termuitest.Plain(t))
	if strings.Contains(line, "exit") {
		t.Errorf("a record that ran nothing was given an exit: %s", line)
	}
	for _, want := range []string{"1 redacted", "1.4 KiB in"} {
		if !strings.Contains(line, want) {
			t.Errorf("summary is missing %q: %s", want, line)
		}
	}
}

// Padding counts escape bytes as width.
func TestPaintOutcomePadsBeforeColouring(t *testing.T) {
	record := rec(t, `{"log_id":"x","op":"run","exit_code":0}`)
	got := paintOutcome(record, termuitest.Always(t))
	if !strings.HasSuffix(got, "\x1b[0m") {
		t.Fatalf("padding landed outside the colour span: %q", got)
	}
	bare := strings.TrimSuffix(strings.TrimPrefix(got, "\x1b[32m"), "\x1b[0m")
	if len(bare) != len(paintOutcome(record, termuitest.Plain(t))) {
		t.Errorf("coloured field is a different width from the plain one: %q", got)
	}
}

// An op longer than its column must not run into the one after it: merged as
// `run_startedstarted`, with every column past it shifted, the row is read
// wrong.
func TestSummariseKeepsTheColumnsApartForALongOp(t *testing.T) {
	line := summarise(rec(t, `{"log_id":"w5vq7dbf004e16","op":"run_started",`+
		`"approved":false,"cmd":["sudo","id","-un"]}`), termuitest.Plain(t))
	if strings.Contains(line, "run_startedstarted") {
		t.Errorf("op and outcome merged: %q", line)
	}
	if !strings.Contains(line, "run_started started") {
		t.Errorf("summarise = %q, want the op and the outcome as separate columns", line)
	}
}

// The same for the outcome column, which holds a refusal code and so can be
// wider than the column: escalation_in_progress is 20 against a 16-wide column.
// The row shifts, which is legible; the columns merging is not.
func TestSummariseKeepsTheColumnsApartForALongRefusalCode(t *testing.T) {
	line := summarise(rec(t, `{"log_id":"w5vq7dbf004e16","op":"run",`+
		`"refused":"escalation_in_progress","cmd":["sudo","id","-un"]}`), termuitest.Plain(t))
	if !regexp.MustCompile(`escalation_in_progress +sudo id -un`).MatchString(line) {
		t.Errorf("summarise = %q, want the code and the command as separate columns", line)
	}
}

// What the outcome column says for each way a record can end, and whether the
// row is painted as a failure.
func TestTheOutcomeNamesHowARecordEnded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record string
		want   string
		failed bool
	}{
		// Blank would read as a command that ran and did nothing, and "running"
		// would claim of a log read later that the command is still going.
		{"a start with no ending yet",
			`{"op":"run_started","cmd":["playbook"]}`, "started", false},
		{"a clean exit", `{"op":"run","exit_code":0,"duration_sec":1}`, "exit 0 1.00s", false},
		{"a non-zero exit", `{"op":"run","exit_code":3}`, "exit 3", true},
		{"a redact, which ran nothing", `{"op":"redact","input_bytes":10}`, "", false},
		// The exit code of a killed command does not say who killed it.
		{"a timeout", `{"op":"run","exit_code":0,"timed_out":true}`, "timed out", true},
		{"a caller that went", `{"op":"run","exit_code":137,"abandoned":true}`, "caller gone", true},
		// Neither of these has an exit code, and without one a row would read as a
		// command that ran and produced nothing.
		{"a refusal, by the code the caller was answered with",
			`{"op":"run","cmd":["/bin/true"],"refused":"no_audit","error":"why"}`, "no_audit", true},
		{"a failure before any exit",
			`{"op":"run","cmd":["/bin/nope"],"error":"no such program"}`, "failed", true},
		// A record written before the answer code existed.
		{"an answer with no code",
			`{"op":"escalate","approved":false,"outcome":"refused by root"}`, "rejected", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if label, failed := outcome(rec(t, tc.record)); label != tc.want || failed != tc.failed {
				t.Errorf("outcome = (%q, %v), want (%q, %v)", label, failed, tc.want, tc.failed)
			}
		})
	}
}

// A question a human refused was judged; one that expired means nothing was
// watching. Rendered alike they read as the same event, and an operator scanning
// for "nobody was there" would find neither.
func TestEachAnswerReadsAsItsOwnEnding(t *testing.T) {
	for _, tc := range []struct {
		code   string
		want   string
		failed bool
	}{
		{escalation.CodeApproved, "approved", false},
		{escalation.CodeRejected, "rejected", true},
		{escalation.CodeExpired, "timed out", true},
		{escalation.CodeNotQuiescent, "not quiescent", true},
		{escalation.CodeRunEnded, "run ended", true},
		{escalation.CodeBrokerStopped, "broker stopped", true},
		// A code this reader does not know is printed rather than blanked: the log
		// is read by whatever version is installed, and a row saying nothing about
		// how a question ended is the one thing this column must not print.
		{"something_later", "something_later", true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			label, failed := outcome(map[string]any{
				"op": "escalate", "approved": tc.code == escalation.CodeApproved,
				"outcome_code": tc.code, "outcome": "prose nobody selects on",
			})
			if label != tc.want {
				t.Errorf("outcome = %q, want %q", label, tc.want)
			}
			if failed != tc.failed {
				t.Errorf("failed = %v, want %v", failed, tc.failed)
			}
		})
	}
}
