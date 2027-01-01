package auditview

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/termui"
	"github.com/andornaut/faramir/internal/termuitest"
	"github.com/andornaut/faramir/internal/testio"
)

// renderRecord is PrintRecord's output, captured. The command writes to stdout
// directly, this being what an operator reads.
func renderRecord(t *testing.T, line string, paint termui.Palette) string {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatal(err)
	}
	out, _ := testio.CaptureStdout(t, func() int { PrintRecord(record, paint); return 0 })
	return out
}

// The detail view is every field a record can carry, in one rendering: the
// labelled rows, the two list fields, the refs object, the redaction counts and
// the output. Every field is spelled the way the writer spells it, env_refs
// included -- internal/broker records NAME -> ref, not a list of refs.
const detailFixture = `{"log_id":"w5vq7dbf000007","op":"run",` +
	`"peer":{"uid":0,"pid":4242},"cmd":["ansible-playbook","site.yml"],` +
	`"argv0_path":"/usr/bin/ansible-playbook",` +
	`"cwd":"/srv/project","started_in":"/","sudo_chdir":"/srv/project",` +
	`"exit_code":0,"duration_sec":1.5,` +
	`"env_refs":{"PW":"db/password","TOKEN":"api/token"},` +
	`"from":["age1aaa"],"to":["age1bbb"],"record_reduced":true,` +
	`"redactions":[{"token":"FARAMIR_REDACTED_1","count":3},` +
	`{"token":"FARAMIR_REDACTED_2","count":1}],` +
	`"output":"ok: [host.example.com]\nchanged=0\n","output_truncated":true}`

func TestPrintRecordRendersEveryField(t *testing.T) {
	got := renderRecord(t, detailFixture, termuitest.Plain(t))
	for _, want := range []string{
		// The id leads the summary line rather than being a field of its own.
		"w5vq7dbf000007",
		"reduced    fields were cut to fit the record cap",
		"caller     root (uid 0), pid 4242",
		"cwd        /srv/project",
		"started in  /",
		"sudo -D    /srv/project",
		"program    /usr/bin/ansible-playbook",
		"refs       PW=db/password, TOKEN=api/token",
		"from       age1aaa",
		"to         age1bbb",
		"redacted   FARAMIR_REDACTED_1×3, FARAMIR_REDACTED_2×1",
		"output",
		"    ok: [host.example.com]",
		"    changed=0",
		"[truncated at the record cap]",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the detail view does not carry %q:\n%s", want, got)
		}
	}
}

// A field the record does not have prints no row at all: a labelled row with
// nothing after it reads as a value that is empty rather than one that is
// absent.
func TestPrintRecordOmitsAbsentFields(t *testing.T) {
	got := renderRecord(t, `{"log_id":"x","op":"redact","input_bytes":2048}`, termuitest.Plain(t))
	for _, absent := range []string{
		"caller", "cwd", "started in", "sudo -D", "program", "reason", "reduced",
		"refs", "from", "to", "redacted", "output",
	} {
		if strings.Contains(got, absent) {
			t.Errorf("a row was printed for the absent %q field:\n%s", absent, got)
		}
	}
}

// Colour on, the same rows still carry their values: the emptiness test that
// decides whether a row prints has to see the value rather than the escapes
// around it.
func TestPrintRecordWithColourPrintsTheSameRows(t *testing.T) {
	colour, mono := renderRecord(t, detailFixture, termuitest.Always(t)), renderRecord(t, detailFixture, termuitest.Plain(t))
	if strings.Count(colour, "\n") != strings.Count(mono, "\n") {
		t.Errorf("colour changed how many rows print:\n%s\nvs\n%s", colour, mono)
	}
	if !strings.Contains(colour, "\x1b[") {
		t.Error("the colour palette rendered no escapes, so this asserts nothing")
	}
}

// Every field of a record reaches a terminal escaped. The audited account chose
// some of them, and the ones the broker chooses are included because the reader
// is also for a log something else wrote.
func TestPrintRecordEscapesEveryField(t *testing.T) {
	esc := `\u001b[2J`
	for name, record := range map[string]string{
		"a run": `{"log_id":"id` + esc + `","op":"op` + esc + `","refused":"no` + esc + `",` +
			`"cmd":["c` + esc + `"],"cwd":"d` + esc + `","started_in":"s` + esc + `","sudo_chdir":"u` + esc + `",` +
			`"argv0_path":"p` + esc + `","error":"e` + esc + `","outcome":"o` + esc + `","reason":"r` + esc + `",` +
			`"run_log_id":"l` + esc + `","env_refs":{"N` + esc + `":"v` + esc + `"},"output":"t` + esc + `",` +
			`"from":["a` + esc + `"],"to":["b` + esc + `"],` +
			`"redactions":[{"token":"T` + esc + `","count":1}]}`,
		// The summary line names a file or an error only where there is no command.
		"an edit":           `{"op":"edit","file":"f` + esc + `"}`,
		"an error alone":    `{"op":"edit","error":"e` + esc + `"}`,
		"an unknown answer": `{"op":"escalate","outcome_code":"z` + esc + `"}`,
	} {
		got := renderRecord(t, record, termuitest.Plain(t))
		if strings.Contains(got, "\x1b") {
			t.Errorf("%s: an escape byte reached the terminal: %q", name, got)
		}
	}
}

// A record with no field this reader knows is a blank row, not a panic: the log
// may have been written by something else.
func TestPrintRecordRendersAnEmptyRecordAsABlankRow(t *testing.T) {
	if got := renderRecord(t, `{}`, termuitest.Plain(t)); got != "\n" {
		t.Errorf("an empty record printed %q, want a blank row", got)
	}
}
