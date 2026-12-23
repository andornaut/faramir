package main

// The machine-readable listing, against a socket that answers the escalations op.
//
// Below requireRootToAnswer, which the cobra command applies and this does not:
// what is under test is the shape of what reaches stdout, and that is decided
// after the caller has been checked.

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/andornaut/faramir/internal/escalation"
	"github.com/andornaut/faramir/internal/socktest"
	"github.com/andornaut/faramir/internal/termui"
	"github.com/andornaut/faramir/internal/testio"
)

// A caller parsing stdout gets a value whether or not anything is waiting, and
// reads which of the two it was off the array: the status is 0 for both.
func TestListEscalationsAsJSONIsAnArrayEitherWay(t *testing.T) {
	t.Run("nothing waiting", func(t *testing.T) {
		out, code := testio.CaptureStdout(t, func() int {
			return listEscalations(socktest.AnsweringBroker(t, map[string]any{"questions": nil}), true, termui.Palette{})
		})
		if code != 0 {
			t.Errorf("code = %d, want 0 with nothing waiting", code)
		}
		var questions []escalation.Question
		if err := json.Unmarshal([]byte(out), &questions); err != nil {
			t.Fatalf("stdout is not JSON: %q (%v)", out, err)
		}
		if len(questions) != 0 {
			t.Errorf("nothing is waiting, but the listing holds %d: %s", len(questions), out)
		}
	})

	t.Run("one waiting", func(t *testing.T) {
		socket := socktest.AnsweringBroker(t, map[string]any{"questions": []escalation.Question{{
			ID: "9f2a1c", Cmd: "ansible-playbook site.yml", ExpiresInSec: 118,
		}}})
		out, code := testio.CaptureStdout(t, func() int { return listEscalations(socket, true, termui.Palette{}) })
		if code != 0 {
			t.Errorf("code = %d, want 0 with one waiting", code)
		}
		var questions []escalation.Question
		if err := json.Unmarshal([]byte(out), &questions); err != nil {
			t.Fatalf("stdout is not JSON: %q (%v)", out, err)
		}
		if len(questions) != 1 || questions[0].ID != "9f2a1c" {
			t.Fatalf("the listing does not name the question: %s", out)
		}
	})

	// A broker that could not be reached prints no listing at all: an empty array
	// there would report a host as quiet when nothing was asked.
	t.Run("no broker", func(t *testing.T) {
		out, code := testio.CaptureStdout(t, func() int {
			return listEscalations(filepath.Join(t.TempDir(), "absent.sock"), true, termui.Palette{})
		})
		if code != 69 {
			t.Errorf("code = %d, want 69 with no broker", code)
		}
		if out != "" {
			t.Errorf("stdout carries a listing for a broker that was not reached: %q", out)
		}
	})

	// A broker that refused exits 1 and prints no listing: an empty array there
	// would report a host as quiet when the question was not answered.
	t.Run("refused", func(t *testing.T) {
		out, code := testio.CaptureStdout(t, func() int {
			return listEscalations(socktest.AnsweringBroker(t, map[string]any{
				"error": map[string]any{"message": "forbidden"},
			}), true, termui.Palette{})
		})
		if code != 1 {
			t.Errorf("code = %d, want 1 for a refusal", code)
		}
		if out != "" {
			t.Errorf("stdout carries a listing for a refused request: %q", out)
		}
	})
}

// The text listing answers a quiet host with status 0 and nothing on stdout, so
// a script reads quiet from the output and failure from the status.
func TestListEscalationsExitsZeroWithNothingWaiting(t *testing.T) {
	var out string
	_, code := testio.CaptureStderr(t, func() int {
		stdout, code := testio.CaptureStdout(t, func() int {
			return listEscalations(socktest.AnsweringBroker(t, map[string]any{"questions": nil}), false, termui.Palette{})
		})
		out = stdout
		return code
	})
	if code != 0 || out != "" {
		t.Errorf("code = %d, stdout = %q; want 0 and nothing", code, out)
	}
}
