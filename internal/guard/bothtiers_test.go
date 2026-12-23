package guard

import (
	"testing"

	"github.com/andornaut/faramir/internal/denyrules/denytest"
)

// The broker is held to the same rows in its own package, so the two tiers
// give one answer for each.
func TestTheGuardAnswersTheSharedRows(t *testing.T) {
	for _, row := range denytest.SwitchUser {
		if _, refused := decide(row.Line); refused != row.Refused {
			t.Errorf("refused = %v, want %v: %q", refused, row.Refused, row.Line)
		}
	}
}
